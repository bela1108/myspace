from copy import deepcopy
from dataclasses import replace
import enum
import json
import sys
from typing import Dict, Hashable, List, Optional, Union, cast


from .external.jsonschemaobject import JsonSchemaObject, json_schema_data_formats
from .exceptions import LMFormatEnforcerException
from .characterlevelparser import CharacterLevelParser, CharacterLevelParserConfig, ForceStopParser, SequenceParser, StringParser, UnionParser
from .consts import BACKSLASH, BACKSLASH_ESCAPING_CHARACTERS, WHITESPACE_CHARACTERS
from .regexparser import RegexParser

# No need to include the 'integer' option in the anyOf, as it is a subset of 'number'
_ANY_JSON_SCHEMA_DICT = {'anyOf': [{'type': type} for type in json_schema_data_formats.keys() if type != 'integer']}

class JsonSchemaParser(CharacterLevelParser):
    ANY_JSON_OBJECT_SCHEMA: JsonSchemaObject = JsonSchemaObject(**_ANY_JSON_SCHEMA_DICT)
    class _Context:
        model_class: JsonSchemaObject
        # We store the active parser in the context, so that if a node adds to the stack, it knows
        # to which parser's stack to add.
        active_parser: "JsonSchemaParser"
        alphabet_without_quotes: str
        regex_parser_cache: Dict[str, RegexParser] = {}
        has_enhanced_objects: bool = False
        enhanced_cache: Dict[Hashable, bool] = {}

        def __init__(self):
            self.regex_parser_cache = {}
            self.enhanced_cache = {}
            self.has_enhanced_objects = False

    object_stack: List[CharacterLevelParser]
    context: _Context
    num_consecutive_whitespaces: int
    last_parsed_string: str  # Slight hack to allow communicating the parsed key to the object parser
    last_non_whitespace_character: str  # Slight hack to allow list parser to know if there is an item on top

    def __init__(self, 
                 json_schema: Union[dict, _Context, None], 
                 config: Optional[CharacterLevelParserConfig] = None, 
                 existing_stack: Optional[List[CharacterLevelParser]] = None, 
                 num_consecutive_whitespaces: int = 0,
                 mode: Optional[str] = None,
                 tool_mode: Optional[str] = None,
                 read_only: Optional[bool] = None,
                 write_only: Optional[bool] = None):
        """Create a CharacterLevelParser for parsing JSON.
        :param json_schema: The json schema to parse. Can be a dict of a JSON schema, or None if any json output is allowed."""
        if mode is not None or tool_mode is not None or read_only is not None or write_only is not None:
            config = replace(
                config or CharacterLevelParserConfig(),
                mode=mode if mode is not None else getattr(config, 'mode', None),
                tool_mode=tool_mode if tool_mode is not None else getattr(config, 'tool_mode', None),
                read_only=read_only if read_only is not None else getattr(config, 'read_only', None),
                write_only=write_only if write_only is not None else getattr(config, 'write_only', None),
            )
        super().__init__(config)
        if isinstance(json_schema, JsonSchemaParser._Context):
            self.context = json_schema
        else:
            self.context = JsonSchemaParser._Context()
            json_schema = json_schema or _ANY_JSON_SCHEMA_DICT
            self.context.model_class = JsonSchemaObject(**json_schema)
            self.context.active_parser = self
            self.context.alphabet_without_quotes = self.config.alphabet.replace('"', '')
            self.context.has_enhanced_objects = _raw_schema_needs_constraints(json_schema, self.config)
        
        self.num_consecutive_whitespaces = num_consecutive_whitespaces
        if existing_stack is None:
            self.object_stack = [get_parser(self, self.context.model_class)]
        else:
            self.object_stack = existing_stack
        self.last_parsed_string = ""
        self.last_non_whitespace_character = ""
    
    def add_character(self, new_character: str) -> CharacterLevelParser:
        self.context.active_parser = self
        # Assumption: The top-most parser that can accept the character is the one that should accept it.
        # This is different from the SequenceParser, in which we need to split (union) into all options.
        receiving_idx = len(self.object_stack) - 1
        last_parsed_string = self.last_parsed_string
        while receiving_idx >= 0 and new_character not in self.object_stack[receiving_idx].get_allowed_characters():
            finished_receiver = self.object_stack[receiving_idx]
            if isinstance(finished_receiver, StringParsingState):
                last_parsed_string = finished_receiver.parsed_string
            receiving_idx -= 1
        
        updated_stack = self.object_stack[:receiving_idx + 1]
        updated_parser = JsonSchemaParser(self.context, self.config, updated_stack, self.num_consecutive_whitespaces)
        updated_parser.context.active_parser = updated_parser
        updated_parser.last_parsed_string = last_parsed_string
        if receiving_idx >= 0:
            updated_parser.object_stack[receiving_idx] = updated_parser.object_stack[receiving_idx].add_character(new_character)
        if new_character in WHITESPACE_CHARACTERS:
            updated_parser.num_consecutive_whitespaces += 1
            updated_parser.last_non_whitespace_character = self.last_non_whitespace_character
        else:
            updated_parser.num_consecutive_whitespaces = 0
            updated_parser.last_non_whitespace_character = new_character

        # Object-level conditions and dependencies need the complete JSON value of the
        # property currently being parsed.  Only schemas which actually contain such
        # constraints pay for this bookkeeping; ordinary JSON schemas stay on the fast path.
        if self.context.has_enhanced_objects and any(isinstance(parser, ObjectParsingState) and parser.enhanced
               for parser in updated_parser.object_stack):
            for parser_idx, parser in enumerate(list(updated_parser.object_stack)):
                if (isinstance(parser, ObjectParsingState) and parser.enhanced and
                        parser.current_stage == ObjectParsingStage.PARSING_VALUE and
                        parser_idx < receiving_idx):
                    parser = parser.clone()
                    parser.value_buffer.append(new_character)
                    updated_parser.object_stack[parser_idx] = parser

        if updated_parser.object_stack and isinstance(updated_parser.object_stack[-1], UnionParser) and \
            any(isinstance(parser, (ObjectParsingState, ListParsingState)) for parser in updated_parser.object_stack[-1].parsers):
            # If the top parser is a union parser with "advanced" (=parsers that modify the object stack) parsers inside, 
            # we need to split the top level parser into the different options,
            # As each "fork" can live with a different object stack, and we need to make sure they have their own ones.
            option_json_schema_parsers = []
            for option_parser in updated_parser.object_stack[-1].parsers:
                option_stack = updated_parser.object_stack[:-1] + [option_parser]
                option_parser = JsonSchemaParser(self.context, self.config, option_stack, updated_parser.num_consecutive_whitespaces)
                option_parser.context.active_parser = option_parser
                option_parser.last_parsed_string = last_parsed_string
                option_parser.last_non_whitespace_character = updated_parser.last_non_whitespace_character
                option_json_schema_parsers.append(option_parser)
            return UnionParser(option_json_schema_parsers)

        # For some performance optimizations to work, we want to make sure we don't leave irrelevant
        # objects at the top of the stack, which we know will be passed over next timestep
        new_object_stack = updated_parser.object_stack
        while new_object_stack and new_object_stack[-1].can_end() and new_object_stack[-1].get_allowed_characters() == '':
            finished_receiver = new_object_stack[-1]
            if isinstance(finished_receiver, StringParsingState):
                updated_parser.last_parsed_string = finished_receiver.parsed_string
            del new_object_stack[-1]
            if new_object_stack:
                new_top_parser = new_object_stack[-1]
                if isinstance(new_top_parser, ListParsingState):
                    new_top_parser = new_top_parser._clone()
                    new_top_parser.num_items_seen += 1
                    new_object_stack[-1] = new_top_parser
                    

        return updated_parser

    def get_allowed_characters(self) -> str:
        self.context.active_parser = self
        
        allowed_character_strs = []
        for parser in reversed(self.object_stack):
            # Similar to SequenceParser, if the top object can end, we need to know to accept the next character of parser below, etc.
            allowed_character_strs.append(parser.get_allowed_characters())
            if not parser.can_end():
                break
        if len(allowed_character_strs) > 0:
            allowed_characters =  "".join(allowed_character_strs)
        else:
            # In certain cases, beam search / sample crashes when there are less legal 
            # continuation tokens than there are beams. Therefore, we allow whitespace 
            # characters when the object stack is empty (= we are done parsing)
            allowed_characters = WHITESPACE_CHARACTERS
        
        if self.num_consecutive_whitespaces >= self.config.max_consecutive_whitespaces:
            # print("Filtering whitespace characters")
            allowed_characters = "".join(c for c in allowed_characters if c not in WHITESPACE_CHARACTERS)
        return allowed_characters

    def can_end(self) -> bool:
        return all(parser.can_end() for parser in self.object_stack)

    def shortcut_key(self) -> Optional[Hashable]:
        if self.object_stack:
            current_parser = self.object_stack[-1]
            if isinstance(current_parser, StringParsingState):
                if not current_parser.allowed_strings and current_parser.seen_opening_quote and not current_parser.seen_closing_quote and not current_parser.regex_parser:
                    # Performance optimization: When we are parsing a string that is not from a list of allowed strings, most tokens
                    # are legal. The exploration can be more costly than the LM itself for large tokenizers (because this is pure python),
                    # so we signal that we are in a "freetext" mode, and reuse the allowed token list throughout the run.
                    cur_len = len(current_parser.parsed_string)
                    min_len = current_parser.min_length or 0
                    max_len = current_parser.max_length or sys.maxsize
                    assert min_len <= max_len, "Invalid schema for str: min length is larger than max length"
                    if cur_len < max_len:
                        return ('json_freetext', cur_len, min_len, max_len)
        return None


class BaseParsingState(CharacterLevelParser):
    def __init__(self, root: JsonSchemaParser):
        self.root = root


def _merge_object_schemas(base_schema: JsonSchemaObject, option_schema: JsonSchemaObject) -> JsonSchemaObject:
    base_schema_properties = base_schema.properties or {}
    if option_schema.properties is None:
        option_schema.properties = {}
    for property_name, property_value in base_schema_properties.items():
        # We assume that if a property exists in both base and option, the option version will be
        # more specific, therefore we only take missing entries
        if property_name not in option_schema.properties:
            option_schema.properties[property_name] = property_value
    for required_property in base_schema.required:
        if required_property not in option_schema.required:
            option_schema.required.append(required_property)
    if option_schema.type is None:
        option_schema.type = base_schema.type
    if option_schema.additionalProperties is None:
        option_schema.additionalProperties = base_schema.additionalProperties
    if option_schema.patternProperties is None:
        option_schema.patternProperties = base_schema.patternProperties
    # Conditional / dependency constraints on the base schema must remain part of every
    # oneOf / allOf option.  They live in JsonSchemaObject.extras because they are not
    # first-class pydantic fields in this vendored schema model.
    for extra_key, extra_value in (base_schema.extras or {}).items():
        if extra_key not in option_schema.extras:
            option_schema.extras[extra_key] = deepcopy(extra_value)
    return option_schema


_READ_MODES = {'read', 'readonly', 'read_only', 'response'}
_WRITE_MODES = {'write', 'writeonly', 'write_only', 'request'}

_CONDITIONAL_SCHEMA_KEYS = (
    'if', 'then', 'else', 'dependentRequired', 'dependentSchemas', 'dependencies',
    'not', 'minProperties', 'maxProperties', 'propertyNames', 'unevaluatedProperties',
)


def _schema_extra(schema, key: str, default=None):
    if schema is None:
        return default
    extras = getattr(schema, 'extras', None) or {}
    return extras.get(key, default)


def _as_schema(value):
    """Normalize the boolean / dict / JsonSchemaObject forms used by JSON Schema."""
    if isinstance(value, JsonSchemaObject):
        return value
    if value is False:
        return False
    if value is True or value is None:
        return JsonSchemaParser.ANY_JSON_OBJECT_SCHEMA
    if isinstance(value, dict):
        return JsonSchemaObject(**value)
    return JsonSchemaParser.ANY_JSON_OBJECT_SCHEMA


def _tool_mode(config) -> Optional[str]:
    mode = getattr(config, 'mode', None)
    if mode is None:
        mode = getattr(config, 'tool_mode', None)
    if mode is None:
        if getattr(config, 'read_only', None):
            return 'read'
        if getattr(config, 'write_only', None):
            return 'write'
    if mode is None:
        return None
    if isinstance(mode, bool):
        return 'read' if mode else 'write'
    mode = str(mode).strip().lower()
    if mode in _READ_MODES:
        return 'read'
    if mode in _WRITE_MODES:
        return 'write'
    return None


def _annotation_forbidden(schema, mode: Optional[str]) -> bool:
    if mode == 'read':
        return bool(getattr(schema, 'writeOnly', None) or _schema_extra(schema, 'writeOnly', False))
    if mode == 'write':
        return bool(getattr(schema, 'readOnly', None) or _schema_extra(schema, 'readOnly', False))
    return False


def _has_read_write_annotation(schema) -> bool:
    return bool(getattr(schema, 'readOnly', None) or getattr(schema, 'writeOnly', None) or
                _schema_extra(schema, 'readOnly', False) or _schema_extra(schema, 'writeOnly', False))


def _infer_mode_from_values(values) -> Optional[str]:
    if not isinstance(values, dict):
        return None
    for key in ('mode', 'operation', 'action'):
        value = values.get(key)
        if not isinstance(value, str):
            continue
        value = value.strip().lower()
        if value in _READ_MODES:
            return 'read'
        if value in _WRITE_MODES:
            return 'write'
    return None


def _object_needs_constraints(schema: JsonSchemaObject, config) -> bool:
    if any(_schema_extra(schema, key, None) is not None for key in _CONDITIONAL_SCHEMA_KEYS):
        return True
    mode = _tool_mode(config)
    has_mode_property = bool(schema.properties and any(key in schema.properties for key in ('mode', 'operation', 'action')))
    if (mode or has_mode_property) and schema.properties:
        for property_schema in schema.properties.values():
            property_schema = _as_schema(property_schema)
            if property_schema is not False:
                if mode and _annotation_forbidden(property_schema, mode):
                    return True
                if not mode and _has_read_write_annotation(property_schema):
                    return True
    for sub_schema in (schema.allOf or []):
        sub_schema = _as_schema(sub_schema)
        if sub_schema is not False and _object_needs_constraints(sub_schema, config):
            return True
    return False


def _raw_schema_needs_constraints(value, config, depth: int = 0) -> bool:
    """Cheap one-time scan of the raw schema (including $defs) for streaming-only features."""
    if depth > 60:
        return True
    if isinstance(value, dict):
        for key, child in value.items():
            if key in _CONDITIONAL_SCHEMA_KEYS:
                return True
            if key in ('readOnly', 'writeOnly') and child:
                return True
            if isinstance(child, (dict, list)) and _raw_schema_needs_constraints(child, config, depth + 1):
                return True
    elif isinstance(value, list):
        for child in value:
            if _raw_schema_needs_constraints(child, config, depth + 1):
                return True
    return False


def _and3(values):
    if any(value is False for value in values):
        return False
    if any(value is None for value in values):
        return None
    return True


def _or3(values):
    if any(value is True for value in values):
        return True
    if any(value is None for value in values):
        return None
    return False


def _json_type_matches(type_name: str, value) -> bool:
    if type_name == 'object':
        return isinstance(value, dict)
    if type_name == 'array':
        return isinstance(value, list)
    if type_name == 'string':
        return isinstance(value, str)
    if type_name == 'boolean':
        return isinstance(value, bool)
    if type_name == 'null':
        return value is None
    if type_name == 'integer':
        return isinstance(value, int) and not isinstance(value, bool)
    if type_name == 'number':
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return True


def _schema_is_unconstrained(schema) -> bool:
    if schema is None or schema is True:
        return True
    if schema is False:
        return False
    schema = _as_schema(schema)
    if schema is JsonSchemaParser.ANY_JSON_OBJECT_SCHEMA:
        return True
    if not isinstance(schema, JsonSchemaObject):
        return True
    if schema.extras:
        return False
    return not any((
        schema.type is not None, schema.enum, schema.anyOf,
        schema.allOf, schema.oneOf, schema.properties, schema.required, schema.items,
        schema.additionalProperties is not None, schema.pattern, schema.minimum is not None,
        schema.maximum is not None, schema.minLength is not None, schema.maxLength is not None,
        schema.minItems is not None, schema.maxItems is not None,
    ))


def _evaluate_partial(schema, value, present_keys, closed: bool, depth: int = 0):
    """Evaluate a JSON Schema against a value which may still be accumulating.

    Returns True / False / None, where None means "not decided yet".  The tri-state is
    essential for streaming: a missing required field can still arrive later, and an
    `if` condition may not be decidable until the discriminating key is complete.
    """
    if depth > 40:
        return None
    if schema is None or schema is True:
        return True
    if schema is False:
        return False
    schema = _as_schema(schema)
    if schema is False:
        return False
    if schema is True:
        return True

    if 'const' in schema.extras:
        return value == schema.extras['const']
    if schema.enum:
        if value not in schema.enum:
            return False

    if schema.type is not None:
        type_names = schema.type if isinstance(schema.type, list) else [schema.type]
        if not any(_json_type_matches(type_name, value) for type_name in type_names):
            return False

    results = []
    for sub_schema in (schema.allOf or []):
        results.append(_evaluate_partial(sub_schema, value, present_keys, closed, depth + 1))
    all_of_result = _and3(results)
    if all_of_result is False:
        return False

    if schema.anyOf:
        any_results = [_evaluate_partial(sub, value, present_keys, closed, depth + 1) for sub in schema.anyOf]
        if _or3(any_results) is False:
            return False
        results.append(_or3(any_results))
    if schema.oneOf:
        one_results = [_evaluate_partial(sub, value, present_keys, closed, depth + 1) for sub in schema.oneOf]
        true_count = sum(1 for result in one_results if result is True)
        unknown_count = sum(1 for result in one_results if result is None)
        if true_count > 1:
            return False
        if true_count == 1 and unknown_count == 0:
            results.append(True)
        elif true_count == 0 and unknown_count == 0:
            return False
        else:
            results.append(None)

    not_schema = _schema_extra(schema, 'not', None)
    if not_schema is not None:
        not_result = _evaluate_partial(_as_schema(not_schema), value, present_keys, closed, depth + 1)
        if not_result is True:
            return False
        results.append(True if not_result is False else None)

    if_schema = _schema_extra(schema, 'if', None)
    if if_schema is not None:
        condition_result = _evaluate_partial(_as_schema(if_schema), value, present_keys, closed, depth + 1)
        then_schema = _schema_extra(schema, 'then', None)
        else_schema = _schema_extra(schema, 'else', None)
        if condition_result is True:
            if then_schema is not None:
                results.append(_evaluate_partial(_as_schema(then_schema), value, present_keys, closed, depth + 1))
        elif condition_result is False:
            if else_schema is not None:
                results.append(_evaluate_partial(_as_schema(else_schema), value, present_keys, closed, depth + 1))
        else:
            branch_results = []
            if then_schema is not None:
                branch_results.append(_evaluate_partial(_as_schema(then_schema), value, present_keys, closed, depth + 1))
            else:
                branch_results.append(True)
            if else_schema is not None:
                branch_results.append(_evaluate_partial(_as_schema(else_schema), value, present_keys, closed, depth + 1))
            else:
                branch_results.append(True)
            # When the condition is still unknown, either branch may still win.
            results.append(_or3(branch_results))

    if isinstance(value, dict):
        keys = present_keys if present_keys is not None else set(value.keys())
        missing_required = [key for key in (schema.required or []) if key not in keys]
        if missing_required:
            results.append(False if closed else None)

        for property_name, property_schema in (schema.properties or {}).items():
            property_schema = _as_schema(property_schema)
            if property_name in value:
                results.append(_evaluate_partial(property_schema, value[property_name], None, closed, depth + 1))
            elif property_name in keys:
                if property_schema is False:
                    return False
                results.append(None)
            elif not closed and not _schema_is_unconstrained(property_schema):
                # The property is absent *right now*, but for streaming purposes it may
                # still arrive later, so a condition that references it is not decided.
                results.append(None)

        extra_keys = set(keys) - set((schema.properties or {}).keys())
        if schema.additionalProperties is False:
            if extra_keys:
                return False
        elif isinstance(schema.additionalProperties, JsonSchemaObject):
            for extra_key in extra_keys:
                if extra_key in value:
                    results.append(_evaluate_partial(schema.additionalProperties, value[extra_key], None, closed, depth + 1))
                else:
                    results.append(None)

        dependent_required = _schema_extra(schema, 'dependentRequired', {}) or {}
        dependencies = _schema_extra(schema, 'dependencies', {}) or {}
        for trigger, required_keys in dependent_required.items():
            if trigger in keys:
                missing = [key for key in required_keys if key not in keys]
                if missing:
                    results.append(False if closed else None)
        dependent_schemas = dict(_schema_extra(schema, 'dependentSchemas', {}) or {})
        for trigger, dependency in dependencies.items():
            if trigger not in keys:
                continue
            if isinstance(dependency, list):
                missing = [key for key in dependency if key not in keys]
                if missing:
                    results.append(False if closed else None)
            elif isinstance(dependency, dict):
                dependent_schemas.setdefault(trigger, dependency)
        for trigger, dependency in dependent_schemas.items():
            if trigger in keys:
                results.append(_evaluate_partial(_as_schema(dependency), value, keys, closed, depth + 1))

        min_properties = _schema_extra(schema, 'minProperties', None)
        if min_properties is not None and len(keys) < min_properties:
            results.append(False if closed else None)
        max_properties = _schema_extra(schema, 'maxProperties', None)
        if max_properties is not None and len(keys) > max_properties:
            return False

        pattern_properties = schema.patternProperties or {}
        if pattern_properties:
            for key in keys:
                for pattern, sub_schema in pattern_properties.items():
                    if _matches_pattern(pattern, key):
                        if key in value:
                            results.append(_evaluate_partial(_as_schema(sub_schema), value[key], None, closed, depth + 1))
                        else:
                            results.append(None)

    elif isinstance(value, list):
        if schema.minItems is not None and len(value) < schema.minItems:
            return False
        if schema.maxItems is not None and len(value) > schema.maxItems:
            return False
        if isinstance(schema.items, JsonSchemaObject):
            for item in value:
                results.append(_evaluate_partial(schema.items, item, None, closed, depth + 1))

    elif isinstance(value, str):
        if schema.minLength is not None and len(value) < schema.minLength:
            return False
        if schema.maxLength is not None and len(value) > schema.maxLength:
            return False
        if schema.pattern and not _matches_pattern(schema.pattern, value):
            return False

    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        if schema.minimum is not None and value < schema.minimum:
            return False
        if schema.maximum is not None and value > schema.maximum:
            return False
        if schema.exclusiveMinimum is not None and isinstance(schema.exclusiveMinimum, (int, float)) and value <= schema.exclusiveMinimum:
            return False
        if schema.exclusiveMaximum is not None and isinstance(schema.exclusiveMaximum, (int, float)) and value >= schema.exclusiveMaximum:
            return False

    return _and3(results)


def _matches_pattern(pattern: str, value: str) -> bool:
    import re
    try:
        return re.fullmatch(pattern, value) is not None
    except re.error:
        return False


class _ObjectView:
    """One possible set of active object constraints (one resolution of conditionals)."""

    def __init__(self, is_dictionary: bool = False):
        self.is_dictionary = is_dictionary
        self.required = set()
        self.allowed = None if is_dictionary else set()
        self.property_schemas: Dict[str, List[JsonSchemaObject]] = {}
        self.forbidden = set()
        self.additional_schemas: List[JsonSchemaObject] = []
        self.additional_false_sets: List[set] = []
        self.not_checks: List[JsonSchemaObject] = []
        self.oneof_checks: List[List[JsonSchemaObject]] = []
        self.checks: List[JsonSchemaObject] = []
        self.min_properties: Optional[int] = None
        self.max_properties: Optional[int] = None
        self.unevaluated_false = False
        self.evaluates_additional = False

    def copy(self) -> '_ObjectView':
        clone = _ObjectView(self.is_dictionary)
        clone.required = set(self.required)
        clone.allowed = None if self.allowed is None else set(self.allowed)
        clone.property_schemas = {key: list(value) for key, value in self.property_schemas.items()}
        clone.forbidden = set(self.forbidden)
        clone.additional_schemas = list(self.additional_schemas)
        clone.additional_false_sets = [set(value) for value in self.additional_false_sets]
        clone.not_checks = list(self.not_checks)
        clone.oneof_checks = [list(value) for value in self.oneof_checks]
        clone.checks = list(self.checks)
        clone.min_properties = self.min_properties
        clone.max_properties = self.max_properties
        clone.unevaluated_false = self.unevaluated_false
        clone.evaluates_additional = self.evaluates_additional
        return clone


def _same_schema_list(schemas: List[JsonSchemaObject], candidate: JsonSchemaObject) -> bool:
    for schema in schemas:
        if schema is candidate:
            return True
    return False


def _apply_schema_to_view(view: _ObjectView, schema, values, present_keys, closed: bool,
                          mode: Optional[str], depth: int = 0) -> List[_ObjectView]:
    if schema is None or schema is True:
        return [view]
    if schema is False:
        return []
    if depth > 30:
        return [view]
    schema = _as_schema(schema)
    if schema is False:
        return []
    if schema is True:
        return [view]

    if mode is None:
        mode = _infer_mode_from_values(values)

    view = view.copy()
    view.required.update(schema.required or [])

    mode_forbidden = set()
    if mode and schema.properties:
        for property_name, property_schema in schema.properties.items():
            property_schema = _as_schema(property_schema)
            if property_schema is not False and _annotation_forbidden(property_schema, mode):
                mode_forbidden.add(property_name)
    if mode_forbidden:
        check_schema = schema.copy(deep=True)
        check_schema.required = [key for key in check_schema.required if key not in mode_forbidden]
        view.checks.append(check_schema)
    else:
        view.checks.append(schema)

    if schema.properties is not None:
        if view.allowed is not None:
            view.allowed.update(schema.properties.keys())
        for property_name, property_schema in schema.properties.items():
            if property_schema is False:
                view.forbidden.add(property_name)
                continue
            property_schema = _as_schema(property_schema)
            if _annotation_forbidden(property_schema, mode):
                view.forbidden.add(property_name)
                continue
            schemas = view.property_schemas.setdefault(property_name, [])
            if not _same_schema_list(schemas, property_schema):
                schemas.append(property_schema)
        if schema.additionalProperties is False:
            view.additional_false_sets.append(set(schema.properties.keys()))
    if isinstance(schema.additionalProperties, JsonSchemaObject):
        view.additional_schemas.append(schema.additionalProperties)
    if schema.additionalProperties is not None or schema.patternProperties:
        view.evaluates_additional = True
    if _schema_extra(schema, 'unevaluatedProperties', None) is False:
        view.unevaluated_false = True

    dependent_required = _schema_extra(schema, 'dependentRequired', {}) or {}
    dependencies = _schema_extra(schema, 'dependencies', {}) or {}
    for trigger, required_keys in dependent_required.items():
        if trigger in present_keys:
            view.required.update(required_keys)
    for trigger, dependency in dependencies.items():
        if trigger in present_keys and isinstance(dependency, list):
            view.required.update(dependency)

    min_properties = _schema_extra(schema, 'minProperties', None)
    max_properties = _schema_extra(schema, 'maxProperties', None)
    if min_properties is not None:
        view.min_properties = max(min_properties, view.min_properties or 0)
    if max_properties is not None:
        view.max_properties = min(max_properties, view.max_properties) if view.max_properties is not None else max_properties

    not_schema = _schema_extra(schema, 'not', None)
    if not_schema is not None:
        not_schema = _as_schema(not_schema)
        simple_required = None
        if isinstance(not_schema, JsonSchemaObject):
            required_keys = not_schema.required or []
            has_other_constraints = bool(
                not_schema.properties or not_schema.allOf or not_schema.anyOf or not_schema.oneOf or
                _schema_extra(not_schema, 'not', None) is not None or
                _schema_extra(not_schema, 'if', None) is not None or
                _schema_extra(not_schema, 'dependentRequired', None) is not None
            )
            if len(required_keys) == 1 and not has_other_constraints:
                simple_required = required_keys[0]
        if simple_required is not None:
            view.forbidden.add(simple_required)
        else:
            view.not_checks.append(not_schema)

    views = [view]

    for sub_schema in (schema.allOf or []):
        updated_views = []
        for current_view in views:
            updated_views.extend(_apply_schema_to_view(
                current_view, sub_schema, values, present_keys, closed, mode, depth + 1))
        views = updated_views

    for trigger, dependency in (dict(_schema_extra(schema, 'dependentSchemas', {}) or {})).items():
        if trigger in present_keys:
            updated_views = []
            for current_view in views:
                updated_views.extend(_apply_schema_to_view(
                    current_view, dependency, values, present_keys, closed, mode, depth + 1))
            views = updated_views
    for trigger, dependency in dependencies.items():
        if trigger in present_keys and not isinstance(dependency, list):
            updated_views = []
            for current_view in views:
                updated_views.extend(_apply_schema_to_view(
                    current_view, dependency, values, present_keys, closed, mode, depth + 1))
            views = updated_views

    if_schema = _schema_extra(schema, 'if', None)
    if if_schema is not None:
        condition_result = _evaluate_partial(_as_schema(if_schema), values, present_keys, closed)
        then_schema = _schema_extra(schema, 'then', None)
        else_schema = _schema_extra(schema, 'else', None)
        if condition_result is True:
            branches = [then_schema]
        elif condition_result is False:
            branches = [else_schema]
        else:
            branches = [then_schema, else_schema]
        updated_views = []
        for branch in branches:
            if branch is None or branch is True:
                updated_views.extend(views)
            elif branch is False:
                continue
            else:
                for current_view in views:
                    updated_views.extend(_apply_schema_to_view(
                        current_view, branch, values, present_keys, closed, mode, depth + 1))
        views = updated_views

    if schema.anyOf:
        updated_views = []
        for option in schema.anyOf:
            for current_view in views:
                updated_views.extend(_apply_schema_to_view(
                    current_view, option, values, present_keys, closed, mode, depth + 1))
        views = updated_views

    if schema.oneOf:
        options = list(schema.oneOf)
        updated_views = []
        for option in options:
            for current_view in views:
                option_view = current_view.copy()
                option_view.oneof_checks.append(options)
                updated_views.extend(_apply_schema_to_view(
                    option_view, option, values, present_keys, closed, mode, depth + 1))
        views = updated_views

    for current_view in views:
        current_view.required.difference_update(current_view.forbidden)
    return views


def _view_allows_key(view: _ObjectView, key: str) -> bool:
    if key in view.forbidden:
        return False
    if view.unevaluated_false and not view.evaluates_additional and key not in view.property_schemas:
        return False
    for allowed_set in view.additional_false_sets:
        if key not in allowed_set:
            return False
    if view.allowed is not None and key not in view.allowed:
        return False
    return True


def _validate_view(view: _ObjectView, values, present_keys, closed: bool) -> bool:
    if view.max_properties is not None and len(present_keys) > view.max_properties:
        return False
    if closed and view.min_properties is not None and len(present_keys) < view.min_properties:
        return False
    if view.required - present_keys:
        if closed:
            return False
    for key in view.forbidden:
        if key in present_keys:
            return False
    if view.unevaluated_false and not view.evaluates_additional:
        if set(present_keys) - set(view.property_schemas):
            return False
    for key, schemas in view.property_schemas.items():
        if key not in values:
            continue
        for schema in schemas:
            if _evaluate_partial(schema, values[key], None, True) is False:
                return False
    for check_schema in view.checks:
        if _evaluate_partial(check_schema, values, present_keys, closed) is False:
            return False
    for not_schema in view.not_checks:
        result = _evaluate_partial(not_schema, values, present_keys, closed)
        if result is True:
            return False
    if view.oneof_checks:
        for options in view.oneof_checks:
            results = [_evaluate_partial(option, values, present_keys, closed) for option in options]
            true_count = sum(1 for result in results if result is True)
            unknown_count = sum(1 for result in results if result is None)
            if true_count > 1:
                return False
            if closed:
                if true_count != 1:
                    return False
            elif true_count == 0 and unknown_count == 0:
                return False
    return True


def get_parser(
    parsing_state: JsonSchemaParser,
    value_schema: JsonSchemaObject
) -> CharacterLevelParser:
    if value_schema is None:
        raise Exception("JsonSchemaParser: Value schema is None")
    if value_schema is False:
        return ForceStopParser()
    if value_schema is True:
        value_schema = JsonSchemaParser.ANY_JSON_OBJECT_SCHEMA
    if value_schema.anyOf:
        parsers = []
        for schema in value_schema.anyOf:
            schema = _as_schema(schema)
            if schema is not False and getattr(schema, 'type', None) is None and (
                    value_schema.type == 'object' or value_schema.properties is not None or value_schema.required):
                schema = _merge_object_schemas(value_schema, deepcopy(schema))
            parsers.append(get_parser(parsing_state, schema))
        return UnionParser(parsers)
    if value_schema.allOf:
        merged_schema = deepcopy(value_schema.allOf[0])
        for schema in value_schema.allOf[1:]:
            merged_schema = _merge_object_schemas(merged_schema, deepcopy(schema))
        merged_schema = _merge_object_schemas(value_schema, merged_schema)
        if merged_schema.type == 'object' or merged_schema.properties is not None:
            # Keep the individual allOf entries so that every conditional (for example
            # separate read-mode and write-mode `if` clauses) remains active.  The merged
            # view above only establishes the object's key universe and required fields.
            merged_schema.allOf = [deepcopy(schema) for schema in value_schema.allOf]
            return ObjectParsingState(merged_schema, parsing_state)
        merged_schema.allOf = []
        return get_parser(parsing_state, merged_schema)
    if value_schema.extras and 'const' in value_schema.extras:
        allowed_value = value_schema.extras['const']
        is_string = type(allowed_value) == str
        if allowed_value is None or isinstance(allowed_value, (bool, int, float)):
            allowed_value = json.dumps(allowed_value)
        return StringParsingState(parsing_state, 
                                  [allowed_value], 
                                  require_opening_quote=is_string, 
                                  require_closing_quote=is_string)
    if value_schema.type == "string":
        return StringParsingState(
            parsing_state,
            value_schema.enum,
            require_opening_quote=True,
            min_length=value_schema.minLength,
            max_length=value_schema.maxLength,
            pattern=value_schema.pattern,
        )
    if value_schema.oneOf:
        # We create a combined object schema for each option that includes the information from the parent
        # And then create a UnionParser based on the combined options
        merged_schemas = [_merge_object_schemas(value_schema, option_schema) for option_schema in value_schema.oneOf]
        object_parsing_options = [ObjectParsingState(merged_schema, parsing_state) for merged_schema in merged_schemas]
        return UnionParser(object_parsing_options)
    elif value_schema.type == "object" or (
            value_schema.type is None and
            (value_schema.properties is not None or value_schema.required or value_schema.additionalProperties is not None)):
        return ObjectParsingState(value_schema, parsing_state)
    elif value_schema.type == None and value_schema.ref:
        value_class_name = value_schema.ref.split('/')[-1]
        extras = parsing_state.context.model_class.extras
        # Pydantic V1 and V2 have different names for the definitions field
        if 'definitions' in extras:
            definitions = extras['definitions']
        elif '$defs' in extras:
            definitions = extras['$defs']
        else:
            raise ValueError("No definitions found in schema")
        class_dict = definitions[value_class_name]
        value_schema = JsonSchemaObject(**class_dict)
        return get_parser(parsing_state, value_schema)
    elif value_schema.enum:
        is_numeric = all(isinstance(i, (int, float)) for i in value_schema.enum)
        is_string = all(isinstance(i, (str)) for i in value_schema.enum)
        if is_string:
            return StringParsingState(
            parsing_state,
            value_schema.enum,
            require_opening_quote=True,
        )
        elif is_numeric:
            return StringParsingState(
                parsing_state,
                [json.dumps(i) for i in value_schema.enum],
                require_opening_quote=False,
                require_closing_quote=False,
            )
        else:
            raise Exception("Unsupported enum type " + str(value_schema.enum))
    elif value_schema.type == "integer":
        return NumberParsingState(parsing_state, False)
    elif value_schema.type == "boolean":
        return StringParsingState(
            parsing_state,
            ["true", "false"],
            require_opening_quote=False,
            require_closing_quote=False,
        )
    elif value_schema.type == "null":
        return StringParsingState(
            parsing_state,
            ["null"],
            require_opening_quote=False,
            require_closing_quote=False,
        )
    elif value_schema.type == "number":
        return NumberParsingState(parsing_state, True)
    elif value_schema.type == "array":
        item_schema = value_schema.items or JsonSchemaParser.ANY_JSON_OBJECT_SCHEMA
        return ListParsingState(parsing_state, item_schema, value_schema.minItems, value_schema.maxItems)
    elif isinstance(value_schema.type, list):
        parsers = [get_parser(parsing_state, JsonSchemaObject(type=schema)) for schema in value_schema.type]
        return UnionParser(parsers)
    else:
        raise Exception("Unsupported type " + str(value_schema.type))


class ObjectParsingStage(enum.Enum):
    START_OBJECT = "StartObject"
    PARSING_KEY_OR_END = "ParsingKey"
    PARSING_KEY_VALUE_SEPARATOR = "ParsingKeyValueSeparator"
    PARSING_VALUE = "ParsingValue"
    PARSING_SEPARATOR_OR_END = "ParsingSeparatorOrEnd"
    END_OBJECT = "EndObject"


class ObjectParsingState(BaseParsingState):
    schema_object: JsonSchemaObject
    current_stage: ObjectParsingStage
    existing_keys: List[str]
    current_key: Optional[str]
    is_dictionary: bool

    def __init__(self, schema_object: JsonSchemaObject, root: JsonSchemaParser):
        super().__init__(root)
        self.schema_object = schema_object
        self.current_stage = ObjectParsingStage.START_OBJECT
        self.root = root
        self.existing_keys = []
        self.current_key = None
        # Javascript objects represent both classes and dictionaries, so we need to know which one we are parsing
        self.is_dictionary = self.schema_object.properties is None
        if self.root.context.has_enhanced_objects:
            cache_key = (id(self.schema_object), _tool_mode(self.root.config))
            cached_enhanced = self.root.context.enhanced_cache.get(cache_key)
            if cached_enhanced is None:
                cached_enhanced = _object_needs_constraints(self.schema_object, self.root.config)
                self.root.context.enhanced_cache[cache_key] = cached_enhanced
            self.enhanced = cached_enhanced
        else:
            self.enhanced = False
        if self.enhanced:
            self.property_values: Dict[str, object] = {}
            self.value_buffer: List[str] = []
            self._value_revision = 0
            self._views_cache_key = None
            self._views_cache = None

    def clone(self) -> 'ObjectParsingState':
        clone = ObjectParsingState(self.schema_object, self.root)
        clone.current_stage = self.current_stage
        clone.existing_keys = self.existing_keys[:]
        clone.current_key = self.current_key
        clone.is_dictionary = self.is_dictionary
        if self.enhanced:
            clone.property_values = dict(self.property_values)
            clone.value_buffer = self.value_buffer[:]
            clone._value_revision = self._value_revision
            clone._views_cache_key = self._views_cache_key
            clone._views_cache = self._views_cache
        return clone

    def _invalidate_views(self):
        self._views_cache_key = None
        self._views_cache = None

    def _finalize_value(self):
        if not self.enhanced or self.current_key is None or not self.value_buffer:
            return
        raw_value = ''.join(self.value_buffer)
        try:
            value = json.loads(raw_value)
        except (ValueError, TypeError):
            return
        if self.current_key not in self.property_values or self.property_values[self.current_key] != value:
            self.property_values[self.current_key] = value
            self._value_revision += 1
            self._invalidate_views()

    def _initial_view(self) -> _ObjectView:
        view = _ObjectView(self.is_dictionary)
        if not self.is_dictionary:
            view.allowed.update((self.schema_object.properties or {}).keys())
        return view

    def _refresh_views(self, closed: bool) -> List[_ObjectView]:
        self._finalize_value()
        cache_key = (closed, tuple(self.existing_keys), self._value_revision)
        if self._views_cache_key == cache_key and self._views_cache is not None:
            return self._views_cache
        present_keys = set(self.existing_keys)
        views = _apply_schema_to_view(
            self._initial_view(), self.schema_object, self.property_values, present_keys,
            closed, _tool_mode(self.root.config),
        )
        views = [view for view in views if _validate_view(view, self.property_values, present_keys, closed)]
        self._views_cache_key = cache_key
        self._views_cache = views
        return views

    def _visible_views(self) -> List[_ObjectView]:
        return self._refresh_views(False)

    def _allowed_key_names(self):
        views = self._visible_views()
        if not views:
            return []
        if any(view.allowed is None for view in views):
            return None
        allowed = set()
        for view in views:
            if view.allowed is None:
                return None
            for key in view.allowed:
                if _view_allows_key(view, key):
                    allowed.add(key)
        return allowed

    def _required_keys(self):
        views = self._visible_views()
        if not views:
            return set()
        required = None
        for view in views:
            view_required = set(view.required)
            required = view_required if required is None else required.intersection(view_required)
        return required or set()

    def _can_end_object(self):
        present_keys = set(self.existing_keys)
        return any(not (view.required - present_keys) for view in self._refresh_views(True))

    def _value_schemas_for_key(self, key: str):
        schemas = []
        for view in self._visible_views():
            if not _view_allows_key(view, key):
                continue
            key_schemas = view.property_schemas.get(key)
            if key_schemas:
                candidates = key_schemas
            elif view.additional_schemas:
                candidates = view.additional_schemas
            else:
                candidates = [JsonSchemaParser.ANY_JSON_OBJECT_SCHEMA]
            for schema in candidates:
                if schema is False:
                    continue
                if not _same_schema_list(schemas, schema):
                    schemas.append(schema)
        return schemas

    def add_character(self, new_character: str) -> CharacterLevelParser:
        if new_character.strip() == "":
            # In object scope, whitespaces can be ignored
            return self
        self = self.clone()  # Immutability requirement
        if self.enhanced:
            self._finalize_value()
        if (
            self.current_stage == ObjectParsingStage.START_OBJECT
            and new_character == "{"
        ):
            self.current_stage = ObjectParsingStage.PARSING_KEY_OR_END
        elif self.current_stage == ObjectParsingStage.PARSING_KEY_OR_END:
            if new_character == "}":
                self.current_stage = ObjectParsingStage.END_OBJECT
            if new_character == '"':
                possible_keys = None
                if not self.is_dictionary:
                    if self.enhanced:
                        allowed_keys = self._allowed_key_names()
                        required_keys = self._required_keys()
                        next_required_key = next((key for key in required_keys if key not in self.existing_keys), None)
                        if self.root.config.force_json_field_order and next_required_key:
                            possible_keys = [next_required_key] if allowed_keys is None or next_required_key in allowed_keys else []
                        elif allowed_keys is None:
                            possible_keys = None
                        else:
                            possible_keys = list(allowed_keys.difference(self.existing_keys))
                    else:
                        required_keys = self.schema_object.required or []
                        next_required_key = next((key for key in required_keys if key not in self.existing_keys), None)
                        if self.root.config.force_json_field_order and next_required_key:
                            possible_keys = [next_required_key]
                        else:
                            possible_keys = list(self.schema_object.properties.keys())
                            possible_keys = list(
                                set(possible_keys).difference(self.existing_keys)
                            )
                # We send require_opening_quote=True and then add_character('"') instead of require_opening_quote=False
                # Because there is a difference between "don't need a quote" and "received it before creating the parser"
                key_parser = StringParsingState(
                    self.root, possible_keys, require_opening_quote=True, require_closing_quote=True
                )
                key_parser = key_parser.add_character('"')
                self.root.context.active_parser.object_stack.append(key_parser)
                self.current_stage = ObjectParsingStage.PARSING_KEY_VALUE_SEPARATOR
        elif self.current_stage == ObjectParsingStage.PARSING_KEY_VALUE_SEPARATOR:
            if new_character == ":":
                self.current_stage = ObjectParsingStage.PARSING_VALUE
                self.current_key = self.root.context.active_parser.last_parsed_string
                self.existing_keys.append(self.current_key)
                self.value_buffer = []
                self._invalidate_views()
                if self.enhanced:
                    value_schemas = self._value_schemas_for_key(self.current_key)
                    if not value_schemas:
                        value_parser = ForceStopParser()
                    elif len(value_schemas) == 1:
                        value_parser = get_parser(self.root, value_schemas[0])
                    else:
                        value_parser = UnionParser([get_parser(self.root, schema) for schema in value_schemas])
                    self.root.context.active_parser.object_stack.append(value_parser)
                elif self.is_dictionary:
                    if isinstance(self.schema_object.additionalProperties, JsonSchemaObject):
                        value_schema = self.schema_object.additionalProperties
                    else:
                        value_schema = JsonSchemaParser.ANY_JSON_OBJECT_SCHEMA
                    self.current_key_parser = get_parser(
                        self.root, value_schema
                    )
                    self.root.context.active_parser.object_stack.append(self.current_key_parser)
                    self.current_key_parser = None
                else:
                    value_schema = self.schema_object.properties[self.current_key]
                    self.current_key_parser = get_parser(
                        self.root, value_schema
                    )
                    self.root.context.active_parser.object_stack.append(self.current_key_parser)
                    self.current_key_parser = None
        elif self.current_stage == ObjectParsingStage.PARSING_VALUE:
            # If we recieve a character during parsing value, it means that its the finishing character
            # of the value parser
            if new_character == '"':
                self.current_stage = ObjectParsingStage.PARSING_SEPARATOR_OR_END
            elif new_character == ",":
                self.current_stage = ObjectParsingStage.PARSING_KEY_OR_END
            elif new_character == "}":
                self.current_stage = ObjectParsingStage.END_OBJECT
        elif self.current_stage == ObjectParsingStage.PARSING_SEPARATOR_OR_END:
            if new_character == ",":
                self.current_stage = ObjectParsingStage.PARSING_KEY_OR_END
            elif new_character == "}":
                self.current_stage = ObjectParsingStage.END_OBJECT
        if self.enhanced:
            self._invalidate_views()
        return self

    def get_allowed_characters(self) -> str:
        if self.enhanced:
            return self._get_allowed_characters_enhanced()
        possible_keys = (
            list(self.schema_object.properties.keys())
            if not self.is_dictionary
            else None
        )
        required_keys = self.schema_object.required or []
        can_end = set(self.existing_keys).issuperset(required_keys)
        can_parse_key = self.is_dictionary or set(possible_keys).difference(
            self.existing_keys
        )

        possible_characters = [c for c in WHITESPACE_CHARACTERS]
        if self.current_stage == ObjectParsingStage.START_OBJECT:
            possible_characters.append('{')
        elif self.current_stage == ObjectParsingStage.PARSING_KEY_OR_END:
            if can_end:
                possible_characters.append('}')
            if can_parse_key:
                possible_characters.append('"')
        elif self.current_stage == ObjectParsingStage.PARSING_KEY_VALUE_SEPARATOR:
            possible_characters.append(':')
        elif self.current_stage == ObjectParsingStage.PARSING_VALUE:
            # Sometimes the value parser considers finishing, so it needs to know which continuations are possible
            if can_end:
                possible_characters.append('}')
            if can_parse_key:
                possible_characters.append(',')
        elif self.current_stage == ObjectParsingStage.PARSING_SEPARATOR_OR_END:
            if can_end:
                possible_characters.append('}')
            if can_parse_key:
                possible_characters.append(',')
        return "".join(possible_characters)

    def _get_allowed_characters_enhanced(self) -> str:
        views = self._refresh_views(False)
        if not views:
            return ""
        present_keys = set(self.existing_keys)
        can_end = any(not (view.required - present_keys) for view in views)
        possible_keys = self._allowed_key_names()
        can_parse_key = self.is_dictionary or possible_keys is None or bool(set(possible_keys).difference(self.existing_keys))

        possible_characters = [c for c in WHITESPACE_CHARACTERS]
        if self.current_stage == ObjectParsingStage.START_OBJECT:
            possible_characters.append('{')
        elif self.current_stage == ObjectParsingStage.PARSING_KEY_OR_END:
            if can_end:
                possible_characters.append('}')
            if can_parse_key:
                possible_characters.append('"')
        elif self.current_stage == ObjectParsingStage.PARSING_KEY_VALUE_SEPARATOR:
            possible_characters.append(':')
        elif self.current_stage == ObjectParsingStage.PARSING_VALUE:
            if can_end:
                possible_characters.append('}')
            if can_parse_key:
                possible_characters.append(',')
        elif self.current_stage == ObjectParsingStage.PARSING_SEPARATOR_OR_END:
            if can_end:
                possible_characters.append('}')
            if can_parse_key:
                possible_characters.append(',')
        return "".join(possible_characters)
    
    def can_end(self) -> bool:
        if self.current_stage != ObjectParsingStage.END_OBJECT:
            return False
        if not self.enhanced:
            return True
        return self._can_end_object()


class StringParsingStage:
    START_TOKEN = "StartToken"
    PARSING_STRING = "ParsingString"
    END_TOKEN = "EndToken"


class PrimitiveParsingState(BaseParsingState):
    def __init__(self, root: JsonSchemaParser):
        super().__init__(root)
        self.stage = StringParsingStage.START_TOKEN
        self.parsed_string = ""

    def _clone(self) -> "PrimitiveParsingState":
        raise NotImplementedError()
    
    def add_character(self, new_character: str) -> "PrimitiveParsingState":
        new = self._clone()
        new.parsed_string += new_character
        return new

    def can_end(self) -> bool:
        return True


class NumberParsingState(PrimitiveParsingState):
    def __init__(
        self,
        root: JsonSchemaParser,
        allow_floating_point: bool,
    ):
        super().__init__(root)
        self.allow_floating_point = allow_floating_point
        self.seen_decimal_point = False
        self.seen_whitespace_after_digits = False
        self.seen_exponent = False
        self.seen_digit = False

    def _clone(self) -> "NumberParsingState":
        clone = NumberParsingState(self.root, self.allow_floating_point)
        clone.parsed_string = self.parsed_string
        clone.seen_decimal_point = self.seen_decimal_point
        clone.seen_whitespace_after_digits = self.seen_whitespace_after_digits
        clone.seen_exponent = self.seen_exponent
        clone.seen_digit = self.seen_digit
        return clone
    
    def add_character(self, new_character: str) -> CharacterLevelParser:
        if not self.parsed_string and new_character in WHITESPACE_CHARACTERS:
            return self
        self = cast(NumberParsingState, super().add_character(new_character))
        if new_character in WHITESPACE_CHARACTERS:
            if self.parsed_string:
                self.seen_whitespace_after_digits = True
            return self
        if new_character == ".":
            if not self.parsed_string or len(self.parsed_string) == 1:
                raise LMFormatEnforcerException("Numbers cannot start with a decimal point.")
            if self.seen_decimal_point:
                raise LMFormatEnforcerException("Numbers cannot contain more than two decimal points.")
            self.seen_decimal_point = True
        elif new_character in "eE":
            if self.seen_exponent or not self.seen_digit:
                raise LMFormatEnforcerException("Invalid number format")
            self.seen_exponent = True
        elif new_character.isdigit():
            self.seen_digit = True
        return self

    def get_allowed_characters(self) -> str:
        if self.seen_whitespace_after_digits:
            return WHITESPACE_CHARACTERS
        allowed_characters = "0123456789"
        if not self.parsed_string:
            allowed_characters += "-" + WHITESPACE_CHARACTERS
        if self.parsed_string and len(self.parsed_string) == 1 and self.parsed_string[0] == "0":
            allowed_characters = WHITESPACE_CHARACTERS
        if self.parsed_string and len(self.parsed_string) == 2 and self.parsed_string == "-0":
            allowed_characters = "." + WHITESPACE_CHARACTERS
        if self.parsed_string and self.parsed_string[-1] in "eE":
            allowed_characters += "-+"
        if self.seen_digit and not self.seen_exponent and self.parsed_string[-1].isdigit():
            allowed_characters += "eE"
        if self.allow_floating_point and not self.seen_decimal_point and self.seen_digit and not self.seen_exponent:
            allowed_characters += "."
        if self.parsed_string and self.parsed_string[-1].isdigit():
            allowed_characters += WHITESPACE_CHARACTERS
        return allowed_characters

    def can_end(self) -> bool:
        if self.seen_exponent and self.parsed_string[-1] in "eE+-":
            return False
        return bool(self.parsed_string) and (self.parsed_string[-1].isdigit() or self.seen_whitespace_after_digits)


class StringParsingState(PrimitiveParsingState):
    allowed_strings: List[str]
    parsed_string: str
    seen_closing_quote: bool
    seen_opening_quote: bool
    min_length: Optional[int]
    max_length: Optional[int]
    pattern: Optional[str]
    regex_parser: Optional[RegexParser]

    def __init__(
        self,
        root: JsonSchemaParser,
        allowed_strings: List[str],
        require_opening_quote: bool,
        require_closing_quote: bool = True,
        min_length: Optional[int]=None,
        max_length: Optional[int]=None,
        pattern: Optional[str]=None,
        regex_parser: Optional[RegexParser]=None,
    ):
        super().__init__(root)
        self.allowed_strings = allowed_strings
        self.seen_closing_quote = False
        self.seen_opening_quote = not require_opening_quote
        self.require_closing_quote = require_closing_quote
        self.require_opening_quote = require_opening_quote
        self.min_length = min_length
        self.max_length = max_length
        self.pattern = pattern
        if self.pattern and (self.min_length or self.max_length):
            raise LMFormatEnforcerException("String schema contains both a pattern and a min/max length, which is not currently supported")
        # We implicitly force the string to match the entire regex, so leading ^ and trailing $ are reduntant.
        if self.pattern and self.pattern.startswith("^"):
            self.pattern = self.pattern[1:]
        if self.pattern and self.pattern.endswith("$"):
            self.pattern = self.pattern[:-1]
        self.regex_parser = regex_parser
        if self.pattern and not regex_parser:
            if self.pattern not in self.root.context.regex_parser_cache:
                self.root.context.regex_parser_cache[self.pattern] = RegexParser(self.pattern, self.root.config)
            self.regex_parser = self.root.context.regex_parser_cache[self.pattern]


    def _clone(self) -> "StringParsingState":
        clone = StringParsingState(
            self.root,
            self.allowed_strings,
            self.require_opening_quote,
            self.require_closing_quote,
            self.min_length,
            self.max_length,
            self.pattern,
            self.regex_parser
        )
        clone.parsed_string = self.parsed_string
        clone.seen_closing_quote = self.seen_closing_quote
        clone.seen_opening_quote = self.seen_opening_quote
        return clone

    def add_character(self, new_character: str):
        if (not self.parsed_string or self.seen_closing_quote) and new_character in WHITESPACE_CHARACTERS:
            return self
        self = cast(StringParsingState, super().add_character(new_character))
        if new_character == '"':
            if not self.seen_opening_quote:
                self.seen_opening_quote = True
                self.parsed_string = ""
            else:
                self.seen_closing_quote = True
                self.parsed_string = self.parsed_string[:-1]
        if self.regex_parser and new_character != '"' and self.seen_opening_quote and not self.seen_closing_quote:
            self.regex_parser = self.regex_parser.add_character(new_character)
        if new_character == BACKSLASH:
            # After a backslack we immediately have the escaping character, and if its 'u', we have 4 hex digits
            escaping_character_parsers: List[CharacterLevelParser] = [StringParser(c) for c in BACKSLASH_ESCAPING_CHARACTERS]
            hex_digit_parser: CharacterLevelParser = UnionParser([StringParser(c) for c in "0123456789abcdefABCDEF"])
            unicode_components: List[CharacterLevelParser] = list([StringParser("u")] + [hex_digit_parser] * 4)
            unicode_escape_parser: CharacterLevelParser = SequenceParser(unicode_components)
            json_escaping_parser = UnionParser(escaping_character_parsers + [unicode_escape_parser])
            self.root.context.active_parser.object_stack.append(json_escaping_parser)
        return self

    def get_allowed_characters(self) -> str:
        if not self.seen_opening_quote:
            return '"' + WHITESPACE_CHARACTERS
        if self.seen_closing_quote:
            return WHITESPACE_CHARACTERS
        if self.regex_parser:
            regex_chars = self.regex_parser.get_allowed_characters()
            # We don't currently support regexes with quotes or escaping backslashes, so we remove them from the allowed characters
            regex_chars = regex_chars.replace('"', '').replace(BACKSLASH, '')
            if self.regex_parser.can_end():
                regex_chars += '"'
            return regex_chars
        if self.allowed_strings:
            allowed_continuations = [
                s[len(self.parsed_string) :]
                for s in self.allowed_strings
                if s.startswith(self.parsed_string)
            ]
            allowed_next_characters = [allowed_continuation[0] for allowed_continuation in allowed_continuations if len(allowed_continuation) > 0]
            allowed_next_characters = list(set(allowed_next_characters))
            if self.parsed_string in self.allowed_strings and self.require_closing_quote:
                allowed_next_characters.append('"')
            if (not self.parsed_string) and (not self.seen_opening_quote or not self.require_opening_quote):
                allowed_next_characters.extend(WHITESPACE_CHARACTERS)
            return "".join(allowed_next_characters)
        else:
            if self.min_length is not None and len(self.parsed_string) < self.min_length:
                return self.root.context.alphabet_without_quotes + BACKSLASH
            if self.max_length is not None and len(self.parsed_string) >= self.max_length:
                return '"'
            return self.root.config.alphabet + BACKSLASH

    def can_end(self) -> bool:
        if self.require_closing_quote:
            return self.seen_closing_quote
        else:
            if self.allowed_strings:
                return self.parsed_string in self.allowed_strings
            else:
                return bool(self.parsed_string)


class ListParsingState(PrimitiveParsingState):
    list_member_type: JsonSchemaObject
    seen_list_opener: bool = False
    seen_list_closer: bool = False
    num_items_seen: int = 0

    def __init__(
        self,
        root: JsonSchemaParser,
        list_member_type: JsonSchemaObject,
        min_items: Optional[int],
        max_items: Optional[int],
    ):
        super().__init__(root)
        self.list_member_type = list_member_type
        self.min_items = min_items
        self.max_items = max_items
        default_max = root.config.max_json_array_length
        if self.max_items is None and default_max > 0 and (min_items is None or min_items < default_max):
            self.max_items = default_max

    def _clone(self) -> PrimitiveParsingState:
        new = ListParsingState(self.root, self.list_member_type, self.min_items, self.max_items)
        new.parsed_string = self.parsed_string
        new.num_items_seen = self.num_items_seen
        new.seen_list_opener = self.seen_list_opener
        new.seen_list_closer = self.seen_list_closer
        return new

    def add_character(self, new_character: str) -> "ListParsingState":
        self = cast(ListParsingState, super().add_character(new_character))
        if new_character == "[":
            self.seen_list_opener = True
            if self.max_items == 0:
                # No item may ever start in a zero-length array. Keep this
                # state on top of the stack instead of pushing an item parser,
                # so only whitespace and the closing bracket remain allowed.
                return self
            item_parser = get_parser(self.root, self.list_member_type)
            requires_items = self.min_items is not None and self.min_items > 0
            if requires_items:
                parser_to_push = item_parser
            else:
                # If we don't require items, we can also end immediately, the Union + ForceStopParser combination achieves this
                empty_list_parser = ForceStopParser(allow_whitespace=True)
                if isinstance(item_parser, UnionParser):
                    item_parser.parsers.append(empty_list_parser)
                    parser_to_push = item_parser
                else:
                    parser_to_push = UnionParser([item_parser, empty_list_parser])
            self.root.context.active_parser.object_stack.append(parser_to_push)
        elif new_character == "]":
            self.seen_list_closer = True
        elif new_character == ",":
            if not self.seen_list_closer:
                self.num_items_seen += 1
                
                self.root.context.active_parser.object_stack.append(
                    get_parser(
                        self.root,
                        self.list_member_type,
                    )
                )
        return self

    def get_allowed_characters(self) -> str:
        if not self.seen_list_opener:
            return "[" + WHITESPACE_CHARACTERS
        elif not self.seen_list_closer:
            return self.get_allowed_control_characters() + WHITESPACE_CHARACTERS
        else:
            return ""

    def can_end(self) -> bool:
        return self.seen_list_closer
    
    def get_allowed_control_characters(self):
        num_items = self.num_items_seen
        top_parser = self.root.context.active_parser.object_stack[-1]
        is_on_top = top_parser == self or isinstance(top_parser, UnionParser) and self in top_parser.parsers
        if (not is_on_top) and self.root.context.active_parser.last_non_whitespace_character != "[":
            # If there is an active parser above us, and the last character is not [, 
            # there is an active item parser on the stack that we did not count yet.
            num_items += 1
        control_characters = ""
        has_enough_items = self.min_items is None or num_items >= self.min_items
        can_add_another_item = self.max_items is None or num_items < self.max_items

        if num_items > 0 and can_add_another_item:
            control_characters += ","
        if has_enough_items:
            control_characters += "]"
        return control_characters
    
