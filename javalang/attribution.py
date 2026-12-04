"""
Offline constant attribution for Java annotation parameters.

The security policy in this workspace records log destinations inside Java
annotation parameters (for example ``@LogRoute(destination =
LogDestinations.LOG_DEST)``).  Some parameters are plain literals, some reference
``static final`` constants in the same class, and some reference same-named
constants declared in different packages.  This module builds an explicit,
offline attribution layer on top of the :mod:`javalang` AST:

* every Java source file is parsed with ``javalang.parse.parse`` only;
* package / import / type / constant declarations are indexed;
* each annotation parameter value is attributed to its real declaration,
  following constant chains across files and packages;
* results are classified as ``decidable``, ``external_unresolved``,
  ``ambiguous`` or ``unresolvable``.

The target Java code is never compiled, loaded or executed.  The only
evaluation performed here is small, explicit constant folding of literal
expressions found in the AST.

Command line::

    python -m javalang.attribution fixtures/log-attribution/src \\
        --annotation LogRoute \\
        --json review-report.json --md review-report.md

Programmatic entry point::

    from javalang.attribution import review_path
    report = review_path("fixtures/log-attribution/src",
                         annotation_names=["LogRoute"])
"""

from __future__ import absolute_import, print_function

import argparse
import json
from pathlib import Path

from . import parse as _javalang_parse
from . import tree

SCHEMA_VERSION = "1.0"
TOOL_NAME = "javalang.attribution"

STATUS_DECIDABLE = "decidable"
STATUS_EXTERNAL = "external_unresolved"
STATUS_AMBIGUOUS = "ambiguous"
STATUS_UNRESOLVABLE = "unresolvable"

STATUS_LABELS_ZH = {
    STATUS_DECIDABLE: "可判定",
    STATUS_EXTERNAL: "外部未决符号",
    STATUS_AMBIGUOUS: "导入歧义",
    STATUS_UNRESOLVABLE: "不可静态判定",
}

_STATUS_RANK = {
    STATUS_DECIDABLE: 0,
    STATUS_UNRESOLVABLE: 1,
    STATUS_EXTERNAL: 2,
    STATUS_AMBIGUOUS: 3,
}

# Types implicitly available from ``java.lang`` without an import.  Used only
# to label symbols that cannot be present in the local source index.
JAVA_LANG_TYPES = frozenset([
    "String", "CharSequence", "Object", "Class", "Boolean", "Byte",
    "Character", "Double", "Float", "Integer", "Long", "Short", "Number",
    "Math", "System", "Enum", "Override", "Deprecated",
    "SuppressWarnings", "SafeVarargs", "FunctionalInterface", "StringBuilder",
    "StringBuffer", "Throwable", "Exception", "RuntimeException",
])


# ---------------------------------------------------------------------------
# Literal decoding and source-like rendering
# ---------------------------------------------------------------------------

def _unescape_java_string(text):
    """Decode the Java escape sequences inside a string/char literal body."""
    mapping = {
        "b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r",
        "\"": "\"", "'": "'", "\\": "\\",
    }
    out = []
    index = 0
    while index < len(text):
        char = text[index]
        if char != "\\" or index + 1 >= len(text):
            out.append(char)
            index += 1
            continue
        nxt = text[index + 1]
        if nxt in mapping:
            out.append(mapping[nxt])
            index += 2
        elif nxt == "u" and index + 6 <= len(text):
            try:
                out.append(chr(int(text[index + 2:index + 6], 16)))
                index += 6
            except ValueError:
                out.append("\\")
                index += 1
        else:
            out.append(nxt)
            index += 2
    return "".join(out)


def decode_literal(raw):
    """Return ``(python_value, value_type)`` for a javalang ``Literal.value``."""
    text = (raw or "").strip()
    if text == "true":
        return True, "boolean"
    if text == "false":
        return False, "boolean"
    if text == "null":
        return None, "null"
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return _unescape_java_string(text[1:-1]), "string"
    if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
        return _unescape_java_string(text[1:-1]), "char"

    number = text.replace("_", "")
    lowered = number.lower()

    # Hex/binary literals contain A-F digits, so their trailing letters must
    # not be mistaken for a float suffix; only an optional long suffix L/l.
    if lowered.startswith("0x"):
        if number[-1] in "Ll":
            number = number[:-1]
        return int(number, 16), "int"
    if lowered.startswith("0b"):
        if number[-1] in "Ll":
            number = number[:-1]
        return int(number[2:], 2), "int"

    suffix = ""
    if number and number[-1] in "LlDdFf":
        suffix = number[-1].lower()
        number = number[:-1]
    try:
        if "." in number or suffix in ("d", "f"):
            return float(number), "float"
        if len(number) > 1 and number[0] == "0" and number.isdigit():
            return int(number, 8), "int"
        return int(number), "int"
    except (ValueError, IndexError):
        return text, "literal"


def _jsonable(value):
    if isinstance(value, (str, bool, int, float)) or value is None:
        return value
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return str(value)


def _type_name(type_node):
    if type_node is None:
        return ""
    if isinstance(type_node, str):
        return type_node
    name = getattr(type_node, "name", None) or type(type_node).__name__
    sub_type = getattr(type_node, "sub_type", None)
    if sub_type is not None:
        name = _type_name(sub_type) + "." + name
    dimensions = getattr(type_node, "dimensions", None) or []
    return name + "".join("[]" for _ in dimensions)


def render(node):
    """Best-effort source-like rendering of an AST expression for reports."""
    if node is None:
        return ""
    if isinstance(node, str):
        return node
    if isinstance(node, (list, tuple)):
        return ", ".join(render(item) for item in node)

    if isinstance(node, tree.Literal):
        prefix = "".join(getattr(node, "prefix_operators", []) or [])
        return prefix + node.value

    if isinstance(node, tree.MemberReference):
        prefix = "".join(getattr(node, "prefix_operators", []) or [])
        parts = []
        if getattr(node, "qualifier", None):
            parts.append(node.qualifier)
        if node.member:
            parts.append(node.member)
        for selector in getattr(node, "selectors", []) or []:
            if isinstance(selector, tree.MemberReference):
                if selector.member:
                    parts.append(selector.member)
            else:
                parts.append(render(selector))
        return prefix + ".".join(part for part in parts if part)

    if isinstance(node, tree.MethodInvocation):
        qualifier = getattr(node, "qualifier", None)
        head = (qualifier + ".") if qualifier else ""
        arguments = ", ".join(render(arg) for arg in (node.arguments or []))
        return "%s%s(%s)" % (head, node.member, arguments)

    if isinstance(node, tree.BinaryOperation):
        return "%s %s %s" % (render(node.operandl), node.operator,
                              render(node.operandr))

    if isinstance(node, tree.Cast):
        return "(%s)%s" % (_type_name(node.type), render(node.expression))

    if isinstance(node, tree.ElementArrayValue):
        return "{" + ", ".join(render(item) for item in node.values) + "}"

    if isinstance(node, tree.Annotation):
        element = node.element
        if element is None:
            return "@" + node.name
        if isinstance(element, list):
            pairs = ", ".join("%s = %s" % (pair.name, render(pair.value))
                              for pair in element)
            return "@%s(%s)" % (node.name, pairs)
        return "@%s(%s)" % (node.name, render(element))

    if isinstance(node, tree.ClassReference):
        return _type_name(node.type) + ".class"

    return type(node).__name__


def _position_pair(position):
    if position is None:
        return None, None
    return getattr(position, "line", None), getattr(position, "column", None)


def _format_value(value):
    return json.dumps(_jsonable(value), ensure_ascii=False)


# ---------------------------------------------------------------------------
# Index records
# ---------------------------------------------------------------------------

class FileRecord(object):
    def __init__(self, rel_path, text):
        self.rel_path = rel_path
        self.text = text
        self.cu = None
        self.parse_error = None
        self.package = None
        self.imports = []
        self.type_records = []


class TypeRecord(object):
    def __init__(self, name, fqn, kind, file_record, position, node, owner):
        self.name = name
        self.simple_name = name
        self.fqn = fqn
        self.kind = kind
        self.file_record = file_record
        self.rel_path = file_record.rel_path
        self.line, self.column = _position_pair(position)
        self.node = node
        self.owner = owner
        self.owner_fqn = owner.fqn if owner is not None else None
        self.children = []


class MemberRecord(object):
    """A field/constant or enum constant that can back an annotation value."""

    def __init__(self, kind, name, owner_type, modifiers, type_name,
                 initializer, position):
        self.kind = kind
        self.name = name
        self.owner = owner_type
        self.owner_fqn = owner_type.fqn
        self.rel_path = owner_type.rel_path
        self.modifiers = frozenset(modifiers or [])
        self.type_name = type_name
        self.initializer = initializer
        self.line, self.column = _position_pair(position)
        self.uid = (owner_type.fqn, name, self.rel_path, self.line)


class AnnotationElementRecord(object):
    def __init__(self, name, return_type, default, position):
        self.name = name
        self.return_type = return_type
        self.default = default
        self.position = position
        self.line, self.column = _position_pair(position)


class Site(object):
    """An annotation usage attached to a declaration."""

    def __init__(self, annotation, target_kind, target_name, target_fqn,
                 target_file, target_line, enclosing_type):
        self.annotation = annotation
        self.target_kind = target_kind
        self.target_name = target_name
        self.target_fqn = target_fqn
        self.target_file = target_file
        self.target_line = target_line
        self.enclosing_type = enclosing_type


def type_ref(record):
    return {
        "kind": record.kind,
        "fqn": record.fqn,
        "name": record.name,
        "package": record.fqn.rsplit(".", 1)[0] if "." in record.fqn else None,
        "file": record.rel_path,
        "line": record.line,
        "column": record.column,
    }


def member_ref(record):
    return {
        "kind": record.kind,
        "fqn": record.owner_fqn + "." + record.name,
        "owner_fqn": record.owner_fqn,
        "name": record.name,
        "type": record.type_name,
        "modifiers": sorted(record.modifiers),
        "file": record.rel_path,
        "line": record.line,
        "column": record.column,
    }


# ---------------------------------------------------------------------------
# Workspace index
# ---------------------------------------------------------------------------

class Workspace(object):
    """Parsed Java sources plus the offline declaration index."""

    def __init__(self, root_label="<sources>"):
        self.root_label = root_label
        self.files = []
        self.files_by_rel = {}
        self.types_by_fqn = {}
        self.top_level_by_simple = {}
        self.top_level_by_package = {}
        self.members = {}
        self.annotation_elements = {}
        self.parse_errors = []

    @classmethod
    def from_sources(cls, sources, root_label="<sources>"):
        """Build a workspace from ``(rel_path, source_text)`` pairs."""
        workspace = cls(root_label=root_label)
        for rel_path, text in sorted(sources, key=lambda item: item[0]):
            file_record = FileRecord(rel_path, text)
            workspace.files.append(file_record)
            workspace.files_by_rel[rel_path] = file_record
            try:
                file_record.cu = _javalang_parse.parse(text)
            except Exception as exc:  # parsing must not abort the review
                file_record.parse_error = "%s: %s" % (type(exc).__name__, exc)
                workspace.parse_errors.append({
                    "file": rel_path,
                    "error": file_record.parse_error,
                })

        for file_record in workspace.files:
            if file_record.cu is not None:
                workspace._index_file(file_record)
        return workspace

    @classmethod
    def from_root(cls, root, encoding="utf-8"):
        root_path = Path(root)
        if not root_path.exists():
            raise FileNotFoundError(str(root_path))
        if root_path.is_file():
            sources = [(root_path.name,
                        root_path.read_text(encoding=encoding))]
            label = str(root_path)
        else:
            java_files = sorted(path for path in root_path.rglob("*.java")
                                if path.is_file())
            sources = []
            for java_file in java_files:
                rel_path = java_file.relative_to(root_path).as_posix()
                sources.append((rel_path,
                               java_file.read_text(encoding=encoding)))
            label = str(root_path)
        return cls.from_sources(sources, root_label=label)

    def _index_file(self, file_record):
        cu = file_record.cu
        package = getattr(cu, "package", None)
        file_record.package = package.name if package is not None else None
        file_record.imports = list(cu.imports or [])
        for type_node in cu.types or []:
            self._index_type(type_node, file_record.package, None,
                             file_record, [type_node.name])

    @staticmethod
    def _type_kind(node):
        if isinstance(node, tree.AnnotationDeclaration):
            return "annotation"
        if isinstance(node, tree.EnumDeclaration):
            return "enum"
        if isinstance(node, tree.InterfaceDeclaration):
            return "interface"
        return "class"

    @staticmethod
    def _body_members(type_node):
        body = getattr(type_node, "body", None)
        if body is None:
            return []
        if isinstance(body, list):
            return body
        return getattr(body, "declarations", []) or []

    def _index_type(self, node, package, owner, file_record, name_chain):
        kind = self._type_kind(node)
        fqn = ".".join(([package] if package else []) + name_chain)
        position = getattr(node, "_position", None)
        record = TypeRecord(node.name, fqn, kind, file_record, position,
                            node, owner)
        file_record.type_records.append(record)
        self.types_by_fqn.setdefault(fqn, []).append(record)
        if owner is None:
            self.top_level_by_simple.setdefault(node.name, []).append(record)
            self.top_level_by_package.setdefault(package or "", []).append(record)
        else:
            owner.children.append(record)

        if kind == "annotation":
            elements = {}
            for member in self._body_members(node):
                if isinstance(member, tree.AnnotationMethod):
                    elements[member.name] = AnnotationElementRecord(
                        member.name, _type_name(member.return_type),
                        member.default, getattr(member, "_position", None))
            if elements:
                self.annotation_elements[fqn] = elements

        for member in self._body_members(node):
            if isinstance(member, tree.FieldDeclaration):
                self._index_field(member, record)

        if isinstance(node, tree.EnumDeclaration) and getattr(node, "body", None):
            for constant in node.body.constants or []:
                constant_position = getattr(constant, "_position", None) or position
                member_record = MemberRecord(
                    "enum_constant", constant.name, record,
                    modifiers=getattr(constant, "modifiers", None) or set(),
                    type_name=record.simple_name,
                    initializer=None,
                    position=constant_position)
                self.members.setdefault((record.fqn, constant.name), []).append(
                    member_record)

        for member in self._body_members(node):
            if isinstance(member, tree.TypeDeclaration):
                self._index_type(member, package, record, file_record,
                                 name_chain + [member.name])

    def _index_field(self, field_declaration, owner_type):
        position = getattr(field_declaration, "_position", None)
        type_name = _type_name(field_declaration.type)
        for declarator in field_declaration.declarators or []:
            declarator_position = getattr(declarator, "_position", None) or position
            member_record = MemberRecord(
                "field", declarator.name, owner_type,
                modifiers=field_declaration.modifiers or set(),
                type_name=type_name,
                initializer=declarator.initializer,
                position=declarator_position)
            self.members.setdefault((owner_type.fqn, declarator.name), []).append(
                member_record)


# ---------------------------------------------------------------------------
# Import context and name resolution
# ---------------------------------------------------------------------------

class ImportContext(object):
    def __init__(self, file_record):
        self.single_types = {}
        self.static_members = {}
        self.wildcard_packages = []
        self.static_wildcard_owners = []
        for imp in file_record.imports:
            if imp.static and imp.wildcard:
                self.static_wildcard_owners.append(imp.path)
            elif imp.static:
                if "." in imp.path:
                    owner_fqn, member_name = imp.path.rsplit(".", 1)
                else:
                    owner_fqn, member_name = "", imp.path
                self.static_members.setdefault(member_name, []).append(
                    (owner_fqn, imp))
            elif imp.wildcard:
                self.wildcard_packages.append(imp.path)
            else:
                simple = imp.path.rsplit(".", 1)[-1] if "." in imp.path else imp.path
                self.single_types[simple] = imp


class Resolver(object):
    """Resolves javalang expression nodes to indexed declarations."""

    def __init__(self, workspace):
        self.ws = workspace
        self._contexts = {}

    def context(self, file_record):
        if file_record.rel_path not in self._contexts:
            self._contexts[file_record.rel_path] = ImportContext(file_record)
        return self._contexts[file_record.rel_path]

    # -- type names --------------------------------------------------------

    def resolve_type_name(self, text, file_record):
        """Resolve a dotted type name as written in one compilation unit.

        Returns a dict with ``status`` in
        ``resolved/external_unresolved/ambiguous/unresolved``.
        """
        text = (text or "").strip()
        if not text:
            return {"status": "unresolved", "candidates": [],
                    "external_symbols": [], "reason": "empty_type_name"}

        exact = self.ws.types_by_fqn.get(text)
        if exact:
            return {"status": "resolved",
                    "candidates": exact,
                    "external_symbols": [], "reason": "exact_fqn"}

        context = self.context(file_record)
        parts = text.split(".")
        head = parts[0]
        rest = parts[1:]

        head_records = []
        external_head = None
        explicit_import = context.single_types.get(head)

        if explicit_import is not None:
            imported_fqn = explicit_import.path
            imported_records = self.ws.types_by_fqn.get(imported_fqn)
            if imported_records:
                head_records = list(imported_records)
            else:
                external_head = imported_fqn
        else:
            package = file_record.package or ""
            for record in self.ws.top_level_by_package.get(package, []):
                if record.name == head:
                    head_records.append(record)
            for package_name in context.wildcard_packages:
                for record in self.ws.top_level_by_package.get(package_name, []):
                    if record.name == head:
                        head_records.append(record)
            if head in JAVA_LANG_TYPES:
                external_head = "java.lang." + head

            deduped = []
            seen_fqns = set()
            for record in head_records:
                if record.fqn not in seen_fqns:
                    seen_fqns.add(record.fqn)
                    deduped.append(record)
            head_records = deduped

        if external_head is not None and not head_records:
            symbol = ".".join([external_head] + rest)
            return {"status": STATUS_EXTERNAL,
                    "candidates": [],
                    "external_symbols": [symbol],
                    "reason": "imported_or_jdk_type_not_indexed"}

        if not head_records:
            if len(parts) > 1:
                return {"status": STATUS_EXTERNAL,
                        "candidates": [],
                        "external_symbols": [text],
                        "reason": "qualified_symbol_not_in_local_sources"}
            return {"status": "unresolved", "candidates": [],
                    "external_symbols": [], "reason": "simple_type_not_found"}

        distinct_fqns = {record.fqn for record in head_records}
        if len(distinct_fqns) > 1:
            return {"status": STATUS_AMBIGUOUS,
                    "candidates": head_records,
                    "external_symbols": [],
                    "reason": "same_simple_type_via_multiple_imports"}

        current = head_records
        for segment in rest:
            next_records = []
            for record in current:
                for child in record.children:
                    if child.name == segment:
                        next_records.append(child)
            if not next_records:
                return {"status": "unresolved", "candidates": current,
                        "external_symbols": [],
                        "reason": "nested_type_not_found:" + segment}
            current = next_records

        return {"status": "resolved", "candidates": current,
                "external_symbols": [], "reason": "name_resolved"}

    # -- annotation parameter values --------------------------------------

    def attribute_value(self, node, file_record, enclosing_type,
                        parameter_name, parameter_position,
                        parameter_file=None):
        line, column = _position_pair(parameter_position)
        trace = [{
            "step": "annotation_parameter",
            "parameter": parameter_name,
            "expression": render(node),
            "file": parameter_file or file_record.rel_path,
            "line": line,
            "column": column,
        }]
        result = self.eval_node(node, file_record, enclosing_type, trace, set())
        result["trace"] = trace
        return result

    def evaluate_member_standalone(self, member_record):
        trace = []
        result = self.attribute_member(member_record, trace, set())
        result["trace"] = trace
        return result

    def eval_node(self, node, file_record, enclosing_type, trace, seen):
        if isinstance(node, tree.Literal):
            value, value_type = decode_literal(node.value)
            prefixes = getattr(node, "prefix_operators", []) or []
            if prefixes:
                value = self._apply_prefix(prefixes, value)
            trace.append({
                "step": "literal",
                "expression": render(node),
                "value": _jsonable(value),
                "value_type": value_type,
            })
            return self._ok(value, value_type)

        if isinstance(node, tree.MemberReference):
            return self.eval_member_reference(
                node, file_record, enclosing_type, trace, seen)

        if isinstance(node, tree.BinaryOperation):
            return self.eval_binary(
                node, file_record, enclosing_type, trace, seen)

        if isinstance(node, tree.Cast):
            return self.eval_node(node.expression, file_record, enclosing_type,
                                  trace, seen)

        if isinstance(node, tree.ElementArrayValue):
            child_results = [
                self.eval_node(item, file_record, enclosing_type, trace, seen)
                for item in node.values
            ]
            trace.append({"step": "array", "expression": render(node)})
            if all(item["status"] == STATUS_DECIDABLE for item in child_results):
                return self._ok([item.get("value") for item in child_results],
                                "array")
            return self._worst(child_results,
                               "array_element_not_decidable")

        if isinstance(node, tree.Annotation):
            return self._fail(STATUS_UNRESOLVABLE,
                              "nested_annotation_value")

        if isinstance(node, (tree.MethodInvocation, tree.SuperMethodInvocation,
                             tree.Invocation, tree.Creator)):
            trace.append({"step": "runtime_expression",
                          "expression": render(node)})
            return self._fail(STATUS_UNRESOLVABLE,
                              "runtime_expression_not_constant")

        if isinstance(node, tree.TernaryExpression):
            return self._fail(STATUS_UNRESOLVABLE,
                              "ternary_expression_not_folded")

        if isinstance(node, tree.ClassReference):
            return self._fail(STATUS_UNRESOLVABLE, "class_literal")

        return self._fail(STATUS_UNRESOLVABLE,
                          "unsupported_expression:" + type(node).__name__)

    @staticmethod
    def _apply_prefix(prefixes, value):
        for operator in prefixes:
            if operator == "-":
                value = -value
            elif operator == "+":
                value = +value
            elif operator == "!" and isinstance(value, bool):
                value = not value
            elif operator == "~" and isinstance(value, int):
                value = ~value
        return value

    def eval_member_reference(self, node, file_record, enclosing_type,
                             trace, seen):
        qualifier = node.qualifier or ""
        name = node.member or ""
        parts = [part for part in (qualifier.split(".") if qualifier else [])
                 if part] + ([name] if name else [])
        dotted = ".".join(parts)
        line, column = _position_pair(getattr(node, "_position", None))
        trace.append({
            "step": "reference",
            "expression": render(node),
            "symbol": dotted,
            "file": file_record.rel_path,
            "line": line,
            "column": column,
        })

        if len(parts) == 1:
            candidates, external_symbols = self._bare_members(
                name, file_record, enclosing_type)
            qualifier_result = None
        else:
            candidates, external_symbols, qualifier_result = self._qualified_members(
                parts, file_record)

        if not candidates:
            if external_symbols:
                return self._fail(STATUS_EXTERNAL,
                                  "external_symbol_not_in_index",
                                  external_symbols=sorted(set(external_symbols)))
            if (qualifier_result is not None and
                    qualifier_result["status"] == STATUS_AMBIGUOUS):
                return self._fail(STATUS_AMBIGUOUS,
                                  "ambiguous_qualifier_type",
                                  candidates=[type_ref(record)
                                              for record in qualifier_result["candidates"]])
            reason = "member_declaration_not_found"
            if qualifier_result is not None:
                reason = qualifier_result.get("reason") or reason
            return self._fail(STATUS_UNRESOLVABLE, reason)

        distinct = self._dedupe_members(candidates)
        if len(distinct) > 1:
            return self._ambiguous_members(distinct)
        return self.attribute_member(distinct[0], trace, seen)

    def _bare_members(self, name, file_record, enclosing_type):
        context = self.context(file_record)
        candidates = []
        external = []
        if enclosing_type is not None:
            candidates.extend(
                self.ws.members.get((enclosing_type.fqn, name), []))
        for owner_fqn, import_record in context.static_members.get(name, []):
            declared = self.ws.members.get((owner_fqn, name), [])
            if declared:
                candidates.extend(declared)
            else:
                external.append(import_record.path)
        for owner_fqn in context.static_wildcard_owners:
            candidates.extend(self.ws.members.get((owner_fqn, name), []))
        return self._dedupe_members(candidates), external

    def _qualified_members(self, parts, file_record):
        qualifier_text = ".".join(parts[:-1])
        member_name = parts[-1]
        qualifier_result = self.resolve_type_name(qualifier_text, file_record)
        if qualifier_result["status"] == STATUS_EXTERNAL:
            full_symbol = ".".join(parts)
            qualifier_symbols = qualifier_result.get("external_symbols") or []
            if qualifier_symbols:
                symbols = sorted({
                    symbol + "." + member_name
                    for symbol in qualifier_symbols
                })
            else:
                symbols = [full_symbol]
            return [], sorted(set(symbols)), qualifier_result
        if qualifier_result["status"] in (STATUS_AMBIGUOUS, "unresolved"):
            candidates = []
            for type_record in qualifier_result["candidates"]:
                candidates.extend(
                    self.ws.members.get((type_record.fqn, member_name), []))
            return self._dedupe_members(candidates), [], qualifier_result
        candidates = []
        for type_record in qualifier_result["candidates"]:
            candidates.extend(
                self.ws.members.get((type_record.fqn, member_name), []))
        return self._dedupe_members(candidates), [], qualifier_result

    @staticmethod
    def _dedupe_members(records):
        unique = []
        seen_uids = set()
        for record in records:
            if record.uid not in seen_uids:
                seen_uids.add(record.uid)
                unique.append(record)
        return unique

    def _ambiguous_members(self, records):
        candidates = []
        for record in records:
            candidate = member_ref(record)
            evaluation = self.evaluate_member_standalone(record)
            candidate["evaluation"] = {
                "status": evaluation["status"],
                "value": evaluation.get("value"),
                "value_type": evaluation.get("value_type"),
                "reason": evaluation.get("reason"),
            }
            candidate["chain"] = evaluation.get("trace", [])
            candidates.append(candidate)
        return self._fail(STATUS_AMBIGUOUS,
                          "multiple_candidate_declarations",
                          candidates=candidates)

    def attribute_member(self, record, trace, seen):
        if record.uid in seen:
            return self._fail(STATUS_UNRESOLVABLE,
                              "cyclic_constant_reference")
        trace.append(self._declaration_hop(record))

        if record.kind == "enum_constant":
            return self._ok("%s.%s" % (record.owner_fqn, record.name),
                            "enum_constant")

        if record.initializer is None:
            return self._fail(STATUS_UNRESOLVABLE,
                              "field_has_no_constant_initializer")

        declaring_file = self.ws.files_by_rel.get(record.rel_path)
        if declaring_file is None:
            return self._fail(STATUS_UNRESOLVABLE,
                              "declaring_file_not_indexed")

        next_seen = set(seen)
        next_seen.add(record.uid)
        return self.eval_node(record.initializer, declaring_file,
                              record.owner, trace, next_seen)

    @staticmethod
    def _declaration_hop(record):
        hop = {
            "step": "declaration",
            "kind": record.kind,
            "fqn": record.owner_fqn + "." + record.name,
            "owner_fqn": record.owner_fqn,
            "name": record.name,
            "type": record.type_name,
            "modifiers": sorted(record.modifiers),
            "file": record.rel_path,
            "line": record.line,
            "column": record.column,
        }
        if record.initializer is not None:
            hop["initializer"] = render(record.initializer)
        return hop

    def eval_binary(self, node, file_record, enclosing_type, trace, seen):
        left = self.eval_node(node.operandl, file_record, enclosing_type,
                              trace, seen)
        right = self.eval_node(node.operandr, file_record, enclosing_type,
                               trace, seen)
        trace.append({"step": "fold", "expression": render(node),
                      "operator": node.operator})

        if left["status"] == STATUS_DECIDABLE and right["status"] == STATUS_DECIDABLE:
            left_value = left.get("value")
            right_value = right.get("value")
            operator = node.operator
            try:
                if operator == "+":
                    if isinstance(left_value, str) or isinstance(right_value, str):
                        value = self._java_concat(left_value, right_value)
                        value_type = "string"
                    else:
                        value = left_value + right_value
                        value_type = ("float" if isinstance(value, float)
                                       else "int")
                elif operator == "-":
                    value = left_value - right_value
                    value_type = "float" if isinstance(value, float) else "int"
                elif operator == "*":
                    value = left_value * right_value
                    value_type = "float" if isinstance(value, float) else "int"
                elif operator == "/":
                    value = self._java_divide(left_value, right_value)
                    value_type = "float" if isinstance(value, float) else "int"
                elif operator == "%":
                    value = left_value % right_value
                    value_type = "float" if isinstance(value, float) else "int"
                elif operator == "==":
                    value = left_value == right_value
                    value_type = "boolean"
                elif operator == "!=":
                    value = left_value != right_value
                    value_type = "boolean"
                else:
                    return self._worst([left, right],
                                       "unsupported_operator:" + str(operator))
                trace[-1]["value"] = _jsonable(value)
                return self._ok(value, value_type)
            except (TypeError, ZeroDivisionError):
                return self._worst([left, right],
                                   "constant_fold_failed")

        return self._worst([left, right], "operand_not_decidable")

    @staticmethod
    def _java_concat(left, right):
        def to_java_string(value):
            if value is None:
                return "null"
            if isinstance(value, bool):
                return "true" if value else "false"
            return str(value)
        if isinstance(left, str) and isinstance(right, str):
            return left + right
        return to_java_string(left) + to_java_string(right)

    @staticmethod
    def _java_divide(left, right):
        if isinstance(left, int) and isinstance(right, int):
            quotient = abs(left) // abs(right)
            if (left < 0) != (right < 0):
                quotient = -quotient
            return quotient
        return left / right

    @staticmethod
    def _ok(value, value_type):
        return {"status": STATUS_DECIDABLE, "value": _jsonable(value),
                "value_type": value_type, "reason": None}

    @staticmethod
    def _fail(status, reason, **extra):
        result = {"status": status, "value": None, "value_type": None,
                  "reason": reason}
        result.update(extra)
        return result

    @staticmethod
    def _worst(results, reason):
        status = STATUS_DECIDABLE
        for item in results:
            if _STATUS_RANK.get(item["status"], 0) > _STATUS_RANK[status]:
                status = item["status"]
        return {"status": status, "value": None, "value_type": None,
                "reason": reason}


# ---------------------------------------------------------------------------
# Annotation site traversal and report assembly
# ---------------------------------------------------------------------------

def _body_members(type_node):
    return Workspace._body_members(type_node)


def iter_sites(file_record):
    """Yield ``Site`` objects for every annotation attached to a declaration."""
    cu = file_record.cu
    package = getattr(cu, "package", None)
    if package is not None:
        for annotation in getattr(package, "annotations", None) or []:
            yield Site(annotation, "package", package.name or "<default>",
                       package.name, file_record.rel_path,
                       _position_pair(getattr(package, "_position", None))[0],
                       None)

    for type_record in file_record.type_records:
        if type_record.owner_fqn is None:
            for site in _sites_for_type(type_record):
                yield site


def _sites_for_type(type_record):
    node = type_record.node

    for annotation in getattr(node, "annotations", None) or []:
        yield Site(annotation, "type", type_record.simple_name,
                   type_record.fqn, type_record.rel_path, type_record.line,
                   type_record)

    for member in _body_members(node):
        if isinstance(member, tree.FieldDeclaration):
            names = ", ".join(declarator.name
                              for declarator in (member.declarators or []))
            for annotation in getattr(member, "annotations", None) or []:
                yield Site(annotation, "field", names,
                           type_record.fqn + "." + names,
                           type_record.rel_path,
                           _position_pair(getattr(member, "_position", None))[0],
                           type_record)

        elif isinstance(member, (tree.MethodDeclaration,
                                 tree.ConstructorDeclaration)):
            for annotation in getattr(member, "annotations", None) or []:
                yield Site(annotation, "method", member.name,
                           type_record.fqn + "." + member.name,
                           type_record.rel_path,
                           _position_pair(getattr(member, "_position", None))[0],
                           type_record)
            for parameter in member.parameters or []:
                for annotation in getattr(parameter, "annotations", None) or []:
                    yield Site(
                        annotation, "parameter",
                        "%s(%s)" % (member.name, parameter.name),
                        type_record.fqn + "." + member.name + "." + parameter.name,
                        type_record.rel_path,
                        _position_pair(getattr(parameter, "_position", None))[0],
                        type_record)

        elif isinstance(member, tree.AnnotationMethod):
            for annotation in getattr(member, "annotations", None) or []:
                yield Site(annotation, "annotation_element", member.name,
                           type_record.fqn + "." + member.name,
                           type_record.rel_path,
                           _position_pair(getattr(member, "_position", None))[0],
                           type_record)

        elif isinstance(member, tree.EnumConstantDeclaration):
            for annotation in getattr(member, "annotations", None) or []:
                yield Site(annotation, "enum_constant", member.name,
                           type_record.fqn + "." + member.name,
                           type_record.rel_path,
                           _position_pair(getattr(member, "_position", None))[0],
                           type_record)

    if isinstance(node, tree.EnumDeclaration) and getattr(node, "body", None):
        for constant in node.body.constants or []:
            for annotation in getattr(constant, "annotations", None) or []:
                yield Site(annotation, "enum_constant", constant.name,
                           type_record.fqn + "." + constant.name,
                           type_record.rel_path, type_record.line,
                           type_record)

    for child in type_record.children:
        for site in _sites_for_type(child):
            yield site


def _extract_parameters(annotation):
    element = annotation.element
    if element is None:
        return []
    if isinstance(element, list):
        return [(pair.name, pair.value, getattr(pair, "_position", None),
                 "explicit") for pair in element]
    return [("value", element, getattr(annotation, "_position", None),
             "explicit_single")]


def _normalize_filter(names):
    if not names:
        return None
    return {name for name in names if name}


def _annotation_matches(as_written, annotation_dict, wanted_names):
    wanted = set(wanted_names or [])
    if not wanted:
        return True
    if as_written in wanted or as_written.split(".")[-1] in wanted:
        return True
    for candidate in annotation_dict.get("candidates", []):
        if candidate.get("fqn") in wanted or candidate.get("name") in wanted:
            return True
    for symbol in annotation_dict.get("external_symbols", []):
        if symbol in wanted or symbol.split(".")[-1] in wanted:
            return True
    return False


def annotation_resolution_dict(as_written, resolution):
    return {
        "as_written": as_written,
        "status": resolution["status"],
        "candidates": [type_ref(record)
                       for record in resolution.get("candidates", [])],
        "external_symbols": resolution.get("external_symbols", []),
        "reason": resolution.get("reason"),
    }


def _build_finding(number, file_record, site, annotation_dict, parameter_name,
                   parameter_node, parameter_position, via, attribution,
                   parameter_file=None):
    ann_position = getattr(site.annotation, "_position", None)
    ann_line, ann_column = _position_pair(ann_position)
    param_line, param_column = _position_pair(parameter_position)
    return {
        "id": "F%04d" % number,
        "file": file_record.rel_path,
        "line": ann_line,
        "column": ann_column,
        "annotation_expression": render(site.annotation),
        "annotation": annotation_dict,
        "target": {
            "kind": site.target_kind,
            "name": site.target_name,
            "fqn": site.target_fqn,
            "file": site.target_file,
            "line": site.target_line,
        },
        "parameter": {
            "name": parameter_name,
            "via": via,
            "expression": render(parameter_node),
            "file": parameter_file or file_record.rel_path,
            "line": param_line,
            "column": param_column,
        },
        "status": attribution["status"],
        "attribution": attribution,
    }


def _build_collisions(workspace, resolver):
    member_groups = {}
    for (owner_fqn, member_name), records in workspace.members.items():
        for record in records:
            member_groups.setdefault(member_name, {})[owner_fqn] = record

    same_name_members = []
    for member_name in sorted(member_groups):
        owners = member_groups[member_name]
        if len(owners) < 2:
            continue
        declarations = []
        for owner_fqn in sorted(owners):
            record = owners[owner_fqn]
            item = member_ref(record)
            evaluation = resolver.evaluate_member_standalone(record)
            item["resolved_value"] = evaluation.get("value")
            item["value_type"] = evaluation.get("value_type")
            item["status"] = evaluation["status"]
            declarations.append(item)
        same_name_members.append({
            "name": member_name,
            "declaration_count": len(declarations),
            "declarations": declarations,
        })

    annotation_groups = {}
    for fqn, records in workspace.types_by_fqn.items():
        for record in records:
            if record.kind == "annotation":
                annotation_groups.setdefault(record.simple_name, []).append(
                    type_ref(record))
    same_name_annotations = []
    for simple_name in sorted(annotation_groups):
        declarations = annotation_groups[simple_name]
        distinct_fqns = {item["fqn"] for item in declarations}
        if len(distinct_fqns) > 1:
            same_name_annotations.append({
                "simple_name": simple_name,
                "declaration_count": len(distinct_fqns),
                "declarations": sorted(declarations, key=lambda item: item["fqn"]),
            })

    return {
        "same_name_members": same_name_members,
        "same_name_annotations": same_name_annotations,
    }


def analyze_workspace(workspace, annotation_names=None,
                      parameter_names=None, include_defaults=True):
    """Attribute every (filtered) annotation parameter in ``workspace``."""
    annotation_filter = _normalize_filter(annotation_names)
    parameter_filter = set(parameter_names or [])
    resolver = Resolver(workspace)

    findings = []
    sites_scanned = 0

    for file_record in workspace.files:
        if file_record.cu is None:
            continue
        for site in iter_sites(file_record):
            sites_scanned += 1
            annotation = site.annotation
            annotation_resolution = resolver.resolve_type_name(
                annotation.name, file_record)
            annotation_dict = annotation_resolution_dict(
                annotation.name, annotation_resolution)

            if annotation_filter and not _annotation_matches(
                    annotation.name, annotation_dict, annotation_filter):
                continue

            parameters = [
                (name, node, position, via, file_record, site.enclosing_type)
                for name, node, position, via in _extract_parameters(annotation)
            ]

            if include_defaults and annotation_resolution["status"] == "resolved":
                given_names = {item[0] for item in parameters}
                for type_record in annotation_resolution["candidates"]:
                    elements = workspace.annotation_elements.get(
                        type_record.fqn, {})
                    for element_name, element in elements.items():
                        if (element_name not in given_names and
                                element.default is not None):
                            parameters.append((
                                element_name, element.default,
                                element.position, "annotation_default",
                                type_record.file_record, type_record))

            for (parameter_name, parameter_node, parameter_position, via,
                 value_file, value_enclosing) in parameters:
                if parameter_filter and parameter_name not in parameter_filter:
                    continue
                attribution = resolver.attribute_value(
                    parameter_node, value_file, value_enclosing,
                    parameter_name, parameter_position,
                    parameter_file=value_file.rel_path)
                findings.append(_build_finding(
                    len(findings) + 1, file_record, site, annotation_dict,
                    parameter_name, parameter_node, parameter_position,
                    via, attribution, parameter_file=value_file.rel_path))

    parameter_status = {status: 0 for status in STATUS_LABELS_ZH}
    annotation_status = {}
    for finding in findings:
        status = finding["status"]
        parameter_status[status] = parameter_status.get(status, 0) + 1
        ann_status = finding["annotation"]["status"]
        annotation_status[ann_status] = annotation_status.get(ann_status, 0) + 1

    report = {
        "schema": "%s/report-v%s" % (TOOL_NAME, SCHEMA_VERSION),
        "tool": TOOL_NAME,
        "schema_version": SCHEMA_VERSION,
        "source_root": workspace.root_label,
        "counts": {
            "java_files": len(workspace.files),
            "parsed_files": sum(1 for f in workspace.files if f.cu is not None),
            "parse_errors": len(workspace.parse_errors),
            "annotation_sites_scanned": sites_scanned,
            "parameter_findings": len(findings),
            "type_declarations": sum(len(records)
                                    for records in workspace.types_by_fqn.values()),
            "member_declarations": sum(len(records)
                                      for records in workspace.members.values()),
        },
        "summary": {
            "parameter_status": parameter_status,
            "annotation_resolution_status": annotation_status,
        },
        "collisions": _build_collisions(workspace, resolver),
        "parse_errors": workspace.parse_errors,
        "findings": findings,
    }
    return report


def review_path(root, annotation_names=None, parameter_names=None,
                include_defaults=True, encoding="utf-8"):
    """Convenience entry point: scan a root and return the report dict."""
    workspace = Workspace.from_root(root, encoding=encoding)
    return analyze_workspace(
        workspace, annotation_names=annotation_names,
        parameter_names=parameter_names, include_defaults=include_defaults)


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------

def _loc_text(file_path, line, column=None):
    if line is None:
        return file_path
    if column is not None:
        return "%s:%s:%s" % (file_path, line, column)
    return "%s:%s" % (file_path, line)


def _render_trace(trace, indent="    "):
    lines = []
    for hop in trace or []:
        step = hop.get("step")
        if step == "annotation_parameter":
            location = _loc_text(hop.get("file"), hop.get("line"),
                                 hop.get("column"))
            lines.append("%s- 参数 `%s` 表达式 `%s`（%s）" % (
                indent, hop.get("parameter"), hop.get("expression"), location))
        elif step == "reference":
            location = _loc_text(hop.get("file"), hop.get("line"),
                                 hop.get("column"))
            lines.append("%s- 引用 `%s`（%s）" % (
                indent, hop.get("symbol"), location))
        elif step == "declaration":
            modifiers = " ".join(hop.get("modifiers") or [])
            type_text = (hop.get("type") + " ") if hop.get("type") else ""
            modifier_text = (modifiers + " ") if modifiers else ""
            line = "%s- 声明 `%s`（%s%s%s）@ `%s`" % (
                indent, hop.get("fqn"), type_text, modifier_text,
                hop.get("kind"),
                _loc_text(hop.get("file"), hop.get("line"),
                          hop.get("column")))
            if hop.get("initializer"):
                line += "；初始化表达式 `%s`" % hop["initializer"]
            lines.append(line)
        elif step == "literal":
            lines.append("%s- 字面量 `%s` → 判定值 %s（%s）" % (
                indent, hop.get("expression"), _format_value(hop.get("value")),
                hop.get("value_type")))
        elif step == "fold":
            value = hop.get("value")
            lines.append("%s- 常量折叠 `%s` → %s" % (
                indent, hop.get("expression"),
                _format_value(value) if value is not None else "?"))
        elif step == "array":
            lines.append("%s- 数组值 `%s`" % (indent, hop.get("expression")))
        elif step == "runtime_expression":
            lines.append("%s- 运行期表达式 `%s`（不执行 Java，无法离线取值）" % (
                indent, hop.get("expression")))
    return lines


def _render_candidate(candidate, base_indent="        "):
    lines = []
    evaluation = candidate.get("evaluation") or {}
    value_text = _format_value(evaluation.get("value"))
    lines.append("%s- 候选声明 `%s` @ `%s` → %s [%s]" % (
        base_indent, candidate.get("fqn"),
        _loc_text(candidate.get("file"), candidate.get("line"),
                  candidate.get("column")),
        value_text, STATUS_LABELS_ZH.get(evaluation.get("status"),
                                         evaluation.get("status"))))
    for trace_line in _render_trace(candidate.get("chain"),
                                    indent=base_indent + "    "):
        lines.append(trace_line)
    return lines


def render_markdown(report):
    counts = report["counts"]
    summary = report["summary"]
    lines = []
    lines.append("# 注解参数离线常量归属审查报告")
    lines.append("")
    lines.append("- 工具：`%s`（schema %s）" % (TOOL_NAME, report["schema_version"]))
    lines.append("- 扫描根：`%s`" % report["source_root"])
    lines.append("- Java 文件：%s（成功解析 %s，解析错误 %s）" % (
        counts["java_files"], counts["parsed_files"], counts["parse_errors"]))
    lines.append("- 索引类型声明：%s；索引字段/常量/枚举项：%s" % (
        counts["type_declarations"], counts["member_declarations"]))
    lines.append("- 扫描注解站点：%s；输出参数归属：%s" % (
        counts["annotation_sites_scanned"], counts["parameter_findings"]))
    lines.append("- 分析方式：仅基于 javalang AST 的离线静态归属，不编译、不运行目标 Java 代码")
    lines.append("")

    lines.append("## 状态分布")
    lines.append("")
    lines.append("| 参数归属状态 | 数量 | 含义 |")
    lines.append("| --- | ---: | --- |")
    status_meaning = {
        STATUS_DECIDABLE: "字面量或常量链可折叠出确定值",
        STATUS_EXTERNAL: "符号指向本地索引之外的包/依赖/JDK",
        STATUS_AMBIGUOUS: "导入规则给出多个同名候选声明",
        STATUS_UNRESOLVABLE: "表达式非编译期常量或缺少初始化器",
    }
    for status in (STATUS_DECIDABLE, STATUS_EXTERNAL, STATUS_AMBIGUOUS,
                   STATUS_UNRESOLVABLE):
        lines.append("| `%s`（%s） | %s | %s |" % (
            status, STATUS_LABELS_ZH[status],
            summary["parameter_status"].get(status, 0),
            status_meaning[status]))
    lines.append("")

    collisions = report.get("collisions") or {}
    if collisions.get("same_name_annotations") or collisions.get("same_name_members"):
        lines.append("## 跨包同名来源对照")
        lines.append("")
        for group in collisions.get("same_name_annotations", []):
            lines.append("- 同名注解 `%s`：" % group["simple_name"])
            for declaration in group["declarations"]:
                lines.append("    - `%s` @ `%s`（%s）" % (
                    declaration["fqn"],
                    _loc_text(declaration["file"], declaration["line"]),
                    declaration["kind"]))
        for group in collisions.get("same_name_members", []):
            lines.append("- 同名 final 成员 `%s`（%s 个包内声明）：" % (
                group["name"], group["declaration_count"]))
            for declaration in group["declarations"]:
                lines.append("    - `%s` @ `%s` → 判定值 %s [%s]" % (
                    declaration["fqn"],
                    _loc_text(declaration["file"], declaration["line"]),
                    _format_value(declaration.get("resolved_value")),
                    STATUS_LABELS_ZH.get(declaration.get("status"),
                                         declaration.get("status"))))
        lines.append("")

    if report.get("parse_errors"):
        lines.append("## 解析错误")
        lines.append("")
        for error in report["parse_errors"]:
            lines.append("- `%s`: %s" % (error["file"], error["error"]))
        lines.append("")

    lines.append("## 参数追踪明细")
    lines.append("")
    for finding in report["findings"]:
        attr = finding["attribution"]
        status = finding["status"]
        parameter = finding["parameter"]
        annotation = finding["annotation"]
        target = finding["target"]
        lines.append("### %s · [%s] %s" % (
            finding["id"], STATUS_LABELS_ZH.get(status, status),
            _loc_text(finding["file"], finding["line"], finding.get("column"))))
        lines.append("")
        usage_expression = finding.get("annotation_expression") or (
            "@" + annotation["as_written"])
        lines.append("- 注解用法：`%s` @ `%s`" % (
            usage_expression,
            _loc_text(finding["file"], finding["line"],
                      finding.get("column"))))
        ann_candidates = annotation.get("candidates") or []
        if annotation["status"] == "resolved" and ann_candidates:
            primary = ann_candidates[0]
            lines.append("- 注解类型归属：`%s` → `%s`（%s @ `%s`）" % (
                annotation["as_written"], primary["fqn"], primary["kind"],
                _loc_text(primary["file"], primary["line"],
                          primary.get("column"))))
        elif annotation["status"] == STATUS_AMBIGUOUS:
            lines.append("- 注解类型归属：`%s` 存在导入歧义，候选：" %
                         annotation["as_written"])
            for candidate in ann_candidates:
                lines.append("    - `%s` @ `%s`" % (
                    candidate["fqn"],
                    _loc_text(candidate["file"], candidate["line"])))
        elif annotation["status"] == STATUS_EXTERNAL:
            lines.append("- 注解类型归属：`%s` 为外部符号 `%s`（%s）" % (
                annotation["as_written"],
                ", ".join(annotation.get("external_symbols") or []),
                annotation.get("reason")))
        else:
            lines.append("- 注解类型归属：`%s` 未解析（%s）" % (
                annotation["as_written"], annotation.get("reason")))
        lines.append("- 标注目标：%s `%s` @ `%s`" % (
            target["kind"], target["name"],
            _loc_text(target["file"], target["line"])))
        via_text = "（注解默认值）" if parameter.get("via") == "annotation_default" else ""
        lines.append("- 策略参数：`%s`%s，表达式 `%s` @ `%s`" % (
            parameter["name"], via_text, parameter["expression"],
            _loc_text(parameter.get("file") or finding["file"],
                      parameter.get("line"), parameter.get("column"))))
        if status == STATUS_DECIDABLE:
            lines.append("- 归属结论：可判定值 %s（类型 `%s`）" % (
                _format_value(attr.get("value")), attr.get("value_type")))
        elif status == STATUS_AMBIGUOUS:
            lines.append("- 归属结论：导入歧义，存在 %s 个候选声明" %
                         len(attr.get("candidates") or []))
        elif status == STATUS_EXTERNAL:
            lines.append("- 归属结论：外部未决符号 `%s`（%s）" % (
                ", ".join(attr.get("external_symbols") or []),
                attr.get("reason")))
        else:
            lines.append("- 归属结论：不可静态判定（%s）" % attr.get("reason"))
        lines.append("- 追踪链（参数 → 引用 → 声明 → 字面量）：")
        for trace_line in _render_trace(attr.get("trace")):
            lines.append(trace_line)
        if attr.get("candidates"):
            lines.append("- 候选声明明细：")
            for candidate in attr["candidates"]:
                for candidate_line in _render_candidate(candidate):
                    lines.append(candidate_line)
        lines.append("")

    lines.append("---")
    lines.append("报告由 `javalang.attribution` 离线生成；所有位置均为源码文件中的 1-based 行/列。")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def collect_source_inputs(paths):
    sources = []
    seen = set()
    for raw_path in paths:
        root_path = Path(raw_path)
        if not root_path.exists():
            raise SystemExit("source path not found: %s" % raw_path)
        if root_path.is_file():
            if root_path.suffix == ".java":
                key = str(root_path.resolve())
                if key not in seen:
                    seen.add(key)
                    sources.append((root_path.name,
                                    root_path.read_text(encoding="utf-8")))
            continue
        for java_file in sorted(root_path.rglob("*.java")):
            if not java_file.is_file():
                continue
            key = str(java_file.resolve())
            if key in seen:
                continue
            seen.add(key)
            sources.append((java_file.relative_to(root_path).as_posix(),
                            java_file.read_text(encoding="utf-8")))
    return sources


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python -m javalang.attribution",
        description="Offline constant attribution for Java annotation "
                     "parameters using javalang AST (no Java execution).")
    parser.add_argument("roots", nargs="+",
                        help="Java source root directories or .java files")
    parser.add_argument("--json", dest="json_path",
                        help="Write the structured JSON report here")
    parser.add_argument("--md", dest="md_path",
                        help="Write the Markdown review report here")
    parser.add_argument("--annotation", action="append", default=[],
                        help="Only report annotations with this simple or "
                             "fully-qualified name (repeatable)")
    parser.add_argument("--parameter", action="append", default=[],
                        help="Only report parameters with this name (repeatable)")
    parser.add_argument("--strict", action="store_true",
                        help="Exit with code 2 when ambiguity/external findings "
                             "or parse errors are present")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    sources = collect_source_inputs(args.roots)
    workspace = Workspace.from_sources(
        sources, root_label=", ".join(args.roots))
    report = analyze_workspace(
        workspace,
        annotation_names=args.annotation or None,
        parameter_names=args.parameter or None)

    if args.json_path:
        json_path = Path(args.json_path)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False)
            + "\n", encoding="utf-8")
    if args.md_path:
        md_path = Path(args.md_path)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_markdown(report), encoding="utf-8")

    summary = report["summary"]["parameter_status"]
    print("%s: %d Java files, %d parameter findings" % (
        TOOL_NAME, report["counts"]["java_files"],
        report["counts"]["parameter_findings"]))
    for status in (STATUS_DECIDABLE, STATUS_EXTERNAL, STATUS_AMBIGUOUS,
                   STATUS_UNRESOLVABLE):
        print("  %-22s %d" % (status, summary.get(status, 0)))
    if args.json_path:
        print("JSON report: %s" % args.json_path)
    if args.md_path:
        print("Markdown report: %s" % args.md_path)

    if args.strict:
        has_blocking = bool(report["parse_errors"]) or any(
            finding["status"] in (STATUS_AMBIGUOUS, STATUS_EXTERNAL)
            for finding in report["findings"])
        if has_blocking:
            return 2
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
