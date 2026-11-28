# Copyright 2014 Christian Buia
# Copyright 2025 plyara Maintainers
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""plyara utility functions.

This module contains various utility functions for working with plyara output.
"""
import hashlib
import logging
import re
import warnings

from collections.abc import Mapping

from plyara.core import Parser, Plyara

# Initialize the logger
logger = logging.getLogger(__name__)


def is_valid_rule_name(entry):
    """Check to see if entry is a valid rule name.

    Args:
        entry: String containing rule name.

    Returns:
        bool
    """
    warnings.warn(
        'Rule name validity checked by parser. is_valid_rule_name will be removed in plyara version 2.3.0',
        DeprecationWarning
    )
    # Check if entry is blank
    if not entry:
        return False

    # Check length
    if len(entry) > 128:
        return False

    # Ensure doesn't start with a digit
    if entry[0].isdigit():
        return False

    # Accept only alphanumeric and underscores
    if not re.match(r'[a-zA-Z_][a-zA-Z_0-9]*$', entry):
        return False

    # Verify not in keywords
    if entry in Parser.KEYWORDS:
        return False

    return True


def is_valid_rule_tag(entry):
    """Check to see if entry is a valid rule tag.

    Args:
        entry: String containing tag.

    Returns:
        bool
    """
    warnings.warn(
        'Tag name validity checked by parser. is_valid_rule_tag will be removed in plyara version 2.3.0',
        DeprecationWarning
    )
    # Same lexical conventions as name
    return is_valid_rule_name(entry)


def detect_imports(rule):
    """Take a parsed yararule and provide a list of required imports based on condition.

    Args:
        rule: Dict output from a parsed rule.

    Returns:
        list: Imports that are required.
    """
    warnings.warn(
        'Imports now parsed for all rules. detect_imports will be removed in plyara version 2.3.0',
        DeprecationWarning
    )
    detected_imports = list()
    condition_terms = rule['condition_terms']

    for imp in Parser.IMPORT_OPTIONS:
        imp_module = '{}.'.format(imp)

        for term in condition_terms:
            if term.startswith(imp_module):
                detected_imports.append(imp)
                break

    return detected_imports


def detect_dependencies(rule):
    """Take a parsed yararule and provide a list of external rule dependencies.

    Args:
        rule: Dict output from a parsed rule.

    Returns:
        list: External rule dependencies.
    """
    warnings.warn(
        'Deprecation: detect_dependencies will be removed in plyara version 2.3.0',
        DeprecationWarning
    )
    dependencies = list()
    string_iteration_variables = list()
    condition_terms = rule['condition_terms']

    # Number of terms for index iteration and reference
    term_count = len(condition_terms)

    for index in range(0, term_count):
        # Grab term by index
        term = condition_terms[index]

        if is_valid_rule_name(term) and (term not in Parser.IMPORT_OPTIONS):
            # Grab reference to previous term for logic checks
            if index > 0:
                previous_term = condition_terms[index - 1]
            else:
                previous_term = None

            # Grab reference to next term for logic checks
            if index < (term_count - 1):
                next_term = condition_terms[index + 1]
            else:
                next_term = None

            # Extend term indexes beyond wrapping parentheses for logic checks
            if previous_term == '(' and next_term == ')':
                if (index - 2) >= 0:
                    previous_term = condition_terms[index - 2]
                else:
                    previous_term = None

                if (index + 2) < term_count:
                    next_term = condition_terms[index + 2]
                else:
                    next_term = None

            # Check if reference is a variable for string iteration
            if term in string_iteration_variables:
                continue

            if previous_term in ('any', 'all', ) and next_term == 'in':
                string_iteration_variables.append(term)
                continue

            # Check for external string variable dependency
            if next_term in ('matches', 'contains', ) or previous_term in ('matches', 'contains', ):
                continue

            # Check for external integer variable dependency
            if next_term in Parser.COMPARISON_OPERATORS or previous_term in Parser.COMPARISON_OPERATORS:
                continue

            # Check for external boolean dependency may not be possible without stripping out valid rule references

            # Checks for likely rule reference
            if previous_term is None and next_term is None:
                dependencies.append(term)
            elif previous_term in ('and', 'or', 'not', ) or next_term in ('and', 'or', 'not', ):
                dependencies.append(term)

    return dependencies


def generate_hash(rule, legacy=False):
    """Calculate a secure hash of the logic in the rule strings and condition.

    If the resultant hashes are identical for two YARA rules, the rules will match on identical content.
    The reverse it not true, so two rules that match the same content may not generate the same hash.
    For example, if a rule only contains one string, the logic for 'any of' and 'all of' generate different hashes,
    but the rules contain the same logic.

    Args:
        rule: Dict output from a parsed rule.
        legacy: Enables legacy mode with no versioning or algo name.

    Returns:
        str: hexdigest
    """
    version = 'v1'

    hf = hashlib.sha256()
    algo = 'sha256'

    condition_string_prefaces = ('$', '!', '#', '@')
    strings = rule.get('strings', list())
    conditions = rule['condition_terms']

    string_values = list()
    condition_mapping = list()
    string_mapping = {'anonymous': list(), 'named': dict()}

    for entry in strings:
        name = entry['name']
        modifiers = entry.get('modifiers', list())

        if entry['type'] == 'byte':
            value = re.sub(r'[^-a-fA-F?0-9\[\]{}]+', '', entry['value'])
        elif entry['type'] == 'text':
            value = '{}'.format(entry['value'])
        else:
            value = entry['value']

        # Handle string modifiers
        if modifiers:
            value += '<MODIFIED>{}'.format(' & '.join(sorted(modifiers)))

        if name == '$':
            # Track anonymous strings
            string_mapping['anonymous'].append(value)
        else:
            # Track named strings
            string_mapping['named'][name] = value

        # Track all string values
        string_values.append(value)

    # Sort all string values
    string_values.sort()

    for cond in conditions:
        # All string references (sort for consistency)
        if cond == 'them' or cond == '$*':
            all_values = '<STRINGVALUE>{}'.format(' | '.join(string_values))
            if cond == 'them':
                condition_mapping.extend(['(', all_values, ')'])
            else:
                condition_mapping.append(all_values)

        elif cond in ['#', '@', '!', '$']:
            condition_mapping.append(cond)

        elif cond.startswith('$') and cond != '$':
            # Exact Match
            if cond in string_mapping['named']:
                condition_mapping.append('<STRINGVALUE>{}'.format(string_mapping['named'][cond]))
            # Wildcard Match
            elif '*' in cond:
                wildcard_strings = list()
                cond = cond.replace('$', r'\$').replace('*', '.*')
                pattern = re.compile(cond)

                for name, value in string_mapping['named'].items():
                    if pattern.match(name):
                        wildcard_strings.append(value)

                wildcard_strings.sort()
                condition_mapping.append('<STRINGVALUE>{}'.format(' | '.join(wildcard_strings)))
            else:
                condstr = ' '.join(conditions)
                logger.error(f'Unhandled String Condition "{cond}" in "{condstr}"')

        # Count Match
        elif cond[:1] in condition_string_prefaces and cond not in ('#', '!='):
            symbol = cond[:1]
            cond = '${}'.format(cond[1:])
            if symbol == '#':
                symbol_type = 'COUNTOFSTRING'
            elif symbol == '@':
                symbol_type = 'POSITIONOFSTRING'
            elif symbol == '!':
                symbol_type = 'LENGTHOFSTRING'
            elif symbol == cond == '$':
                symbol_type = 'ANONYMOUSSTRING'
            else:
                symbol_type = 'UNKNOWN'

            if cond in string_mapping['named']:
                condition_mapping.append('<{}>{}'.format(symbol_type, string_mapping['named'][cond]))
            else:
                condition_mapping.append('<{}>{}'.format(symbol_type, cond))
                condstr = ' '.join(conditions)
                logger.error(f'Unhandled {symbol_type} Condition "{symbol}" in "{condstr}"')

        else:
            condition_mapping.append(cond)
    hf.update(''.join(condition_mapping).encode())

    if legacy:
        hexdigest = hf.hexdigest()
    else:
        hexdigest = f'{version}_{algo}_{hf.hexdigest()}'

    return hexdigest


def rebuild_yara_rule(rule, condition_indents=False):
    """Take a parsed yararule and rebuild it into a usable one.

    Args:
        rule: Dict output from a parsed rule.
        condition_indents: Use nested indentation for condition

    Returns:
        str: Formatted text string of YARA rule.
    """
    rule_format = "{imports}{scopes}rule {rulename}{tags}\n{{{meta}{strings}{condition}\n}}\n"

    rule_name = rule['rule_name']

    # Rule Imports
    if rule.get('imports'):
        unpacked_imports = ['import "{}"\n'.format(entry) for entry in rule['imports']]
        rule_imports = '{}\n'.format(''.join(unpacked_imports))
    else:
        rule_imports = str()

    # Rule Scopes
    if rule.get('scopes'):
        rule_scopes = '{} '.format(' '.join(rule['scopes']))
    else:
        rule_scopes = str()

    # Rule Tags
    if rule.get('tags'):
        rule_tags = ' : {}'.format(' '.join(rule['tags']))
    else:
        rule_tags = str()

    # Rule Metadata
    if rule.get('metadata'):
        unpacked_meta = []
        kv_list = [(k, ) + (v, ) for dic in rule['metadata'] for k, v in dic.items()]

        # Check for and handle correctly quoting string metadata
        for k, v in kv_list:
            if isinstance(v, bool):
                v = str(v).lower()
            elif isinstance(v, int):
                v = str(v)
            else:
                v = '"{}"'.format(v)
            unpacked_meta.append('\n\t\t{key} = {value}'.format(key=k, value=v))
        rule_meta = '\n\tmeta:{}\n'.format(''.join(unpacked_meta))
    else:
        rule_meta = str()

    # Rule Strings
    if rule.get('strings'):

        string_container = list()

        for rule_string in rule['strings']:
            if 'modifiers' in rule_string:
                string_modifiers = [x for x in rule_string['modifiers'] if isinstance(x, str)]

                if rule_string['type'] == 'text':
                    string_format = '\n\t\t{} = "{}" {}'
                else:
                    string_format = '\n\t\t{} = {} {}'
                fstring = string_format.format(rule_string['name'], rule_string['value'], ' '.join(string_modifiers))

            else:
                if rule_string['type'] == 'text':
                    string_format = '\n\t\t{} = "{}"'
                else:
                    string_format = '\n\t\t{} = {}'
                fstring = string_format.format(rule_string['name'], rule_string['value'])

            string_container.append(fstring)

        rule_strings = '\n\tstrings:{}\n'.format(''.join(string_container))
    else:
        rule_strings = str()

    if rule.get('condition_terms'):
        # Format condition with appropriate whitespace between keywords
        cond = list()
        indents = '\n\t\t'
        for term in rule['condition_terms']:

            if condition_indents:
                if term == '(':
                    indents = indents + '\t'
                if term == ')' and len(indents) > 3:
                    indents = indents[:-1]

            if not cond:

                if term in Parser.FUNCTION_KEYWORDS:
                    cond.append(term)

                elif term in Parser.KEYWORDS:
                    cond.append(term)
                    cond.append(' ')

                else:
                    cond.append(term)

            else:

                if cond[-1][-1] in (' ', '\t') and term in Parser.FUNCTION_KEYWORDS:
                    cond.append(term)

                elif cond[-1][-1] not in (' ', '\t') and term in Parser.FUNCTION_KEYWORDS:
                    cond.append(' ')
                    cond.append(term)

                elif cond[-1][-1] in (' ', '\t') and term in Parser.KEYWORDS:
                    cond.append(term)
                    cond.append(' ')
                    if condition_indents and term in ('and', 'or'):
                        cond.append(indents)

                elif cond[-1][-1] not in (' ', '\t') and term in Parser.KEYWORDS:
                    cond.append(' ')
                    cond.append(term)
                    cond.append(' ')
                    if condition_indents and term in ('and', 'or'):
                        cond.append(indents)

                elif cond[-1][-1] in (' ', '\t') and term == ':':
                    cond.append(term)
                    cond.append(' ')

                elif cond[-1][-1] not in (' ', '\t') and term == ':':
                    cond.append(' ')
                    cond.append(term)
                    cond.append(' ')

                else:
                    cond.append(term)
                    cond.append(' ')

        fcondition = ''.join(cond).rstrip(' ')
        rule_condition = '\n\tcondition:{}{}'.format('\n\t\t', fcondition)
    else:
        rule_condition = str()

    formatted_rule = rule_format.format(
        imports=rule_imports,
        rulename=rule_name,
        tags=rule_tags,
        meta=rule_meta,
        scopes=rule_scopes,
        strings=rule_strings,
        condition=rule_condition,
    )

    return formatted_rule


_REPLACEMENT_KEYS = ('replaces', 'supersedes')

_ALLOWLIST_KEYS = ('candidates', 'candidate', 'replacements', 'replacement', 'approvals', 'approval')


def _normalize_sources(sources):
    """Return an ordered list of (label, source text) pairs."""
    if isinstance(sources, str):
        return [('input', sources)]
    if isinstance(sources, Mapping):
        return list(sources.items())
    return list(sources)


def _normalize_candidates(candidates):
    """Return an ordered list of (candidate identifier, sources) pairs."""
    if isinstance(candidates, str):
        return [('candidate', candidates)]
    if isinstance(candidates, Mapping):
        return list(candidates.items())
    return list(candidates)


def parse_rule_sources(sources):
    """Parse one or more YARA sources with an independent parser per source.

    A fresh parser is used for every source so that rule lists, imports, and
    includes cannot leak between files. This keeps the parsed representation of
    a file independent of the order in which files are supplied.

    Args:
        sources: A string containing YARA rules, a mapping of source label to
            YARA text, or an iterable of (source label, YARA text) pairs.

    Returns:
        list: Dictionaries with 'source' and 'rule' keys.

    Raises:
        TypeError: If a source value is not a string.
    """
    records = list()

    for label, text in _normalize_sources(sources):
        if not isinstance(text, str):
            raise TypeError(f'Rule source {label!r} must contain a string, not {type(text).__name__}')

        for rule in Plyara().parse_string(text):
            records.append({'source': str(label), 'rule': rule})

    return records


def _metadata_values(rule, keys):
    """Collect metadata values for one or more keys from a parsed rule."""
    if isinstance(keys, str):
        keys = (keys,)

    values = list()
    metadata = rule.get('metadata')

    if isinstance(metadata, dict):
        metadata = [metadata]

    for entry in metadata or list():
        if isinstance(entry, dict):
            for key in keys:
                if key in entry:
                    values.append(entry[key])

    metadata_kv = rule.get('metadata_kv')
    if isinstance(metadata_kv, dict):
        for key in keys:
            if key in metadata_kv:
                values.append(metadata_kv[key])

    return values


def _split_metadata_values(value):
    """Flatten a metadata value into whitespace and comma separated tokens."""
    if isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        items = [value]

    split = list()
    for item in items:
        if isinstance(item, bool):
            split.append(str(item).lower())
        elif isinstance(item, str):
            split.extend(part for part in re.split(r'[,\s]+', item) if part)
        elif item is not None:
            split.append(str(item))

    return split


def _declared_targets(rule):
    """Return the task names a rule explicitly declares it replaces."""
    targets = set()

    for value in _metadata_values(rule, _REPLACEMENT_KEYS):
        targets.update(_split_metadata_values(value))

    return targets


def _task_allowlist(rule):
    """Return a task's declared candidate allowlist, or None when unrestricted."""
    allowed = set()
    restricted = False

    for value in _metadata_values(rule, _ALLOWLIST_KEYS):
        for item in _split_metadata_values(value):
            if item.lower() in ('*', 'all', 'any'):
                return None
            allowed.add(item)
            restricted = True

    return sorted(allowed) if restricted else None


def _string_summary(rule):
    """Return a JSON-friendly summary of a rule's string declarations."""
    return [
        {
            'name': entry.get('name'),
            'type': entry.get('type'),
            'value': entry.get('value'),
        }
        for entry in rule.get('strings', list())
    ]


def _variant_entry(record):
    """Describe one parsed replacement definition."""
    rule = record['rule']

    return {
        'rule_name': rule.get('rule_name'),
        'source': record['source'],
        'hash': generate_hash(rule),
        'strings': _string_summary(rule),
        'condition_terms': list(rule.get('condition_terms', list())),
    }


def build_replacement_proof(legacy, candidates, task_names=None):
    """Build an order-independent divergence proof for replacement rule sets.

    The legacy ruleset defines the old tasks. Each replacement rule identifies a
    task it supersedes with a ``replaces`` or ``supersedes`` metadata item, or by
    reusing the task's rule name. A task may restrict the candidates it accepts
    with ``candidates``, ``candidate``, ``replacement``, ``replacements``,
    ``approval``, or ``approvals`` metadata; values may be comma or whitespace
    separated. ``*``, ``all``, and ``any`` mean unrestricted.

    Every candidate source is parsed independently. Definitions are grouped by
    task and candidate rather than by rule name, so two files that define the
    same replacement name with different logic remain visible as a conflict no
    matter which file is loaded first.

    Args:
        legacy: Legacy YARA source(s) containing the old tasks.
        candidates: Mapping of candidate identifier to candidate YARA source(s).
        task_names: Optional iterable of additional task names to report.

    Returns:
        dict: A JSON-serializable proof with 'unique', 'ambiguous',
        'conflicted', 'unmatched', 'conflicts', and 'divergence' sections.

    Raises:
        ValueError: If the same candidate identifier is supplied twice.
    """
    task_records = dict()
    for record in parse_rule_sources(legacy):
        task_records.setdefault(record['rule']['rule_name'], list()).append(record)

    names = set(task_records)
    if task_names is not None:
        names.update(str(name) for name in task_names)
    names = sorted(names)

    candidate_ids = list()
    variants = {name: dict() for name in names}
    unknown_targets = dict()

    for candidate_id, sources in _normalize_candidates(candidates):
        candidate_id = str(candidate_id)
        if candidate_id in candidate_ids:
            raise ValueError(f'Duplicate candidate identifier: {candidate_id}')
        candidate_ids.append(candidate_id)

        for record in parse_rule_sources(sources):
            rule = record['rule']
            targets = _declared_targets(rule)
            rule_name = rule.get('rule_name')
            if rule_name in names:
                targets.add(rule_name)

            entry = _variant_entry(record)
            for target in sorted(targets):
                if target in names:
                    variants[target].setdefault(candidate_id, list()).append(entry)
                else:
                    unknown_targets.setdefault(target, list()).append(
                        {'candidate': candidate_id, **entry}
                    )

    candidate_ids.sort()

    tasks = dict()
    unique = dict()
    ambiguous = dict()
    conflicted = dict()
    unmatched = list()
    conflicts = dict()

    for name in names:
        records = task_records.get(name, list())
        legacy_hashes = sorted({generate_hash(record['rule']) for record in records})

        allowlist = None
        for record in records:
            declared = _task_allowlist(record['rule'])
            if declared is None:
                allowlist = None
                break
            if allowlist is None:
                allowlist = set()
            allowlist.update(declared)
        if isinstance(allowlist, set):
            allowlist = sorted(allowlist)

        normalized_variants = dict()
        for candidate_id in sorted(variants[name]):
            normalized_variants[candidate_id] = sorted(
                variants[name][candidate_id],
                key=lambda entry: (entry['rule_name'] or '', entry['source'], entry['hash']),
            )

        available = sorted(normalized_variants)
        if allowlist is None:
            applicable = list(available)
        else:
            allowed = set(allowlist)
            applicable = [candidate_id for candidate_id in available if candidate_id in allowed]

        conflicted_candidates = list()
        for candidate_id in applicable:
            hashes = {entry['hash'] for entry in normalized_variants[candidate_id]}
            if len(hashes) > 1:
                conflicted_candidates.append(candidate_id)

        if conflicted_candidates:
            conflicted[name] = list(conflicted_candidates)

        if not applicable:
            classification = 'unmatched'
            unmatched.append(name)
        elif len(applicable) > 1:
            classification = 'ambiguous'
            ambiguous[name] = list(applicable)
        elif conflicted_candidates:
            classification = 'conflicted'
        else:
            classification = 'unique'
            unique[name] = applicable[0]

        tasks[name] = {
            'allowed': allowlist,
            'available': available,
            'applicable': applicable,
            'classification': classification,
            'conflicted_candidates': list(conflicted_candidates),
            'legacy_hashes': legacy_hashes,
            'variants': normalized_variants,
        }

        for candidate_id in conflicted_candidates:
            conflicts.setdefault(name, list()).append({
                'candidate': candidate_id,
                'hashes': sorted({entry['hash'] for entry in normalized_variants[candidate_id]}),
                'definitions': normalized_variants[candidate_id],
            })

    divergence = list()
    for name in names:
        available = tasks[name]['available']
        for index, left in enumerate(available):
            for right in available[index + 1:]:
                left_hashes = sorted({entry['hash'] for entry in tasks[name]['variants'][left]})
                right_hashes = sorted({entry['hash'] for entry in tasks[name]['variants'][right]})
                divergence.append({
                    'task': name,
                    'left': left,
                    'right': right,
                    'left_hashes': left_hashes,
                    'right_hashes': right_hashes,
                    'diverged': left_hashes != right_hashes,
                })

    normalized_unknown = dict()
    for target in sorted(unknown_targets):
        normalized_unknown[target] = sorted(
            unknown_targets[target],
            key=lambda entry: (entry['candidate'], entry['rule_name'] or '', entry['source'], entry['hash']),
        )

    return {
        'version': 1,
        'candidates': candidate_ids,
        'tasks': tasks,
        'unique': unique,
        'ambiguous': ambiguous,
        'conflicted': conflicted,
        'unmatched': unmatched,
        'conflicts': conflicts,
        'divergence': divergence,
        'unknown_targets': normalized_unknown,
    }


def detect_rule_conflicts(sources):
    """Report rule names that are defined more than once with divergent logic.

    Definitions are collected from every source before comparison. A later file
    therefore cannot hide an earlier definition merely by reusing its rule name.

    Args:
        sources: A string containing YARA rules, a mapping of source label to
            YARA text, or an iterable of (source label, YARA text) pairs.

    Returns:
        dict: Divergent rule names mapped to their sorted hashes and matching
        definition records. Rule names with identical logic are omitted.
    """
    grouped = dict()
    for record in parse_rule_sources(sources):
        grouped.setdefault(record['rule']['rule_name'], list()).append(_variant_entry(record))

    conflicts = dict()
    for name in sorted(grouped):
        definitions = sorted(
            grouped[name],
            key=lambda entry: (entry['source'], entry['rule_name'] or '', entry['hash']),
        )
        hashes = sorted({entry['hash'] for entry in definitions})

        if len(hashes) > 1:
            conflicts[name] = {
                'hashes': hashes,
                'definitions': definitions,
            }

    return conflicts


def render_replacement_markdown(proof):
    """Render a replacement proof dictionary as a Markdown report.

    Args:
        proof: Output from build_replacement_proof().

    Returns:
        str: Markdown report ending with a newline.
    """
    lines = ['# Replacement Divergence Proof', '']
    candidates = ', '.join(f'`{candidate}`' for candidate in proof['candidates'])
    lines.append(f'Candidate sets: {candidates}')

    lines.extend(['', '## Task Summary', ''])
    lines.append('| Task | Classification | Applicable candidates |')
    lines.append('| --- | --- | --- |')
    for name in sorted(proof['tasks']):
        task = proof['tasks'][name]
        applicable = ', '.join(f'`{candidate}`' for candidate in task['applicable']) or '-'
        lines.append(f'| `{name}` | {task["classification"]} | {applicable} |')

    lines.extend(['', '## Unique Applicable Replacements', ''])
    if proof['unique']:
        for name in sorted(proof['unique']):
            lines.append(f'- `{name}` -> `{proof["unique"][name]}`')
    else:
        lines.append('- None')

    lines.extend(['', '## Choose Between Two Approvals', ''])
    divergence = {(entry['task'], entry['left'], entry['right']): entry for entry in proof['divergence']}
    if proof['ambiguous']:
        for name in sorted(proof['ambiguous']):
            options = proof['ambiguous'][name]
            pairs = list()
            for index, left in enumerate(options):
                for right in options[index + 1:]:
                    entry = divergence.get((name, left, right)) or divergence.get((name, right, left))
                    label = 'diverged' if entry and entry['diverged'] else 'same logic'
                    pairs.append(f'`{left}` vs `{right}` ({label})')
            lines.append(f'- `{name}`: ' + '; '.join(pairs))
    else:
        lines.append('- None')

    lines.extend(['', '## Internal Conflicts', ''])
    if proof['conflicts']:
        for name in sorted(proof['conflicts']):
            for conflict in proof['conflicts'][name]:
                count = len(conflict['definitions'])
                lines.append(f'- `{name}` in `{conflict["candidate"]}`: {count} divergent definitions')
                for definition in conflict['definitions']:
                    lines.append(
                        f'  - `{definition["rule_name"]}` from `{definition["source"]}` '
                        f'hash `{definition["hash"]}`'
                    )
    else:
        lines.append('- None')

    lines.extend(['', '## Unmatched Tasks', ''])
    if proof['unmatched']:
        lines.extend(f'- `{name}`' for name in proof['unmatched'])
    else:
        lines.append('- None')

    return '\n'.join(lines) + '\n'
