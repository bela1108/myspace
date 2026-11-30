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
"""Build rule rebinding plans from parsed YARA rules."""
import re

from plyara.core import Parser


_RULE_NAME_PATTERN = re.compile(r'[A-Za-z_][A-Za-z0-9_]*$')
_AUTO_APPROVAL = 'auto'


def _metadata_value(rule, key):
    """Return the first value for a metadata key."""
    for entry in rule.get('metadata', list()):
        if key in entry:
            return entry[key]
    return None


def _rule_owner(rule):
    """Return the responsible party recorded for a parsed rule."""
    owner = _metadata_value(rule, 'maintainer')
    if owner is None:
        owner = _metadata_value(rule, 'owner')
    return owner or 'unassigned'


def _rule_approval_scope(rule):
    """Return the approval scope recorded for a parsed rule."""
    scope = _metadata_value(rule, 'approval_scope')
    if scope is None:
        scope = _metadata_value(rule, 'approval')
    return scope or 'unassigned'


def _is_rule_identifier(term):
    """Check whether a condition term has rule identifier syntax."""
    return bool(_RULE_NAME_PATTERN.match(term)) and term not in Parser.KEYWORDS


def _extract_rule_references(rule):
    """Extract rule references while accounting for iteration-variable shadowing."""
    terms = rule.get('condition_terms', list())
    references = list()
    loop_scopes = list()
    pending_loop_quantifier = None
    pending_variables = set()
    index = 0

    while index < len(terms):
        term = terms[index]

        if term == 'for':
            pending_loop_quantifier = terms[index + 1] if index + 1 < len(terms) else None
        elif pending_loop_quantifier in ('any', 'all', ) and term == 'in':
            variable = terms[index - 1]
            if variable in pending_variables:
                loop_scopes.append({'variable': variable, 'active': False, 'depth': 0})
                pending_variables.remove(variable)
            pending_loop_quantifier = None
        elif pending_loop_quantifier in ('any', 'all', ) and term == 'of':
            loop_scopes.append({'variable': None, 'active': False, 'depth': 0})
            pending_loop_quantifier = None
        elif term == ':' and loop_scopes and not loop_scopes[-1]['active']:
            if loop_scopes[-1]['variable'] is not None:
                loop_scopes[-1]['active'] = True
            else:
                loop_scopes.pop()
        elif term == '(':
            for scope in loop_scopes:
                scope['depth'] += 1
        elif term == ')':
            for scope in loop_scopes:
                scope['depth'] -= 1
            if loop_scopes and loop_scopes[-1]['active'] and loop_scopes[-1]['depth'] == 0:
                loop_scopes.pop()
        elif _is_rule_identifier(term) and pending_loop_quantifier in ('any', 'all', ):
            pending_variables.add(term)
        elif _is_rule_identifier(term):
            shadowed_by = next(
                (
                    scope['variable'] for scope in reversed(loop_scopes)
                    if scope['active'] and scope['variable'] == term
                ),
                None
            )
            if shadowed_by is None:
                references.append({
                    'symbol': term,
                    'term_index': index,
                    'line': rule.get('start_line', 0),
                    'shadowed': False,
                })
            else:
                references.append({
                    'symbol': term,
                    'term_index': index,
                    'line': rule.get('start_line', 0),
                    'shadowed': True,
                    'shadowed_by': shadowed_by,
                })

        index += 1

    return references


def _build_reference_graph(rules):
    """Build rule name, ownership, and unshadowed reference graph data."""
    rule_by_name = dict()
    duplicate_names = set()
    references = list()
    graph = dict()

    for rule in rules:
        name = rule['rule_name']
        if name in rule_by_name:
            duplicate_names.add(name)
        rule_by_name[name] = rule
        graph.setdefault(name, set())

    for rule in rules:
        owner = _rule_owner(rule)
        approval_scope = _rule_approval_scope(rule)
        for reference in _extract_rule_references(rule):
            entry = {
                'source_rule': rule['rule_name'],
                'source_maintainer': owner,
                'source_approval_scope': approval_scope,
                'target_rule': reference['symbol'],
                'term_index': reference['term_index'],
                'line': reference['line'],
                'shadowed': reference['shadowed'],
            }
            if 'shadowed_by' in reference:
                entry['shadowed_by'] = reference['shadowed_by']
            references.append(entry)

            if not reference['shadowed'] and reference['symbol'] in rule_by_name:
                graph[rule['rule_name']].add(reference['symbol'])

    return rule_by_name, duplicate_names, references, graph


def _strongly_connected_components(graph):
    """Return strongly connected components using an iterative Tarjan traversal."""
    index = 0
    indexes = dict()
    low_links = dict()
    stack = list()
    on_stack = set()
    components = list()

    for root in sorted(graph):
        if root in indexes:
            continue

        work = [(root, iter(sorted(graph[root])))]
        indexes[root] = index
        low_links[root] = index
        index += 1
        stack.append(root)
        on_stack.add(root)

        while work:
            node, neighbors = work[-1]
            try:
                neighbor = next(neighbors)
            except StopIteration:
                if low_links[node] == indexes[node]:
                    component = set()
                    while True:
                        member = stack.pop()
                        on_stack.remove(member)
                        component.add(member)
                        if member == node:
                            break
                    components.append(component)

                work.pop()
                if work:
                    parent = work[-1][0]
                    low_links[parent] = min(low_links[parent], low_links[node])
                continue

            if neighbor not in indexes:
                indexes[neighbor] = index
                low_links[neighbor] = index
                index += 1
                stack.append(neighbor)
                on_stack.add(neighbor)
                work.append((neighbor, iter(sorted(graph.get(neighbor, set())))))
            elif neighbor in on_stack:
                low_links[node] = min(low_links[node], indexes[neighbor])

    return components


def _cyclic_rules(graph):
    """Return rules that participate in a reference cycle."""
    cyclic = set()
    for component in _strongly_connected_components(graph):
        if len(component) > 1:
            cyclic.update(component)
        else:
            member = next(iter(component))
            if member in graph.get(member, set()):
                cyclic.add(member)
    return cyclic


def _reachable(graph, start):
    """Return all rules reachable from a starting rule."""
    seen = set()
    pending = [start]
    while pending:
        rule_name = pending.pop()
        if rule_name in seen:
            continue
        seen.add(rule_name)
        pending.extend(graph.get(rule_name, set()) - seen)
    return seen


def _binding_for(symbol, bindings):
    """Find a binding entry for an old symbol."""
    for binding in bindings:
        if binding.get('old_symbol') == symbol:
            return binding
    return None


def _fixture_check(reference, binding, fixtures):
    """Check ordinary fixture equivalence for one rebinding."""
    target = reference['target_rule']
    fixture_names = fixtures.get(target, list())
    expected_new = binding.get('new_symbol')
    checked = list()
    failures = list()

    for fixture in fixture_names:
        old_binding = fixture.get('old_symbol')
        new_binding = fixture.get('new_symbol')
        checks = fixture.get('checks', dict())
        if old_binding != target or new_binding != expected_new:
            failures.append({
                'fixture': fixture.get('name'),
                'reason': 'binding-mismatch',
            })
            continue
        if not checks.get('parseable') or not checks.get('equivalent'):
            failures.append({
                'fixture': fixture.get('name'),
                'reason': 'check-failed',
            })
            continue
        checked.append(fixture.get('name'))

    return {
        'passed': not failures and bool(checked),
        'fixtures': checked,
        'failures': failures,
    }


def build_rebinding_plan(rules, bindings, migrated_callers=None, fixtures=None):
    """Build a per-reference migration plan from parsed YARA rule structures.

    Args:
        rules: Parsed YARA rule dictionaries from :class:`plyara.Plyara`.
        bindings: Old-to-new symbol binding policies and approval metadata.
        migrated_callers: Calling rule names that are included in this migration batch.
        fixtures: Ordinary fixture results keyed by old symbol name.

    Returns:
        dict: Reference decisions, blocked symbols, and validation summary.
    """
    migrated_callers = set(migrated_callers or set())
    fixtures = fixtures or dict()
    rule_by_name, duplicate_names, references, graph = _build_reference_graph(rules)
    cyclic = _cyclic_rules(graph)
    decisions = list()
    blocked_symbols = set()

    for reference in references:
        source = reference['source_rule']
        target = reference['target_rule']
        binding = _binding_for(target, bindings)
        blockers = list()
        binding_status = 'unbound'
        action = 'keep-old-binding'
        requires = list()
        fixture_result = {'passed': False, 'fixtures': list(), 'failures': list()}

        if reference['shadowed']:
            blockers.append('scope-shadowing')
            binding_status = 'shadowed'
        elif target in duplicate_names:
            blockers.append('duplicate-target-rule')
        elif target not in rule_by_name:
            blockers.append('unresolved-target')
        elif binding is None:
            blockers.append('no-shared-binding')
        else:
            target_rule = rule_by_name[target]
            target_owner = _rule_owner(target_rule)
            target_scope = _rule_approval_scope(target_rule)
            expected_owner = binding.get('maintainer', target_owner)
            expected_scope = binding.get('approval_scope', target_scope)
            fixture_result = _fixture_check(reference, binding, fixtures)

            if target in cyclic or _reachable(graph, target) & cyclic:
                blockers.append('reference-cycle')
            if source not in migrated_callers:
                blockers.append('caller-not-in-migration-batch')
            if expected_owner != target_owner or expected_scope != target_scope:
                blockers.append('responsibility-confirmation-required')
                requires.append(target_owner)
            approval = binding.get('approval', _AUTO_APPROVAL)
            if approval != _AUTO_APPROVAL:
                blockers.append('outside-approval-scope')
                approver = binding.get('approver', target_owner)
                if approver not in requires:
                    requires.append(approver)
            if not fixture_result['passed']:
                blockers.append('fixture-check-failed')

            if not blockers:
                binding_status = 'verified'
                action = 'rebind'
            else:
                binding_status = 'requires-confirmation'
                blocked_symbols.add(target)

        decisions.append({
            'source_rule': source,
            'target_rule': target,
            'term_index': reference['term_index'],
            'line': reference['line'],
            'old_binding': target,
            'new_binding': binding.get('new_symbol') if binding else None,
            'action': action,
            'binding_status': binding_status,
            'blockers': blockers,
            'requires_confirmation_from': sorted(set(requires)),
            'fixture_check': fixture_result,
            'shadowed': reference['shadowed'],
        })

    return {
        'references': decisions,
        'blocked_symbols': sorted(blocked_symbols),
        'reference_cycles': sorted(cyclic),
        'duplicate_rules': sorted(duplicate_names),
    }


def verify_rebinding_fixture(old_rule, new_rule, checks=None):
    """Build a serializable ordinary-fixture result for an old/new rule pair."""
    checks = checks or dict()
    old_name = old_rule['rule_name']
    new_name = new_rule['rule_name']
    passed = bool(checks.get('parseable')) and bool(checks.get('equivalent'))
    return {
        'name': checks.get('name', 'ordinary-fixture'),
        'old_symbol': old_name,
        'new_symbol': new_name,
        'checks': {
            'parseable': bool(checks.get('parseable')),
            'equivalent': bool(checks.get('equivalent')),
        },
        'passed': passed,
    }
