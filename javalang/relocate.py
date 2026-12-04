"""Relocate marked Java method invocations using source-only AST relations."""

from . import parse
from . import tree
from six import string_types


class RelocationCandidate(object):
    def __init__(self, invocation, score, reasons, relation_matches=0):
        self.invocation = invocation
        self.score = score
        self.reasons = reasons
        self.relation_matches = relation_matches

    @property
    def node(self):
        return self.invocation

    @property
    def position(self):
        return self.invocation['position']

    def to_dict(self):
        return {
            'invocation': self.invocation,
            'score': self.score,
            'reasons': list(self.reasons),
            'relation_matches': self.relation_matches,
        }


class RelocationFinding(object):
    def __init__(self, source, status, candidates, reason):
        self.source = source
        self.status = status
        self.candidates = candidates
        self.reason = reason

    @property
    def target(self):
        if self.status == 'located' and self.candidates:
            return self.candidates[0].invocation
        return None

    def to_dict(self):
        return {
            'source': self.source,
            'status': self.status,
            'candidates': [candidate.to_dict() for candidate in self.candidates],
            'reason': self.reason,
            'target': self.target,
        }


def relocate(marked_call, before_source, after_source):
    before_tree = _parse_source(before_source)
    after_tree = _parse_source(after_source)

    source = _as_invocation(marked_call, before_tree)
    targets = _extract_invocations(after_tree)
    return _build_finding(source, _match_invocation(source, targets))

def relocate_all(marked_calls, before_source, after_source):
    before_tree = _parse_source(before_source)
    after_tree = _parse_source(after_source)
    targets = _extract_invocations(after_tree)

    findings = []
    for marked_call in marked_calls:
        source = _as_invocation(marked_call, before_tree)
        findings.append(_build_finding(source, _match_invocation(source, targets)))

    return findings

def _parse_source(source):
    if isinstance(source, tree.CompilationUnit):
        return source
    return parse.parse(source)

def _build_finding(source, candidates):
    if not candidates:
        return RelocationFinding(source, 'unmatched', [], 'no structural match')
    if not _has_structural_evidence(candidates[0]):
        return RelocationFinding(
            source, 'ambiguous', candidates, 'method name alone is not enough')
    if len(candidates) > 1 and _candidates_tie(candidates[0], candidates[1]):
        return RelocationFinding(
            source, 'ambiguous', candidates, 'multiple equivalent matches')
    return RelocationFinding(source, 'located', candidates, 'structural match')

def _as_invocation(marked_call, compilation_unit):
    if isinstance(marked_call, dict):
        if 'context' in marked_call and 'member' in marked_call:
            return marked_call
        if 'position' in marked_call:
            return _as_invocation(marked_call['position'], compilation_unit)
        if 'line' in marked_call:
            position = (marked_call['line'], marked_call.get('column'))
            return _as_invocation(position, compilation_unit)
        if 'member' in marked_call:
            return _as_invocation(marked_call['member'], compilation_unit)
        raise ValueError('unsupported marked call dictionary')

    invocations = _extract_invocations(compilation_unit)
    if isinstance(marked_call, tree.MethodInvocation):
        for invocation in invocations:
            if invocation['node'] is marked_call:
                return invocation
        raise ValueError('marked invocation is not in the before compilation unit')

    if isinstance(marked_call, int):
        for invocation in invocations:
            if invocation['position']['line'] == marked_call:
                return invocation
        raise ValueError('no invocation at marked line')

    if isinstance(marked_call, (tuple, list)):
        line = marked_call[0]
        column = marked_call[1] if len(marked_call) > 1 else None
        for invocation in invocations:
            position = invocation['position']
            if position['line'] == line and (column is None or position['column'] == column):
                return invocation
        raise ValueError('no invocation at marked position')

    if isinstance(marked_call, string_types):
        matching = [invocation for invocation in invocations
                    if invocation['member'] == marked_call]
        if len(matching) == 1:
            return matching[0]
        if not matching:
            raise ValueError('no invocation with marked member name')
        raise ValueError('member name is ambiguous')

    raise TypeError('unsupported marked call type')

def _extract_invocations(compilation_unit):
    invocations = []
    for path, node in compilation_unit.filter(tree.MethodInvocation):
        type_stack = []
        method_stack = []
        for ancestor in path:
            if isinstance(ancestor, tree.ClassDeclaration):
                type_stack.append(ancestor.name)
            elif isinstance(ancestor, tree.ClassCreator):
                type_stack.append(_anonymous_class_name(ancestor))
            elif isinstance(ancestor, (tree.MethodDeclaration,
                                       tree.ConstructorDeclaration)):
                method_stack.append(ancestor.name)

        position = node.position
        invocations.append({
            'node': node,
            'member': node.member,
            'qualifier': _expression_signature(node.qualifier),
            'arguments': tuple(_expression_signature(argument)
                               for argument in node.arguments),
            'context': tuple(type_stack),
            'method_chain': tuple(method_stack),
            'local_classes': tuple(name for name in type_stack[1:]),
            'position': {
                'line': position.line if position else None,
                'column': position.column if position else None,
            },
        })
    return invocations

def _match_invocation(source, targets):
    candidates = []
    for target in targets:
        score = 0
        reasons = []
        relation_matches = 0

        if target['member'] == source['member']:
            score += 1
            reasons.append('member')
        else:
            continue

        if target['qualifier'] == source['qualifier']:
            score += 1
            reasons.append('qualifier')

        if target['arguments'] == source['arguments']:
            score += 2
            reasons.append('arguments')

        if target['method_chain'] == source['method_chain']:
            score += 3
            reasons.append('method_chain')
            relation_matches += 1
        elif _chain_related(source['method_chain'], target['method_chain']):
            score += 2
            reasons.append('method_chain_prefix')
            relation_matches += 1

        if source['local_classes'] and target['local_classes'] == source['local_classes']:
            score += 2
            reasons.append('local_classes')
            relation_matches += 1
        if target['context'] == source['context']:
            score += 1
            reasons.append('type_context')

        candidates.append(RelocationCandidate(
            target, score, tuple(reasons), relation_matches))

    candidates.sort(key=lambda candidate: candidate.score, reverse=True)
    return candidates

def _has_structural_evidence(candidate):
    return any(reason in candidate.reasons
               for reason in ('method_chain', 'method_chain_prefix', 'local_classes'))

def _candidates_tie(left, right):
    if left.score == right.score:
        return True
    structural = {'method_chain', 'method_chain_prefix', 'local_classes'}
    left_structural = structural.intersection(left.reasons)
    right_structural = structural.intersection(right.reasons)
    return bool(left_structural and right_structural)

def _chain_related(left, right):
    if not left or not right:
        return False
    shared = min(len(left), len(right))
    return left[:shared] == right[:shared]

def _anonymous_class_name(node):
    type_name = getattr(node.type, 'name', None)
    if type_name is None:
        return '<anonymous>'
    return '<anonymous:%s>' % type_name

def _expression_signature(node):
    if node is None:
        return None

    if not isinstance(node, tree.Node):
        return ('value', node)

    if isinstance(node, tree.MethodInvocation):
        return ('method', node.member,
                _expression_signature(node.qualifier),
                tuple(_expression_signature(argument) for argument in node.arguments))

    if isinstance(node, tree.MemberReference):
        return ('member', node.member, _expression_signature(node.qualifier))

    if isinstance(node, tree.Literal):
        return ('literal', node.value)

    if isinstance(node, tree.BinaryOperation):
        return ('binary', node.operator,
                _expression_signature(node.operandl),
                _expression_signature(node.operandr))

    if isinstance(node, tree.Assignment):
        return ('assignment', node.type,
                _expression_signature(node.expressionl),
                _expression_signature(node.value))

    if isinstance(node, tree.ClassCreator):
        return ('class_creator', _type_signature(node.type),
                tuple(_expression_signature(argument) for argument in node.arguments))

    children = []
    for child in node.children:
        if isinstance(child, tree.Node):
            children.append(_expression_signature(child))
        elif isinstance(child, (list, tuple)):
            children.append(tuple(_expression_signature(item)
                                  for item in child if isinstance(item, tree.Node)))
    return (type(node).__name__, tuple(children))

def _type_signature(node):
    if node is None:
        return None
    return (type(node).__name__, getattr(node, 'name', None),
            tuple(getattr(node, 'dimensions', ()) or ()))
