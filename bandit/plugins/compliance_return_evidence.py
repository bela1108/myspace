#
# SPDX-License-Identifier: Apache-2.0
r"""
======================================================
B114: Test for return data missing compliance evidence
======================================================

Generated helper functions are expected to return data together with its
compliance classification. This defensive check verifies that the data
returned by explicitly registered functions actually carries confirmed
classification evidence on every return path.

The check is intentionally narrow:

- Only functions listed in the ``registered_functions`` config
  option are analyzed, and only locally synthesized source samples are
  used to validate the rule.
- Evidence identity is tracked through local variables: a name bound to
  the result of a registered evidence call carries evidence until a
  same-name local assignment overwrites it.
- Early exits are analyzed per return point, so a ``return``
  inside a branch is evaluated with the state that is actually reachable
  there.
- Evidence that exists only on some paths is preserved as a distinct
  partial state instead of being collapsed into a pass/fail verdict.
- Unknown external calls are never inferred: their results are reported
  as undetermined at low confidence, not as confirmed or missing
  evidence.

Every diagnostic points back to the specific return element it belongs
to.

**Config Options:**

.. code-block:: yaml

    compliance_return_evidence:
        # Only these functions are checked (explicit registration)
        registered_functions:
            - build_response
        # Calls whose result is confirmed compliance evidence
        evidence_calls:
            - classify
            - compliance.tag

:Example:

.. code-block:: none

    >> Issue: Return element(s) 0, 1 of registered function
    'build_response' lack compliance evidence (evidence confirmed on
    1 of 2 return path(s)).
       Severity: Medium   Confidence: High
       CWE: CWE-703 (https://cwe.mitre.org/data/definitions/703.html)
       Location: examples/compliance_return_evidence.py:26:8

.. versionadded:: 1.9.3

"""
import ast

import bandit
from bandit.core import issue
from bandit.core import test_properties as test
from bandit.core import utils

_EVIDENCE = "evidence"
_PLAIN = "plain"
_PARTIAL = "partial"
_UNKNOWN = "unknown"


def _merge_state(left, right):
    """Join two states that reach the same program point."""
    if left == right:
        return left
    pair = {left, right}
    if _UNKNOWN in pair:
        # Evidence confirmed on one side survives as partial knowledge;
        # anything else undetermined stays undetermined.
        if pair & {_EVIDENCE, _PARTIAL}:
            return _PARTIAL
        return _UNKNOWN
    return _PARTIAL


def _fold_states(states):
    """Combine the states of sub-expressions into one state."""
    if not states:
        return _PLAIN
    result = states[0]
    for state in states[1:]:
        result = _merge_state(result, state)
    return result


def _matches_registered(qualname, patterns):
    for pattern in patterns:
        if qualname == pattern:
            return True
        if "." not in pattern and qualname.split(".")[-1] == pattern:
            return True
        if qualname.endswith("." + pattern):
            return True
    return False


def _eval_expr(node, symbols, evidence_calls, import_aliases):
    """Classify a returned expression as evidence/plain/partial/unknown."""
    if isinstance(node, ast.Constant):
        return _PLAIN
    if isinstance(node, ast.Name):
        return symbols.get(node.id, _UNKNOWN)
    if isinstance(node, ast.Call):
        qualname = utils.get_call_name(node, import_aliases)
        if qualname and _matches_registered(qualname, evidence_calls):
            return _EVIDENCE
        # Unknown external call: never inferred as evidence or plain.
        return _UNKNOWN
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return _fold_states(
            [_eval_expr(elt, symbols, evidence_calls, import_aliases)
             for elt in node.elts]
        )
    if isinstance(node, ast.Dict):
        parts = [
            _eval_expr(item, symbols, evidence_calls, import_aliases)
            for pair in zip(node.keys, node.values)
            for item in pair
            if item is not None
        ]
        return _fold_states(parts)
    if isinstance(node, ast.Starred):
        return _eval_expr(node.value, symbols, evidence_calls,
                          import_aliases)
    if isinstance(node, ast.IfExp):
        return _merge_state(
            _eval_expr(node.body, symbols, evidence_calls, import_aliases),
            _eval_expr(node.orelse, symbols, evidence_calls, import_aliases),
        )
    if isinstance(node, ast.NamedExpr):
        state = _eval_expr(node.value, symbols, evidence_calls,
                           import_aliases)
        if isinstance(node.target, ast.Name):
            symbols[node.target.id] = state
        return state
    if isinstance(node, (ast.Attribute, ast.Subscript, ast.Await,
                         ast.Lambda)):
        return _UNKNOWN
    children = [
        _eval_expr(child, symbols, evidence_calls, import_aliases)
        for child in ast.iter_child_nodes(node)
        if isinstance(child, ast.expr)
    ]
    return _fold_states(children)


def _bind_target(target, state, value, symbols, evidence_calls,
                 import_aliases):
    if isinstance(target, ast.Name):
        symbols[target.id] = state
    elif isinstance(target, (ast.Tuple, ast.List)):
        elts = target.elts
        values = None
        if isinstance(value, (ast.Tuple, ast.List)) and \
                len(value.elts) == len(elts):
            values = value.elts
        for idx, elt in enumerate(elts):
            if values is not None:
                elt_state = _eval_expr(values[idx], symbols,
                                       evidence_calls, import_aliases)
                _bind_target(elt, elt_state, values[idx], symbols,
                             evidence_calls, import_aliases)
            else:
                _bind_target(elt, state, value, symbols, evidence_calls,
                             import_aliases)
    elif isinstance(target, ast.Starred):
        _bind_target(target.value, state, value, symbols, evidence_calls,
                     import_aliases)


def _merge_symbols(left, right):
    merged = {}
    for name in set(left) | set(right):
        merged[name] = _merge_state(
            left.get(name, _UNKNOWN), right.get(name, _UNKNOWN)
        )
    return merged


def _exec_stmt(stmt, symbols, evidence_calls, import_aliases):
    """Apply one statement to the symbol table.

    Returns a tuple of the updated table and a flag telling whether the
    statement definitely leaves the function (return/raise), so early
    exits do not pollute the state of the statements that follow them.
    """
    if isinstance(stmt, ast.Assign):
        state = _eval_expr(stmt.value, symbols, evidence_calls,
                           import_aliases)
        for target in stmt.targets:
            _bind_target(target, state, stmt.value, symbols,
                         evidence_calls, import_aliases)
    elif isinstance(stmt, ast.AnnAssign):
        if stmt.value is not None:
            state = _eval_expr(stmt.value, symbols, evidence_calls,
                               import_aliases)
            _bind_target(stmt.target, state, stmt.value, symbols,
                         evidence_calls, import_aliases)
    elif isinstance(stmt, ast.AugAssign):
        if isinstance(stmt.target, ast.Name):
            symbols[stmt.target.id] = _merge_state(
                symbols.get(stmt.target.id, _UNKNOWN),
                _eval_expr(stmt.value, symbols, evidence_calls,
                           import_aliases),
            )
    elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
        for alias in stmt.names:
            symbols[alias.asname or alias.name.split(".")[0]] = _PLAIN
    elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef,
                           ast.ClassDef)):
        # A nested definition rebinds the name to a plain local object.
        symbols[stmt.name] = _PLAIN
    elif isinstance(stmt, ast.Delete):
        for target in stmt.targets:
            if isinstance(target, ast.Name):
                symbols.pop(target.id, None)
    elif isinstance(stmt, ast.If):
        body_symbols, body_exits = _exec_stmt_list(
            stmt.body, dict(symbols), evidence_calls, import_aliases)
        else_symbols, else_exits = _exec_stmt_list(
            stmt.orelse, dict(symbols), evidence_calls, import_aliases)
        if body_exits and else_exits:
            return symbols, True
        if body_exits:
            symbols.clear()
            symbols.update(else_symbols)
            return symbols, False
        if else_exits:
            symbols.clear()
            symbols.update(body_symbols)
            return symbols, False
        symbols.clear()
        symbols.update(_merge_symbols(body_symbols, else_symbols))
        return symbols, False
    elif isinstance(stmt, ast.Try):
        body_symbols, body_exits = _exec_stmt_list(
            stmt.body, dict(symbols), evidence_calls, import_aliases)
        continuations = []
        if not body_exits:
            continuations.append(body_symbols)
        for handler in stmt.handlers:
            handler_symbols, handler_exits = _exec_stmt_list(
                handler.body, dict(symbols), evidence_calls, import_aliases)
            if not handler_exits:
                continuations.append(handler_symbols)
        if not continuations:
            return symbols, True
        merged = continuations[0]
        for continuation in continuations[1:]:
            merged = _merge_symbols(merged, continuation)
        if stmt.orelse and not body_exits:
            merged, _ = _exec_stmt_list(
                stmt.orelse, merged, evidence_calls, import_aliases)
        if stmt.finalbody:
            merged, final_exits = _exec_stmt_list(
                stmt.finalbody, merged, evidence_calls, import_aliases)
            if final_exits:
                return symbols, True
        symbols.clear()
        symbols.update(merged)
        return symbols, False
    elif isinstance(stmt, (ast.For, ast.While)):
        if isinstance(stmt, ast.For):
            state = _eval_expr(stmt.iter, symbols, evidence_calls,
                               import_aliases)
            _bind_target(stmt.target, state, stmt.iter, symbols,
                         evidence_calls, import_aliases)
        body_symbols, body_exits = _exec_stmt_list(
            stmt.body, dict(symbols), evidence_calls, import_aliases)
        if not body_exits:
            # The loop may also run zero times, so join both outcomes.
            symbols.clear()
            symbols.update(_merge_symbols(symbols, body_symbols))
        if stmt.orelse:
            _exec_stmt_list(stmt.orelse, symbols, evidence_calls,
                            import_aliases)
    elif isinstance(stmt, (ast.With, ast.AsyncWith)):
        for item in stmt.items:
            if item.optional_vars is not None:
                state = _eval_expr(item.context_expr, symbols,
                                   evidence_calls, import_aliases)
                _bind_target(item.optional_vars, state,
                             item.context_expr, symbols, evidence_calls,
                             import_aliases)
        return _exec_stmt_list(stmt.body, symbols, evidence_calls,
                               import_aliases)
    elif isinstance(stmt, (ast.Return, ast.Raise)):
        return symbols, True
    return symbols, False


def _exec_stmt_list(stmts, symbols, evidence_calls, import_aliases):
    for stmt in stmts:
        _, exits = _exec_stmt(stmt, symbols, evidence_calls,
                              import_aliases)
        if exits:
            return symbols, True
    return symbols, False


def _enclosing_function(node):
    parent = getattr(node, "_bandit_parent", None)
    while parent is not None:
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return parent
        parent = getattr(parent, "_bandit_parent", None)
    return None


def _function_qualname(func):
    names = [func.name]
    parent = getattr(func, "_bandit_parent", None)
    while parent is not None:
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef,
                               ast.ClassDef)):
            names.append(parent.name)
        parent = getattr(parent, "_bandit_parent", None)
    return ".".join(reversed(names))


def _is_registered(func, registered):
    qualname = _function_qualname(func)
    return _matches_registered(qualname, registered)


def _initial_symbols(func):
    symbols = {}
    args = func.args
    parameters = (
        list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
    )
    if args.vararg:
        parameters.append(args.vararg)
    if args.kwarg:
        parameters.append(args.kwarg)
    for parameter in parameters:
        # Callers are not analyzed, so arguments stay undetermined.
        symbols[parameter.arg] = _UNKNOWN
    return symbols


def _symbols_at_return(func, ret, evidence_calls, import_aliases):
    """Replay the statement path from the function body to the return."""
    # The path is found by descending from the function: sibling returns
    # later in the file have no _bandit_parent link yet when an earlier
    # return is being checked.
    path = []

    def _descend(node):
        for _, value in ast.iter_fields(node):
            items = value if isinstance(value, list) else [value]
            for item in items:
                if not isinstance(item, ast.AST):
                    continue
                if item is ret or _descend(item):
                    path.append(item)
                    return True
        return False

    if not _descend(func):
        return None
    path.reverse()
    symbols = _initial_symbols(func)
    owner = func
    for target in path:
        found = False
        for _, value in ast.iter_fields(owner):
            if isinstance(value, list) and any(
                    item is target for item in value):
                idx = next(
                    i for i, item in enumerate(value) if item is target
                )
                _exec_stmt_list(value[:idx], symbols, evidence_calls,
                                import_aliases)
                found = True
                break
        if not found:
            return None
        owner = target
    return symbols


def _return_elements(ret):
    if ret.value is None:
        return []
    if isinstance(ret.value, ast.Tuple):
        return list(ret.value.elts)
    return [ret.value]


def _function_returns(func):
    returns = []

    def _visit(node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef,
                                  ast.Lambda, ast.ClassDef)):
                continue
            if isinstance(child, ast.Return):
                returns.append(child)
            _visit(child)

    _visit(func)
    return returns


def gen_config(name):
    if name == "compliance_return_evidence":
        return {
            "registered_functions": [],
            "evidence_calls": [],
        }


@test.takes_config("compliance_return_evidence")
@test.checks("Return")
@test.test_id("B114")
def compliance_return_evidence(context, config):
    """**B114: Test for return data missing compliance evidence**

    Only explicitly registered functions are checked. Each return element
    is classified as confirmed evidence, plain data, partial evidence
    (confirmed on some paths only) or undetermined (unknown external
    calls are never inferred). Diagnostics point back to the specific
    return element.
    """
    registered = (config or {}).get("registered_functions") or []
    evidence_calls = (config or {}).get("evidence_calls") or []
    if not registered or not evidence_calls:
        return None

    ret = context.node
    func = _enclosing_function(ret)
    if func is None or not _is_registered(func, registered):
        return None

    elements = _return_elements(ret)
    if not elements:
        return None

    import_aliases = context.import_aliases or {}
    symbols = _symbols_at_return(func, ret, evidence_calls, import_aliases)
    if symbols is None:
        return None
    states = [
        _eval_expr(element, symbols, evidence_calls, import_aliases)
        for element in elements
    ]

    # Preserve the partial state: evidence confirmed on some return
    # paths of this function only.
    evidence_paths = 0
    all_returns = _function_returns(func)
    for other in all_returns:
        other_symbols = _symbols_at_return(
            func, other, evidence_calls, import_aliases)
        if other_symbols is None:
            continue
        other_states = [
            _eval_expr(element, other_symbols, evidence_calls,
                       import_aliases)
            for element in _return_elements(other)
        ]
        if _EVIDENCE in other_states:
            evidence_paths += 1

    missing = [
        (idx, element)
        for idx, (element, state) in enumerate(zip(elements, states))
        if state in (_PLAIN, _PARTIAL)
    ]
    undetermined = [
        (idx, element)
        for idx, (element, state) in enumerate(zip(elements, states))
        if state == _UNKNOWN
    ]

    if missing:
        indexes = ", ".join(str(idx) for idx, _ in missing)
        severity = bandit.MEDIUM if evidence_paths else bandit.HIGH
        confidence = (
            bandit.HIGH
            if all(states[idx] == _PLAIN for idx, _ in missing)
            else bandit.MEDIUM
        )
        first = missing[0][1]
        return bandit.Issue(
            severity=severity,
            confidence=confidence,
            cwe=issue.Cwe.IMPROPER_CHECK_OF_EXCEPT_COND,
            text="Return element(s) %s of registered function '%s' lack "
                 "compliance evidence (evidence confirmed on %d of %d "
                 "return path(s))." % (
                     indexes, func.name, evidence_paths, len(all_returns)),
            lineno=first.lineno,
            col_offset=first.col_offset,
        )
    if undetermined:
        indexes = ", ".join(str(idx) for idx, _ in undetermined)
        first = undetermined[0][1]
        return bandit.Issue(
            severity=bandit.LOW,
            confidence=bandit.LOW,
            cwe=issue.Cwe.IMPROPER_CHECK_OF_EXCEPT_COND,
            text="Cannot determine compliance evidence for return "
                 "element(s) %s of registered function '%s'; unknown "
                 "external calls are not inferred." % (indexes, func.name),
            lineno=first.lineno,
            col_offset=first.col_offset,
        )
    return None
