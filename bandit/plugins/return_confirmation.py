# SPDX-License-Identifier: Apache-2.0
r"""
==============================================
B901: Return without a recorded terminal state
==============================================

Some business workflows require every function which reports a completed
terminal result to persist a confirmation state before that result is
returned. Exceptional exits may communicate an explicit terminal state with
``raise`` instead of a confirmation write.

This check is intentionally opt-in. It performs an intra-procedural, path
sensitive static analysis and reports the concrete ``return`` statement whose
reachable paths do not all contain a configured confirmation write.

The analysis models:

* ``try`` / ``except`` / ``else`` / ``finally``, including confirmation in
  ``finally`` blocks and re-raised exceptions;
* loops with early ``return``, ``break`` and ``continue``;
* structured ``if`` branches;
* logging calls, which can never themselves be confirmation writes.

Control flow which cannot be represented precisely is not silently passed.
It is reported with low confidence as requiring manual review. A configured
legacy-return exception is also reported as a reviewed exception rather than
being treated as a normal passing path.

**Config Options:**

.. code-block:: yaml

    return_confirmation:
      enabled: true
      status_writes:
        calls: ["*.update_status", "*.set_state"]
        assignments: ["*.status", "*.state"]
      completed_returns:
        values: ["completed", "done", "success"]
        calls: ["*.completed", "JobResult"]
        dict_keys: ["status", "state"]
      legacy_returns:
        values: ["unchanged", "retained"]
        calls: ["ExistingState"]
      logging_calls: ["logging.*", "logger.*", "log.*"]

``fnmatch`` patterns are matched against dotted call or attribute names.
For example, ``*.update_status`` matches ``self.repo.update_status``.

:Example:

.. code-block:: none

    >> Issue: [B901:return_confirmation] Completed return is missing a
       confirmation write on one or more reachable paths.
       Severity: Medium   Confidence: High
       Location: examples/return_confirmation.py:12:16

.. versionadded:: 1.8.3
"""
import ast
import fnmatch

import bandit
from bandit.core import test_properties as test


def gen_config(name):
    if name == "return_confirmation":
        return {
            "enabled": False,
            "status_writes": {
                "calls": [],
                "assignments": [],
            },
            "completed_returns": {
                "values": [],
                "calls": [],
                "dict_keys": ["status", "state"],
            },
            "legacy_returns": {
                "values": [],
                "calls": [],
            },
            "logging_calls": ["logging.*", "logger.*", "log.*"],
        }
    return None


def _dotted_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        if base is None:
            return None
        return base + "." + node.attr
    if isinstance(node, ast.Call):
        return _dotted_name(node.func)
    return None


def _matches(name, patterns):
    return bool(name) and any(
        fnmatch.fnmatchcase(name, pattern) for pattern in patterns
    )


def _literal_values(node):
    values = set()
    if isinstance(node, ast.Constant):
        values.add(node.value)
    elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        for value in _literal_values(node.operand):
            if isinstance(value, (int, float)):
                values.add(-value)
    elif isinstance(node, ast.Dict):
        for value in node.values:
            values.update(_literal_values(value))
    elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for element in node.elts:
            values.update(_literal_values(element))
    return values


def _dict_status_values(node, keys):
    values = set()
    if isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values):
            if isinstance(key, ast.Constant) and key.value in keys:
                values.update(_literal_values(value))
    return values


class _Patterns:
    def __init__(self, config):
        writes = config.get("status_writes", {})
        completed = config.get("completed_returns", {})
        legacy = config.get("legacy_returns", {})
        self.status_write_calls = writes.get("calls", [])
        self.status_write_assignments = writes.get("assignments", [])
        self.completed_values = completed.get("values", [])
        self.completed_calls = completed.get("calls", [])
        self.status_keys = completed.get("dict_keys", [])
        self.legacy_values = legacy.get("values", [])
        self.legacy_calls = legacy.get("calls", [])
        self.logging_calls = config.get("logging_calls", [])

    def is_logging_call(self, node):
        return isinstance(node, ast.Call) and _matches(
            _dotted_name(node), self.logging_calls
        )

    def is_status_write(self, node):
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        elif isinstance(node, ast.AugAssign):
            targets = [node.target]
        else:
            targets = []
        for target in targets:
            if _matches(
                _dotted_name(target), self.status_write_assignments
            ):
                return True
        return (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Call)
            and not self.is_logging_call(node.value)
            and _matches(
                _dotted_name(node.value), self.status_write_calls
            )
        )

    def classify_return(self, node, aliases=None):
        value = node.value
        if value is None:
            return "other"
        values = _literal_values(value)
        values.update(_dict_status_values(value, self.status_keys))
        if isinstance(value, ast.Name) and aliases:
            values.update(
                aliases.get("values", {}).get(value.id, set())
            )
            origin = aliases.get("calls", {}).get(value.id)
        else:
            origin = value if isinstance(value, ast.Call) else None
        if any(value in self.legacy_values for value in values):
            return "legacy"
        if any(value in self.completed_values for value in values):
            return "completed"
        if origin is not None and _matches(
            _dotted_name(origin), self.legacy_calls
        ):
            return "legacy"
        if origin is not None and _matches(
            _dotted_name(origin), self.completed_calls
        ):
            return "completed"
        return "other"

    def logging_only_note(self, node, function_node, parents):
        value = node.value
        if value is None or not isinstance(value, ast.Name):
            return ""
        name = value.id
        other_uses = [value]
        for child in ast.walk(function_node):
            if child is value or not isinstance(child, ast.Name):
                continue
            if child.id == name and isinstance(child.ctx, ast.Load):
                other_uses.append(child)
        if all(
            self._used_by_logging(use, parents) for use in other_uses[1:]
        ) and len(other_uses) > 1:
            return " Returned value is only observed in logging calls."
        return ""

    def _used_by_logging(self, node, parents):
        parent = parents.get(node)
        while parent is not None:
            if self.is_logging_call(parent):
                return True
            parent = parents.get(parent)
        return False


class _FlowNode:
    """A statement or synthetic marker in a function flow graph."""

    def __init__(self, node=None, kind="stmt", line=None):
        self.node = node
        self.kind = kind
        self.line = line if line is not None else getattr(node, "lineno", 0)
        self.normal = []
        self.raises = []


class _FlowBuilder:
    """Build conservative structured control flow for one function."""

    def __init__(self):
        self.nodes = []
        self.uncertain = []
        self.returns = []
        self.entry = self._add(kind="entry", line=1)
        self.raise_exit = self._add(kind="raise-exit", line=1)
        self.loop_stack = []
        self.try_stack = []

    def _add(self, node=None, kind="stmt", line=None):
        flow_node = _FlowNode(node, kind, line)
        self.nodes.append(flow_node)
        return flow_node

    @staticmethod
    def _link(source, target):
        if target is not None and target not in source.normal:
            source.normal.append(target)

    @staticmethod
    def _link_raise(source, target):
        if target is not None and target not in source.raises:
            source.raises.append(target)

    def _note_uncertain(self, node, reason):
        self.uncertain.append((getattr(node, "lineno", 0), reason))

    def build(self, function_node):
        end = self._build_sequence(function_node.body, self.entry)
        if end is not None:
            self._link(end, self.raise_exit)
        return self

    def _build_sequence(self, statements, start):
        current = start
        for statement in statements:
            current = self._build_statement(statement, current)
            if current is None:
                break
        return current

    def _build_statement(self, statement, current):
        if current is None:
            return None
        if isinstance(statement, ast.If):
            return self._build_if(statement, current)
        if isinstance(statement, ast.Try):
            if self.try_stack:
                self._note_uncertain(
                    statement,
                    "nested try/finally exception flow is not modeled",
                )
            return self._build_try(statement, current)
        if isinstance(statement, (ast.For, ast.While)):
            return self._build_loop(statement, current)
        try_star = getattr(ast, "TryStar", ())
        if isinstance(statement, try_star):
            self._note_uncertain(
                statement, "exception group handling is not modeled"
            )
        if isinstance(statement, ast.With):
            self._note_uncertain(
                statement, "context manager control flow is not modeled"
            )
        if hasattr(ast, "Match") and isinstance(statement, ast.Match):
            self._note_uncertain(statement, "match statement is not modeled")
        if isinstance(
            statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            self._note_uncertain(
                statement, "nested definition may hide control flow"
            )

        flow_node = self._add(statement)
        self._link(current, flow_node)
        if self._may_raise(statement):
            for target in self._exception_targets():
                self._link_raise(flow_node, target)

        if isinstance(statement, ast.Return):
            self.returns.append(flow_node)
            if self.try_stack:
                self.try_stack[-1]["returns"].append(flow_node)
            return None
        if isinstance(statement, ast.Raise):
            self._route_raise(flow_node)
            return None
        if isinstance(statement, ast.Break):
            return self._route_break(flow_node)
        if isinstance(statement, ast.Continue):
            return self._route_continue(flow_node)
        return flow_node

    def _build_if(self, statement, current):
        branch = self._add(statement, kind="branch")
        self._link(current, branch)
        if self._may_raise(statement.test):
            for target in self._exception_targets():
                self._link_raise(branch, target)
        body_end = self._build_sequence(statement.body, branch)
        else_end = self._build_sequence(statement.orelse, branch)
        ends = [end for end in (body_end, else_end) if end is not None]
        if not ends:
            return None
        if len(ends) == 1:
            return ends[0]
        merge = self._add(kind="merge", line=statement.lineno)
        for end in ends:
            self._link(end, merge)
        return merge

    def _build_loop(self, statement, current):
        header = self._add(statement, kind="loop-header")
        self._link(current, header)
        loop_source = (
            statement.iter
            if isinstance(statement, ast.For)
            else statement.test
        )
        if self._may_raise(loop_source):
            if isinstance(statement, ast.For):
                reason = (
                    "iterator exception control flow is not modeled"
                )
            else:
                reason = (
                    "loop condition exception control flow "
                    "is not modeled"
                )
            self.uncertain.append((header.line, reason))
            for target in self._exception_targets():
                self._link_raise(header, target)
        loop_exit = self._add(statement, kind="loop-exit")
        state = {
            "header": header,
            "exit": loop_exit,
            "breaks": [],
            "continues": [],
        }
        self.loop_stack.append(state)
        body_end = self._build_sequence(statement.body, header)
        self.loop_stack.pop()
        if body_end is not None:
            self._link(body_end, header)
        for continue_node in state["continues"]:
            self._link(continue_node, header)
        self._link(header, loop_exit)
        for break_node in state["breaks"]:
            self._link(break_node, loop_exit)
        if statement.orelse:
            return self._build_sequence(statement.orelse, loop_exit)
        return loop_exit

    def _build_try(self, statement, current):
        try_node = self._add(statement, kind="try")
        self._link(current, try_node)
        handler_entries = [
            self._add(handler, kind="except")
            for handler in statement.handlers
        ]
        finally_node = None
        if statement.finalbody:
            finally_node = self._add(
                kind="finally", line=statement.lineno
            )
        scope = {
            "handlers": handler_entries,
            "finally": finally_node,
            "raises": [],
            "breaks": [],
            "continues": [],
            "returns": [],
        }
        self.try_stack.append(scope)
        try_end = self._build_sequence(statement.body, try_node)
        self.try_stack.pop()

        handler_ends = []
        for handler_node, handler in zip(
            handler_entries, statement.handlers
        ):
            handler_end = self._build_sequence(handler.body, handler_node)
            if handler_end is not None:
                handler_ends.append(handler_end)

        normal_ends = []
        if try_end is not None:
            if statement.orelse:
                else_end = self._build_sequence(
                    statement.orelse, try_end
                )
                if else_end is not None:
                    normal_ends.append(else_end)
            else:
                normal_ends.append(try_end)
        normal_ends.extend(handler_ends)

        if finally_node is None:
            for break_node in scope["breaks"]:
                self._route_break(break_node)
            for continue_node in scope["continues"]:
                self._route_continue(continue_node)
            for return_node in scope["returns"]:
                self._link(return_node, self.raise_exit)
            for raise_node in scope["raises"]:
                self._link_raise(raise_node, self.raise_exit)
            return self._merge_ends(normal_ends, statement.lineno)

        for end in normal_ends:
            self._link(end, finally_node)
        for raise_node in scope["raises"]:
            self._link_raise(raise_node, finally_node)
        for break_node in scope["breaks"]:
            self._link(break_node, finally_node)
        for continue_node in scope["continues"]:
            self._link(continue_node, finally_node)
        for return_node in scope["returns"]:
            self._link(return_node, finally_node)

        finally_end = self._build_sequence(
            statement.finalbody, finally_node
        )
        after = self._add(kind="after-finally", line=statement.lineno)
        if finally_end is not None:
            self._link(finally_end, after)
        for break_node in scope["breaks"]:
            target = self._loop_exit(break_node)
            if target is not None:
                self._link(after, target)
        for continue_node in scope["continues"]:
            if self.loop_stack:
                self._link(after, self.loop_stack[-1]["header"])
        for return_node in scope["returns"]:
            self._link(after, return_node)
        for raise_node in scope["raises"]:
            self._link_raise(after, raise_node)
        return after

    def _merge_ends(self, ends, line):
        ends = [end for end in ends if end is not None]
        if not ends:
            return None
        if len(ends) == 1:
            return ends[0]
        merge = self._add(kind="merge", line=line)
        for end in ends:
            self._link(end, merge)
        return merge

    def _exception_targets(self):
        if not self.try_stack:
            return [self.raise_exit]
        scope = self.try_stack[-1]
        if scope["handlers"]:
            return scope["handlers"]
        if scope["finally"] is not None:
            return [scope["finally"]]
        if len(self.try_stack) > 1:
            outer = self.try_stack[-2]
            return outer["handlers"] or [self.raise_exit]
        return [self.raise_exit]

    def _route_raise(self, flow_node):
        for target in self._exception_targets():
            self._link_raise(flow_node, target)
        if self.try_stack:
            self.try_stack[-1]["raises"].append(flow_node)

    def _route_break(self, flow_node):
        if self.try_stack:
            self.try_stack[-1]["breaks"].append(flow_node)
            if self.loop_stack:
                self._link(flow_node, self.loop_stack[-1]["exit"])
            return None
        target = self._loop_exit(flow_node)
        if target is not None:
            self._link(flow_node, target)
        return None

    def _route_continue(self, flow_node):
        if self.try_stack:
            self.try_stack[-1]["continues"].append(flow_node)
            if self.loop_stack:
                self._link(flow_node, self.loop_stack[-1]["header"])
            return None
        if self.loop_stack:
            self._link(flow_node, self.loop_stack[-1]["header"])
        return None

    def _loop_exit(self, flow_node):
        if not self.loop_stack:
            self._note_uncertain(flow_node.node, "break outside a loop")
            return None
        return self.loop_stack[-1]["exit"]

    @staticmethod
    def _may_raise(node):
        for child in ast.walk(node):
            if isinstance(
                child, (ast.Call, ast.Await, ast.Yield, ast.YieldFrom)
            ):
                return True
        return False


class _ConfirmationAnalyzer:
    """Must-confirmation dataflow over a function control-flow graph."""

    def __init__(self, builder, patterns):
        self.builder = builder
        self.patterns = patterns
        self.facts = {}

    def analyze(self):
        worklist = [self.builder.entry]
        self.facts[self.builder.entry] = (False, frozenset())
        while worklist:
            flow_node = worklist.pop()
            fact = self.facts[flow_node]
            outgoing = [(target, False) for target in flow_node.normal]
            outgoing.extend(
                (target, True) for target in flow_node.raises
            )
            for target, is_exception in outgoing:
                new_fact = self._transfer(
                    flow_node, fact, is_exception
                )
                old_fact = self.facts.get(target)
                if old_fact is None or not self._contains(
                    old_fact, new_fact
                ):
                    merged = new_fact if old_fact is None else self._join(
                        old_fact, new_fact
                    )
                    self.facts[target] = merged
                    worklist.append(target)
        return self

    def return_result(self, flow_node):
        confirmed, reasons = self.facts.get(
            flow_node, (False, frozenset())
        )
        return bool(confirmed), frozenset(reasons)

    def _transfer(self, flow_node, fact, is_exception):
        confirmed, reasons = fact
        node = flow_node.node
        new_reasons = set(reasons)
        if is_exception:
            new_confirmed = False
        elif node is not None and self.patterns.is_status_write(node):
            new_confirmed = True
        else:
            new_confirmed = confirmed
        for line, reason in self.builder.uncertain:
            if line == flow_node.line:
                new_reasons.add((line, reason))
        return new_confirmed, frozenset(new_reasons)

    @staticmethod
    def _join(left, right):
        return (
            left[0] and right[0],
            left[1] | right[1],
        )

    @staticmethod
    def _contains(container, item):
        confirmed_container, reasons_container = container
        confirmed_item, reasons_item = item
        return (not confirmed_item or confirmed_container) and (
            reasons_item <= reasons_container
        )


def _parent_map(function_node):
    parents = {}
    for parent in ast.walk(function_node):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent
    return parents


def _local_aliases(function_node, patterns):
    value_map = {}
    call_map = {}
    for node in ast.walk(function_node):
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Name):
            continue
        values = _literal_values(node.value)
        values.update(
            _dict_status_values(node.value, patterns.status_keys)
        )
        if values:
            value_map[target.id] = values
        elif isinstance(node.value, ast.Call):
            call_map[target.id] = node.value
        elif isinstance(node.value, ast.Name):
            if node.value.id in value_map:
                value_map[target.id] = value_map[node.value.id]
            if node.value.id in call_map:
                call_map[target.id] = call_map[node.value.id]
    return {"values": value_map, "calls": call_map}


def _analyze_function(function_node, config, parents):
    patterns = _Patterns(config)
    aliases = _local_aliases(function_node, patterns)
    builder = _FlowBuilder().build(function_node)
    analyzer = _ConfirmationAnalyzer(builder, patterns).analyze()
    findings = []
    for flow_node in builder.returns:
        return_node = flow_node.node
        kind = patterns.classify_return(return_node, aliases)
        if kind == "other":
            continue
        confirmed, reasons = analyzer.return_result(flow_node)
        if confirmed and not reasons:
            continue
        note = patterns.logging_only_note(
            return_node, function_node, parents
        )
        findings.append(
            {
                "node": return_node,
                "kind": kind,
                "confirmed": confirmed,
                "reasons": reasons,
                "note": note,
            }
        )
    return findings


@test.takes_config
@test.checks("File")
@test.test_id("B901")
def return_confirmation(context, config):
    if not config or not config.get("enabled", False):
        return None

    source = context.file_data
    source.seek(0)
    data = source.read()
    if isinstance(data, bytes):
        data = data.decode("utf-8")
    try:
        tree = ast.parse(data)
    except SyntaxError:
        return None

    issues = []
    for function_node in ast.walk(tree):
        if not isinstance(
            function_node, (ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            continue
        parents = _parent_map(function_node)
        findings = _analyze_function(function_node, config, parents)
        for finding in findings:
            issues.append(_build_issue(finding))
    if not issues:
        return None
    return issues


def _build_issue(finding):
    node = finding["node"]
    reasons = sorted(finding["reasons"])
    if finding["kind"] == "legacy":
        text = (
            "Legacy return can retain the previous state; it is a "
            "configured exception and requires explicit review."
        )
        severity = bandit.LOW
        confidence = bandit.LOW
    elif reasons:
        text = (
            "Completed return has uncertain control flow before "
            "confirmation; manual review is required."
        )
        severity = bandit.MEDIUM
        confidence = bandit.LOW
    else:
        text = (
            "Completed return is missing a confirmation write on one "
            "or more reachable paths."
        )
        severity = bandit.MEDIUM
        confidence = bandit.HIGH
    if reasons:
        details = "; ".join(
            "line %s: %s" % (line, reason) for line, reason in reasons
        )
        text += " Unreviewed control flow: " + details + "."
    text += finding["note"]
    return bandit.Issue(
        severity=severity,
        confidence=confidence,
        text=text,
        lineno=node.lineno,
        col_offset=node.col_offset + 1,
    )
