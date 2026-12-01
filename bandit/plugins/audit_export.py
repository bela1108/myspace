# SPDX-License-Identifier: Apache-2.0
r"""
=======================================================
B616: Sensitive report export outside an audit context
=======================================================

Backend exports of sensitive reports are expected to happen only after a
registered audit context has been entered.  This check is opt-in so that
projects which do not use the audit-context convention are unaffected.

The check understands both synchronous (``with``) and asynchronous
(``async with``) managers.  It keeps the nesting/exit information from the
AST rather than from indentation, so reformatting a block does not change
the diagnostic.  When an export appears outside a context, the reason is
reported (for example ``normal-exit``, ``entry-failed``, or
``unresolved-call``) instead of silently ignoring it.

**Config Options:**

Enable and optionally register the manager names and export call names in
the ``audit_export`` section of the Bandit configuration file::

    audit_export:
        enabled: true
        sync_managers:
            - audit_context
            - AcmeAuditContext
        async_managers:
            - async_audit_context
            - AsyncAcmeAuditContext
        export_calls:
            - export_sensitive_report
            - write_report

Only registered managers establish a valid audit context.  A manager whose
name looks like an audit manager but was not registered is reported as an
entry failure.  The same applies to a manager entered with the wrong
protocol (``with`` for an async manager, or ``async with`` for a sync
manager).  Nested managers with the same name are tracked as a stack, so
leaving the inner manager does not end the outer audit scope.

:Example:

.. code-block:: none

    >> Issue: Sensitive report export 'export_report' is outside a
       registered audit context (reason: normal-exit).
       Severity: High   Confidence: High
       CWE: CWE-284 (https://cwe.mitre.org/data/definitions/284.html)

.. versionadded:: 1.9.0

"""

import ast
import os
import re

import bandit
from bandit.core import issue
from bandit.core import test_properties as test
from bandit.core import utils

_DEFAULT_SYNC_MANAGERS = (
    "audit_context",
    "audit_scope",
    "audit_session",
    "audit_manager",
    "audit_cm",
    "audit_guard",
    "audit_ctx",
    "audit_context_manager",
    "audit_context_cm",
    "audit_log_context",
    "audit_trail_context",
    "sync_audit_context",
    "require_audit_context",
    "sensitive_export_context",
    "sensitive_report_context",
    "sensitive_report_export_context",
    "report_export_context",
    "report_audit_context",
    "audit_export_context",
    "AuditContext",
    "AuditedContext",
    "AuditContextManager",
    "ExportAuditContext",
    "ReportAuditContext",
    "SensitiveExportContext",
    "SensitiveReportContext",
    "ReportExportContext",
)

_DEFAULT_ASYNC_MANAGERS = (
    "async_audit_context",
    "async_audit_scope",
    "async_audit_session",
    "async_audit_manager",
    "async_audit_cm",
    "async_audit_guard",
    "async_audit_ctx",
    "async_audit_context_manager",
    "async_audit_context_cm",
    "async_audit_log_context",
    "async_audit_trail_context",
    "async_require_audit_context",
    "async_sensitive_export_context",
    "async_sensitive_report_context",
    "async_sensitive_report_export_context",
    "async_report_export_context",
    "async_report_audit_context",
    "async_audit_export_context",
    "AsyncAuditContext",
    "AsyncAuditedContext",
    "AsyncAuditContextManager",
    "AsyncExportAuditContext",
    "AsyncReportAuditContext",
    "AsyncSensitiveExportContext",
    "AsyncSensitiveReportContext",
    "AsyncReportExportContext",
)

_DEFAULT_EXPORT_CALLS = (
    "export_report",
    "export_reports",
    "export_sensitive_report",
    "export_sensitive_reports",
    "write_report",
    "write_reports",
    "write_sensitive_report",
    "write_sensitive_reports",
    "save_sensitive_report",
    "save_sensitive_reports",
    "dump_sensitive_report",
    "dump_sensitive_reports",
    "upload_sensitive_report",
    "upload_sensitive_reports",
    "send_sensitive_report",
    "send_sensitive_reports",
    "publish_sensitive_report",
    "publish_sensitive_reports",
)

_EXPORT_VERBS = {
    "export",
    "write",
    "save",
    "dump",
    "upload",
    "send",
    "publish",
    "emit",
    "store",
    "put",
    "archive",
    "persist",
}

_SENSITIVE_NOUNS = {
    "report",
    "reports",
    "sensitive",
    "audit",
    "export",
    "exports",
    "exporter",
    "reporting",
    "reporter",
    "sink",
}

_MANAGER_CONTAINERS = {
    "context",
    "scope",
    "session",
    "manager",
    "guard",
    "cm",
}

ENTRY_FAILED = "entry-failed"
NESTED_SAME_NAME = "nested-same-name"
NORMAL_EXIT = "normal-exit"
NO_CONTEXT = "no-context"
UNRESOLVED_CALL = "unresolved-call"

_REASON_LABELS = {
    ENTRY_FAILED: "entry failed",
    NORMAL_EXIT: "normal exit",
    NO_CONTEXT: "no context entered",
    UNRESOLVED_CALL: "unresolved call",
}


def gen_config(name):
    """Return the opt-in configuration for the audit export check."""
    if name == "audit_export":
        return {
            "enabled": False,
            "sync_managers": list(_DEFAULT_SYNC_MANAGERS),
            "async_managers": list(_DEFAULT_ASYNC_MANAGERS),
            "export_calls": list(_DEFAULT_EXPORT_CALLS),
            "export_receivers": [],
        }
    return None


def _split_name(name):
    """Split snake_case and camelCase names into lower-case tokens."""
    if not name:
        return []
    name = re.sub(r"[^A-Za-z0-9_]+", "_", name)
    parts = []
    for chunk in name.split("_"):
        if not chunk:
            continue
        chunk_parts = [
            match.group(0).lower()
            for match in re.finditer(r"[A-Z]?[a-z0-9]+", chunk)
        ]
        if chunk_parts:
            parts.extend(chunk_parts)
        else:
            parts.append(chunk.lower())
    return parts


def _slug(name):
    """Normalize a manager/call name for case/underscore-insensitive lookup."""
    return "".join(_split_name(name))


def _name_slugs(name):
    """Return the full and trailing-component slugs for a qualified name."""
    if not name:
        return set()
    return {_slug(name), _slug(name.rsplit(".", 1)[-1])}


def _name_list(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if isinstance(item, (str, int))]
    return []


def _bool_option(config, key, default=False):
    value = config.get(key, default)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return bool(value)


def _normalize_config(config):
    """Return a defensive copy of the plugin configuration."""
    if config is True:
        config = {"enabled": True}
    elif config is None:
        # A direct caller did not ask Bandit for the generated default; treat
        # the explicit check call as opt-in.  Bandit itself always supplies
        # the generated config (which defaults to ``enabled: false``).
        config = {"enabled": True}
    elif not isinstance(config, dict):
        config = {}

    normalized = {
        "enabled": _bool_option(config, "enabled", False),
        "sync_managers": _name_list(
            config.get(
                "sync_managers",
                config.get(
                    "sync",
                    config.get(
                        "known_sync_managers",
                        config.get(
                            "registered_sync_managers",
                            config.get("sync_manager_names", None),
                        ),
                    ),
                ),
            )
        ),
        "async_managers": _name_list(
            config.get(
                "async_managers",
                config.get(
                    "async",
                    config.get(
                        "known_async_managers",
                        config.get(
                            "registered_async_managers",
                            config.get("async_manager_names", None),
                        ),
                    ),
                ),
            )
        ),
        "export_calls": _name_list(
            config.get(
                "export_calls",
                config.get(
                    "exports",
                    config.get(
                        "known_exports", config.get("known_export_calls", None)
                    ),
                ),
            )
        ),
        "export_receivers": _name_list(
            config.get("export_receivers", config.get("receivers", None))
        ),
    }

    for entry in _manager_entries(config):
        name, mode = entry
        key = "async_managers" if mode == "async" else "sync_managers"
        normalized[key].append(name)

    if not normalized["sync_managers"] and not normalized["async_managers"]:
        normalized["sync_managers"] = list(_DEFAULT_SYNC_MANAGERS)
        normalized["async_managers"] = list(_DEFAULT_ASYNC_MANAGERS)

    if not normalized["export_calls"]:
        normalized["export_calls"] = list(_DEFAULT_EXPORT_CALLS)

    # Supplying an explicit registry is also an explicit opt-in.  An
    # explicit ``enabled: false`` always wins.
    if "enabled" not in config and (
        normalized["sync_managers"]
        or normalized["async_managers"]
        or normalized["export_calls"]
        or _manager_entries(config)
    ):
        if any(
            key in config
            for key in (
                "sync_managers",
                "async_managers",
                "managers",
                "manager_names",
                "known_managers",
                "registered_managers",
                "registered_contexts",
                "audit_contexts",
                "sync",
                "async",
                "known_sync_managers",
                "known_async_managers",
                "registered_sync_managers",
                "registered_async_managers",
                "sync_manager_names",
                "async_manager_names",
                "export_calls",
                "exports",
                "known_exports",
                "known_export_calls",
                "export_receivers",
                "receivers",
            )
        ):
            normalized["enabled"] = True

    env = os.environ.get("BANDIT_AUDIT_EXPORT", "")
    if env.strip().lower() in ("1", "true", "yes", "on"):
        normalized["enabled"] = True

    return normalized


def _manager_entries(config):
    """Read the flexible manager registry forms into ``(name, mode)``."""
    entries = []
    raw = config.get(
        "managers",
        config.get(
            "registered_managers",
            config.get(
                "registered_contexts",
                config.get(
                    "audit_contexts",
                    config.get(
                        "manager_names", config.get("known_managers", None)
                    ),
                ),
            ),
        ),
    )
    if isinstance(raw, dict):
        if "name" in raw or "qualname" in raw:
            raw = [raw]
        else:
            for mode in ("sync", "async"):
                for name in _name_list(raw.get(mode)):
                    entries.append((name, mode))
            raw = []
    for item in _name_list(raw):
        entries.append((item, _infer_manager_mode(item)))
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                name = item.get("name") or item.get("qualname") or ""
                mode = item.get("mode") or item.get("protocol") or "sync"
                if name:
                    entries.append((str(name), str(mode).lower()))
            elif isinstance(item, str):
                entries.append((item, _infer_manager_mode(item)))
    return entries


def _infer_manager_mode(name):
    return "async" if "async" in _slug(name) else "sync"


def _resolve_call_name(node, aliases):
    """Resolve a call target and explain when it cannot be resolved."""
    if not isinstance(node, ast.Call):
        return "", ""

    func = node.func
    if isinstance(func, ast.Name):
        return aliases.get(func.id, func.id), ""
    if isinstance(func, ast.Attribute):
        name = utils._get_attr_qual_name(func, aliases)
        if name.startswith(".") or not name:
            return func.attr, "attribute receiver could not be resolved"
        return name, ""

    # getattr(obj, "export_report")() is a common dynamic dispatch form.  We
    # can still see the exported name, but not the receiver type.
    if isinstance(func, ast.Call) and isinstance(func.func, ast.Name):
        if func.func.id == "getattr" and len(func.args) >= 2:
            attr = func.args[1]
            if isinstance(attr, ast.Constant) and isinstance(attr.value, str):
                return (
                    attr.value,
                    "dynamic getattr receiver could not be resolved",
                )

    return "", "callable expression could not be resolved"


def _resolve_context_name(node, aliases):
    """Resolve the expression used by a ``with`` item."""
    if isinstance(node, ast.Call):
        name, reason = _resolve_call_name(node, aliases)
        return name, reason
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id), ""
    if isinstance(node, ast.Attribute):
        name = utils._get_attr_qual_name(node, aliases)
        if name.startswith(".") or not name:
            return node.attr, "manager expression could not be resolved"
        return name, ""
    return "", "manager expression could not be resolved"


def _analysis_scope(node):
    """Return the function/module scope containing ``node``."""
    scope = _enclosing_scope(node)
    if scope is not None:
        return scope
    root = node
    while getattr(root, "_bandit_parent", None) is not None:
        root = root._bandit_parent
    return root


def _assignment_map(node):
    """Map simple local assignments to their right-hand expressions."""
    candidates = {}

    def iter_scope(current):
        for child in ast.iter_child_nodes(current):
            if isinstance(
                child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
            ):
                continue
            if isinstance(child, (ast.Assign, ast.AnnAssign)):
                targets = (
                    child.targets
                    if isinstance(child, ast.Assign)
                    else [child.target]
                )
                if child.value is not None:
                    for target in targets:
                        if isinstance(target, ast.Name):
                            line = getattr(child, "lineno", 0)
                            if line <= getattr(node, "lineno", 0):
                                existing = candidates.get(target.id)
                                if existing is None or line >= existing[0]:
                                    candidates[target.id] = (line, child.value)
            yield child
            yield from iter_scope(child)

    for _ in iter_scope(_analysis_scope(node)):
        pass
    return {name: value for name, (_line, value) in candidates.items()}


def _resolve_manager_expression(expr, aliases, assignments):
    """Resolve a with-item, following simple local aliases."""
    name, reason = _resolve_context_name(expr, aliases)
    if isinstance(expr, ast.Name) and expr.id in assignments:
        name, reason = _resolve_context_name(assignments[expr.id], aliases)
    return name, reason


def _looks_like_audit_manager(name):
    tokens = set(_split_name(name))
    if not tokens:
        return False
    has_sensitive = bool(tokens & {"audit", "sensitive", "report", "reports"})
    has_container = bool(tokens & _MANAGER_CONTAINERS)
    return has_sensitive and has_container


def _registered_modes(name, config):
    """Return modes registered for ``name``, or ``None`` if not registered."""
    slugs = _name_slugs(name)
    modes = set()
    for raw in config["sync_managers"]:
        if _slug(raw) in slugs:
            modes.add("sync")
    for raw in config["async_managers"]:
        if _slug(raw) in slugs:
            modes.add("async")
    return modes or None


def _looks_like_export(name, receiver="", config=None):
    if not name:
        return False
    tokens = set(_split_name(name))
    if not tokens:
        return False

    export_names = _name_slugs(name)
    for item in (config or {}).get("export_calls", []):
        if _slug(item) in export_names:
            return True

    if tokens & _EXPORT_VERBS and tokens & _SENSITIVE_NOUNS:
        return True

    receivers = {
        _slug(item) for item in (config or {}).get("export_receivers", [])
    }
    receiver_tokens = set(_split_name(receiver or ""))
    if tokens & _EXPORT_VERBS and (
        receiver_tokens & _SENSITIVE_NOUNS
        or any(item in _slug(receiver or "") for item in receivers if item)
    ):
        return True

    return False


def _match_export(node, aliases, config):
    """Return ``(name, receiver, unresolved_reason)`` for an export call."""
    name, reason = _resolve_call_name(node, aliases)
    if not name:
        return None
    receiver = ""
    if "." in name:
        receiver = name.rsplit(".", 1)[0]
    elif isinstance(node.func, ast.Attribute):
        receiver = utils._get_attr_qual_name(node.func.value, aliases)

    if not _looks_like_export(name, receiver=receiver, config=config):
        return None

    # If the name is only available through an unresolved dynamic receiver,
    # keep the finding but make the reason visible.
    if reason or receiver.startswith("."):
        return (
            name,
            receiver,
            reason or "attribute receiver could not be resolved",
        )
    return name, receiver, ""


def _is_manager_expression(node):
    parent = getattr(node, "_bandit_parent", None)
    if parent is None:
        return False
    if isinstance(parent, ast.withitem):
        return parent.context_expr is node
    return False


def _iter_with_items(with_node):
    for item in with_node.items:
        yield item.context_expr


def _guard_frames(node, aliases, config):
    """Return all enclosing audit-manager frames, plus invalid entries.

    Each frame is a dict with ``name``, ``mode``, ``registered``, ``valid``,
    ``nested_same_name`` and ``reason``.  Frames are ordered outer-to-inner.
    """
    frames = []
    assignments = _assignment_map(node)
    parent = getattr(node, "_bandit_parent", None)
    while parent is not None:
        if isinstance(parent, (ast.With, ast.AsyncWith)):
            actual_mode = (
                "async" if isinstance(parent, ast.AsyncWith) else "sync"
            )
            for expr in _iter_with_items(parent):
                name, resolve_reason = _resolve_manager_expression(
                    expr, aliases, assignments
                )
                modes = _registered_modes(name, config) if name else None
                looks_audit = _looks_like_audit_manager(name)
                frame = {
                    "name": name or ast.dump(expr),
                    "mode": actual_mode,
                    "registered": modes is not None,
                    "valid": False,
                    "nested_same_name": False,
                    "reason": "",
                }

                if modes is None:
                    if looks_audit:
                        frame["reason"] = (
                            f"manager '{frame['name']}' looks like an audit "
                            "manager but is not registered"
                        )
                    else:
                        # Not an audit manager at all; it neither protects nor
                        # causes an entry failure for this check.
                        continue
                elif actual_mode not in modes:
                    expected = "/".join(sorted(modes))
                    frame["reason"] = (
                        f"{expected} manager '{frame['name']}' was entered "
                        f"with {actual_mode} 'with'"
                    )
                elif resolve_reason:
                    frame["reason"] = (
                        f"manager '{frame['name']}' could not be resolved "
                        f"({resolve_reason})"
                    )
                else:
                    frame["valid"] = True

                same_name = [
                    frame_item
                    for frame_item in frames
                    if _name_slugs(frame_item["name"])
                    & _name_slugs(frame["name"])
                ]
                frame["nested_same_name"] = bool(same_name)
                frames.append(frame)
        parent = getattr(parent, "_bandit_parent", None)
    frames.reverse()
    return frames


def _enclosing_scope(node):
    parent = getattr(node, "_bandit_parent", None)
    while parent is not None:
        if isinstance(
            parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
        ):
            return parent
        parent = getattr(parent, "_bandit_parent", None)
    return None


def _preceding_manager_exit(node, aliases, config):
    """Find a registered manager that exited before this call's line."""
    scope = _analysis_scope(node)
    assignments = _assignment_map(node)

    def iter_scope(current):
        for child in ast.iter_child_nodes(current):
            if isinstance(
                child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
            ):
                continue
            yield child
            yield from iter_scope(child)

    best = None
    for candidate in iter_scope(scope):
        if not isinstance(candidate, (ast.With, ast.AsyncWith)):
            continue
        end = getattr(candidate, "end_lineno", candidate.lineno)
        if end >= node.lineno:
            continue
        actual_mode = (
            "async" if isinstance(candidate, ast.AsyncWith) else "sync"
        )
        for expr in _iter_with_items(candidate):
            name, _ = _resolve_manager_expression(expr, aliases, assignments)
            modes = _registered_modes(name, config)
            if modes and actual_mode in modes:
                if best is None or end > best[0]:
                    best = (end, name, actual_mode)
    return best


def _classify(node, aliases, config):
    frames = _guard_frames(node, aliases, config)
    invalid = [frame for frame in frames if frame["reason"]]
    valid = [frame for frame in frames if frame["valid"]]
    nested = any(frame["nested_same_name"] for frame in frames)

    if invalid:
        frame = invalid[-1]
        return ENTRY_FAILED, frame["reason"], frame["name"], nested
    if valid:
        return "protected", "", valid[-1]["name"], nested

    preceding = _preceding_manager_exit(node, aliases, config)
    if preceding is not None:
        _, name, mode = preceding
        return (
            NORMAL_EXIT,
            f"registered {mode} audit context '{name}' exited before "
            "the export",
            name,
            nested,
        )

    return NO_CONTEXT, "no registered audit context was entered", None, nested


def _diagnostic_text(
    export_name, guard_kind, reason, unresolved_reason, nested=False
):
    if unresolved_reason:
        prefix = (
            f"Sensitive report export '{export_name}' could not be fully "
            f"resolved ({unresolved_reason}); reason: {UNRESOLVED_CALL} "
            f"(unresolved call)."
        )
        if guard_kind == "protected" and not reason:
            text = prefix + (
                " Verify the dynamic export path still runs inside the "
                "registered audit context."
            )
        else:
            label = _REASON_LABELS.get(guard_kind, guard_kind)
            text = (
                prefix
                + f" Audit check reason: {guard_kind} ({label}: {reason})."
            )
        if nested:
            text += " Nested same-name manager stack was tracked."
        return text

    label = _REASON_LABELS.get(guard_kind, guard_kind)
    text = (
        f"Sensitive report export '{export_name}' is outside a registered "
        f"audit context (reason: {guard_kind}; {label}: {reason})."
    )
    if nested:
        text += " Nested same-name manager stack was tracked."
    return text


def _issue_for(match, guard_kind, reason, unresolved_reason, nested=False):
    export_name = match[0]
    text = _diagnostic_text(
        export_name, guard_kind, reason, unresolved_reason, nested
    )
    if guard_kind in (ENTRY_FAILED, NORMAL_EXIT, NO_CONTEXT):
        severity = bandit.HIGH
        confidence = bandit.HIGH
    else:
        severity = bandit.MEDIUM
        confidence = bandit.LOW
    return bandit.Issue(
        severity=severity,
        confidence=confidence,
        cwe=issue.Cwe.IMPROPER_ACCESS_CONTROL,
        text=text,
    )


@test.takes_config("audit_export")
@test.checks("Call")
@test.test_id("B616")
def audit_export(context, config=None):
    """Report sensitive exports outside a registered audit context."""
    cfg = _normalize_config(config)
    if not cfg["enabled"]:
        return None

    node = context.node
    aliases = context._context.get("import_aliases", {})

    # The manager factory call itself is not an export.
    if _is_manager_expression(node):
        return None

    match = _match_export(node, aliases, cfg)
    if match is None:
        return None

    guard_kind, reason, _manager, _nested = _classify(node, aliases, cfg)
    unresolved_reason = match[2]

    if guard_kind == "protected" and not unresolved_reason:
        return None

    return _issue_for(match, guard_kind, reason, unresolved_reason, _nested)


def _attach_parents(tree):
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            child._bandit_parent = node


def _collect_aliases(tree):
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for alias in node.names:
                full = f"{module}.{alias.name}" if module else alias.name
                aliases[alias.asname or alias.name] = full
    return aliases


def analyze_source(source, filename="<unknown>", config=None):
    """Analyze source and return every audit-export diagnostic.

    This public helper is useful for tests and integrations which do not need
    the full Bandit runner.  Diagnostics are plain dictionaries so their
    ``kind`` and ``reason`` fields are directly serializable.
    """
    cfg = _normalize_config(config)
    if not cfg["enabled"]:
        return []

    tree = ast.parse(source, filename=filename)
    _attach_parents(tree)
    aliases = _collect_aliases(tree)
    diagnostics = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or _is_manager_expression(node):
            continue
        match = _match_export(node, aliases, cfg)
        if match is None:
            continue
        guard_kind, reason, manager, nested = _classify(node, aliases, cfg)
        unresolved_reason = match[2]
        if guard_kind == "protected" and not unresolved_reason:
            continue
        diagnostics.append(
            {
                "kind": (
                    guard_kind if not unresolved_reason else UNRESOLVED_CALL
                ),
                "guard": guard_kind,
                "reason": reason,
                "unresolved_reason": unresolved_reason,
                "export": match[0],
                "manager": manager,
                "nested_same_name": nested,
                "lineno": getattr(node, "lineno", 0),
                "col_offset": getattr(node, "col_offset", 0),
                "filename": filename,
                "message": _diagnostic_text(
                    match[0], guard_kind, reason, unresolved_reason, nested
                ),
            }
        )
    return sorted(
        diagnostics,
        key=lambda item: (
            item["lineno"],
            item["col_offset"],
            item["export"],
        ),
    )
