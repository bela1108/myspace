"""Type-aware comparison of the pre-dump object and the loader read-back.

Plain ``==`` is insufficient for sign-off: ``'on'`` vs ``True`` differ in
type, and ``1`` vs ``True`` compare equal while being different YAML scalar
types.  This walker compares exact Python types first and keeps every real
difference (strings, tags, composite keys) anchored to the shortest
business path.
"""

from __future__ import annotations

from typing import Any

from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from . import rules
from .evidence import (find_value_node, resolution_trace, scalar_node_info,
                       short_tag, style_label)
from .model import Finding, FindingKind, Severity
from .paths import render_path, short_repr, step_to_dict


def _finding(kind: str, steps: list[tuple[str, Any]], message: str,
              *, location: str = "value", severity: str = Severity.BLOCKER.value
              ) -> Finding:
    return Finding(
        kind=kind,
        severity=severity,
        stage="compare",
        path=render_path(steps),
        path_steps=[step_to_dict(step) for step in steps],
        location=location,
        message=message,
    )


def _attach_rule(finding: Finding, rule_id: str | None) -> None:
    rule = rules.get_rule(rule_id)
    if rule is None:
        return
    finding.rule_id = rule.rule_id
    finding.rule_title = rule.title
    finding.rule_guidance = rule.guidance
    finding.anchors = [a.to_dict() for a in rule.anchors]


def _entry_key_node(mapping_node: Any, key: Any):
    if not isinstance(mapping_node, MappingNode):
        return None
    for key_node, _value_node in mapping_node.value:
        if isinstance(key_node, ScalarNode) and key_node.value == key:
            return key_node
    return None


def _enrich_scalar(finding: Finding, expected: Any, actual: Any,
                   exp_node: Any, act_node: Any,
                   loader_cls: type) -> None:
    exp_info = scalar_node_info(exp_node)
    act_info = scalar_node_info(act_node, plain_default=True)
    if exp_info:
        finding.expected_tag = exp_info.get("tag")
        finding.expected_style = exp_info.get("style")
    if act_info:
        finding.actual_tag = act_info.get("tag")
        finding.actual_style = act_info.get("style")

    rule_id = None
    if finding.kind == FindingKind.TYPE_CHANGE.value:
        if finding.expected_type == "tuple" and finding.actual_type == "list":
            rule_id = rules.RULE_COMPOSITE_KEY.rule_id
        elif act_info.get("tag_full") in rules.TAG_RULE_MAP:
            rule_id = rules.TAG_RULE_MAP[act_info["tag_full"]]
        elif isinstance(expected, str) and isinstance(actual, bool) \
                and expected in rules.BOOL_WORDS:
            rule_id = rules.RULE_BOOL_STRING.rule_id
        elif isinstance(expected, str) and type(actual).__name__ in {
                "int", "float", "NoneType", "datetime", "date"}:
            rule_id = rules.RULE_SCALAR_FAMILY.rule_id

        raw_value = act_info.get("value")
        if raw_value is None and isinstance(expected, str):
            raw_value = expected
        if isinstance(raw_value, str) and loader_cls is not None:
            try:
                finding.trace = resolution_trace(loader_cls, raw_value)
                if rule_id is None and finding.trace.get("matched_tag_full") \
                        in rules.TAG_RULE_MAP:
                    rule_id = rules.TAG_RULE_MAP[
                        finding.trace["matched_tag_full"]]
            except Exception:  # pragma: no cover - trace is best-effort
                finding.trace = None
    _attach_rule(finding, rule_id)


def compare_objects(expected: Any, actual: Any,
                   steps: list[tuple[str, Any]] | None = None,
                   exp_root: Any = None, act_root: Any = None,
                   loader_cls: type | None = None) -> list[Finding]:
    """Compare two objects and return all preserved differences."""
    findings: list[Finding] = []
    _compare(expected, actual, list(steps or []), exp_root, act_root,
             loader_cls, findings)
    return findings


def _compare(expected: Any, actual: Any, steps: list[tuple[str, Any]],
             exp_node: Any, act_node: Any, loader_cls: type | None,
             findings: list[Finding]) -> None:
    exp_is_map = isinstance(expected, dict)
    act_is_map = isinstance(actual, dict)
    exp_is_seq = isinstance(expected, (list, tuple))
    act_is_seq = isinstance(actual, (list, tuple))

    if exp_is_map or act_is_map:
        if exp_is_map and act_is_map:
            _compare_mappings(expected, actual, steps, exp_node, act_node,
                              loader_cls, findings)
        else:
            finding = _finding(
                FindingKind.TYPE_CHANGE.value, steps,
                f"容器类型漂移：期望 {type(expected).__name__}，"
                f"读回 {type(actual).__name__}")
            finding.expected_type = type(expected).__name__
            finding.actual_type = type(actual).__name__
            finding.expected_repr = short_repr(expected)
            finding.actual_repr = short_repr(actual)
            findings.append(finding)
        return

    if exp_is_seq or act_is_seq:
        if exp_is_seq and act_is_seq:
            if type(expected) is not type(actual):
                finding = _finding(
                    FindingKind.TYPE_CHANGE.value, steps,
                    f"序列类型漂移：dump 前 {type(expected).__name__}，"
                    f"读回 {type(actual).__name__}（SafeRepresenter 将 tuple "
                    "按 !!seq 输出时会发生）")
                finding.expected_type = type(expected).__name__
                finding.actual_type = type(actual).__name__
                finding.expected_repr = short_repr(expected)
                finding.actual_repr = short_repr(actual)
                _attach_rule(finding, rules.RULE_COMPOSITE_KEY.rule_id)
                findings.append(finding)
            _compare_sequences(expected, actual, steps, exp_node, act_node,
                              loader_cls, findings)
        else:
            finding = _finding(
                FindingKind.TYPE_CHANGE.value, steps,
                f"序列/标量类型漂移：期望 {type(expected).__name__}，"
                f"读回 {type(actual).__name__}")
            finding.expected_type = type(expected).__name__
            finding.actual_type = type(actual).__name__
            findings.append(finding)
        return

    if isinstance(expected, (set, frozenset)) or isinstance(actual, (set, frozenset)):
        if type(expected) is not type(actual) or set(expected) != set(actual):
            finding = _finding(
                FindingKind.TYPE_CHANGE.value if type(expected) is not type(actual)
                else FindingKind.VALUE_MISMATCH.value, steps,
                f"集合差异：期望 {short_repr(expected)}，读回 {short_repr(actual)}")
            finding.expected_type = type(expected).__name__
            finding.actual_type = type(actual).__name__
            finding.expected_repr = short_repr(expected)
            finding.actual_repr = short_repr(actual)
            findings.append(finding)
        return

    if type(expected) is not type(actual):
        finding = _finding(
            FindingKind.TYPE_CHANGE.value, steps,
            f"标量类型漂移：dump 前 {type(expected).__name__} "
            f"{short_repr(expected)} → 目标 loader 读回 {type(actual).__name__} "
            f"{short_repr(actual)}")
        finding.expected_type = type(expected).__name__
        finding.actual_type = type(actual).__name__
        finding.expected_repr = short_repr(expected)
        finding.actual_repr = short_repr(actual)
        _enrich_scalar(finding, expected, actual, exp_node, act_node,
                       loader_cls)
        findings.append(finding)
        return

    if expected != actual:
        finding = _finding(
            FindingKind.VALUE_MISMATCH.value, steps,
            f"同类型值不一致：{short_repr(expected)} → {short_repr(actual)}")
        finding.expected_type = type(expected).__name__
        finding.actual_type = type(actual).__name__
        finding.expected_repr = short_repr(expected)
        finding.actual_repr = short_repr(actual)
        _enrich_scalar(finding, expected, actual, exp_node, act_node,
                       loader_cls)
        findings.append(finding)


def _compare_sequences(expected: list | tuple, actual: list | tuple,
                       steps: list[tuple[str, Any]], exp_node: Any, act_node: Any,
                       loader_cls: type | None,
                       findings: list[Finding]) -> None:
    if len(expected) != len(actual):
        finding = _finding(
            FindingKind.LENGTH_CHANGE.value, steps,
            f"序列长度变化：{len(expected)} → {len(actual)}")
        finding.expected_type = type(expected).__name__
        finding.actual_type = type(actual).__name__
        findings.append(finding)
    for index in range(min(len(expected), len(actual))):
        exp_child_node = exp_node.value[index] \
            if isinstance(exp_node, SequenceNode) and index < len(exp_node.value) else None
        act_child_node = act_node.value[index] \
            if isinstance(act_node, SequenceNode) and index < len(act_node.value) else None
        _compare(expected[index], actual[index], steps + [("index", index)],
                 exp_child_node, act_child_node, loader_cls, findings)


def _compare_mappings(expected: dict, actual: dict,
                      steps: list[tuple[str, Any]], exp_node: Any, act_node: Any,
                      loader_cls: type | None,
                      findings: list[Finding]) -> None:
    act_items = list(actual.items())
    used: set[int] = set()

    for exp_key, exp_value in expected.items():
        match_index = None
        for index, (act_key, _act_value) in enumerate(act_items):
            if index in used:
                continue
            if type(exp_key) is type(act_key) and _safe_equal(exp_key, act_key):
                match_index = index
                break
        if match_index is not None:
            act_key, act_value = act_items[match_index]
            used.add(match_index)
            child_steps = steps + [("key", exp_key)]
            exp_value_node = find_value_node(exp_node, [("key", exp_key)]) \
                if exp_node else None
            act_value_node = find_value_node(act_node, [("key", act_key)]) \
                if act_node else None
            _compare(exp_value, act_value, child_steps,
                     exp_value_node, act_value_node, loader_cls, findings)
            continue

        drift_index = None
        for index, (act_key, _act_value) in enumerate(act_items):
            if index in used:
                continue
            if type(exp_key) is not type(act_key) and _safe_equal(exp_key, act_key):
                drift_index = index
                break
        if drift_index is not None:
            act_key, act_value = act_items[drift_index]
            used.add(drift_index)
            key_steps = steps + [("key", exp_key)]
            finding = _finding(
                FindingKind.KEY_TYPE_CHANGE.value, key_steps,
                f"映射键类型漂移：键 {short_repr(exp_key)} "
                f"({type(exp_key).__name__}) 读回为 {short_repr(act_key)} "
                f"({type(act_key).__name__})",
                location="key")
            finding.expected_type = type(exp_key).__name__
            finding.actual_type = type(act_key).__name__
            finding.expected_repr = short_repr(exp_key)
            finding.actual_repr = short_repr(act_key)
            key_node = _entry_key_node(act_node, act_key) if act_node else None
            info = scalar_node_info(key_node)
            if info:
                finding.actual_tag = info.get("tag")
                finding.actual_style = info.get("style")
                if info.get("tag_full") in rules.TAG_RULE_MAP:
                    _attach_rule(finding, rules.TAG_RULE_MAP[info["tag_full"]])
            findings.append(finding)
            continue

        key_steps = steps + [("key", exp_key)]
        finding = _finding(
            FindingKind.MISSING_KEY.value, key_steps,
            f"期望键在 Read-back 中缺失：{short_repr(exp_key)}"
            f"（{type(exp_key).__name__}）→ 期望值 {short_repr(exp_value)}",
            location="key")
        finding.expected_type = type(exp_key).__name__
        finding.expected_repr = short_repr(exp_key)
        findings.append(finding)

    for index, (act_key, act_value) in enumerate(act_items):
        if index in used:
            continue
        key_steps = steps + [("key", act_key)]
        finding = _finding(
            FindingKind.EXTRA_KEY.value, key_steps,
            f"读回出现额外键：{short_repr(act_key)}（{type(act_key).__name__}）"
            f"= {short_repr(act_value)}",
            location="key")
        finding.actual_type = type(act_key).__name__
        finding.actual_repr = short_repr(act_key)
        findings.append(finding)


def _safe_equal(left: Any, right: Any) -> bool:
    try:
        return bool(left == right)
    except Exception:
        return False
