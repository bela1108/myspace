"""Orchestration of selectable round-trip sign-off checks."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import yaml
from yaml.events import ScalarEvent

from .compare import compare_objects
from .evidence import (compose_document, exception_info, load_document,
                       node_inventory, resolution_trace, short_tag,
                       style_label)
from .model import (AuditResult, AuditStatus, Finding, FindingKind,
                     Severity, SignoffReport)
from .paths import find_composite_key_paths, render_path, short_repr, step_to_dict
from .profiles import (DEFAULT_DUMP_OPTIONS, resolve_dumper, resolve_loader)
from . import rules

TICKET_ID = "DS20261202-MYSPACE-PY130-049"
TICKET_TITLE = "YAML 防护配置已审批语义签审往返检查"
FIXTURE_APPROVED = "approved-guard-config.yaml"
FIXTURE_PAIR_A = "guard-toggle-plain.yaml"
FIXTURE_PAIR_B = "guard-toggle-quoted.yaml"

DEFAULT_SCALAR_TOKENS = [
    "on", "off", "yes", "no", "true", "false", "ON", "Yes",
    "123", "012", "1.5", "2026-12-03", "~", "null",
]


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def default_fixtures_dir() -> Path:
    return repo_root() / "examples" / "yaml_signoff"


def _finalize(result: AuditResult) -> AuditResult:
    for index, finding in enumerate(result.findings, start=1):
        if not finding.code:
            finding.code = f"F{index:03d}"
    if result.findings:
        result.status = (AuditStatus.REJECTED.value
                         if any(f.severity == Severity.BLOCKER.value
                                for f in result.findings)
                         else AuditStatus.APPROVED.value)
    elif result.status not in {AuditStatus.ERROR.value}:
        result.status = AuditStatus.APPROVED.value
    return result


def _emit_with_trace(original: Any, dumper_cls: type,
                     dump_options: dict[str, Any]):
    """Run the ordinary dump path while recording emitter style decisions."""
    stream = io.StringIO()
    dumper = dumper_cls(stream, **dump_options)
    trace: list[dict[str, Any]] = []
    seen: set[tuple] = set()
    original_choose = dumper.choose_scalar_style

    def traced_choose() -> str:
        chosen = original_choose()
        event = getattr(dumper, "event", None)
        if isinstance(event, ScalarEvent):
            entry = {
                "value": event.value,
                "tag": short_tag(event.tag),
                "implicit": [bool(flag) for flag in event.implicit],
                "requested_style": style_label(event.style),
                "chosen_style": "plain" if chosen == "" else style_label(chosen),
                "context": ("key" if getattr(dumper, "simple_key_context", False)
                            else "value"),
            }
            key = (entry["value"], tuple(entry["implicit"]),
                   entry["chosen_style"], entry["tag"])
            if key not in seen:
                seen.add(key)
                trace.append(entry)
        return chosen

    dumper.choose_scalar_style = traced_choose
    dumper.open()
    try:
        root_node = dumper.represent_data(original)
        dumper.serialize(root_node)
    finally:
        dumper.close()
        dumper.dispose()
    return stream.getvalue(), root_node, trace


def _load_or_capture(text: str, loader_cls: type):
    try:
        data, node = load_document(text, loader_cls)
        return data, node, None
    except Exception as exc:  # noqa: BLE001 - reason must be preserved
        node = None
        try:
            node = compose_document(text, loader_cls)
        except Exception:  # noqa: BLE001 - composition may also fail
            node = None
        return None, node, exception_info(exc, "load")


def _attach_rule(finding: Finding, rule_id: str | None) -> None:
    rule = rules.get_rule(rule_id)
    if rule is None:
        return
    finding.rule_id = rule.rule_id
    finding.rule_title = rule.title
    finding.rule_guidance = rule.guidance
    finding.anchors = [anchor.to_dict() for anchor in rule.anchors]


def _load_error_finding(info: dict[str, Any], root: Any,
                        loader_cls: type,
                        steps: list[tuple[str, Any]] | None = None,
                        message: str | None = None) -> Finding:
    steps = list(steps or [])
    if not steps and root is not None:
        inventory = node_inventory(root)
        line = info.get("line")
        match = None
        if line is not None:
            for row in inventory:
                if row.get("line") == line:
                    match = row
                    break
        if match is None and inventory:
            match = inventory[0]
        if match is not None:
            steps = [tuple(step) for step in
                    _steps_from_json(match["path_steps"])]
    kind = FindingKind.LOAD_ERROR.value
    text = info.get("message", info.get("type", "load error"))
    if "unhashable key" in text:
        rule_id = rules.RULE_COMPOSITE_KEY.rule_id
    elif "could not determine a constructor" in text:
        rule_id = rules.RULE_EXPLICIT_TAG.rule_id
    else:
        rule_id = rules.RULE_EXCEPTION_TRACE.rule_id
    finding = Finding(
        kind=kind,
        severity=Severity.BLOCKER.value,
        stage="load",
        path=render_path(steps) if steps else "$",
        path_steps=[step_to_dict(step) for step in steps],
        location="root" if not steps else "value",
        message=message or f"目标 loader 无法完成往返：{info['type']}: {text}",
        error=info,
    )
    _attach_rule(finding, rule_id)
    return finding


def _steps_from_json(serialized: list[dict[str, Any]]
                     ) -> list[tuple[str, Any]]:
    steps: list[tuple[str, Any]] = []
    for item in serialized:
        if item["kind"] == "index":
            steps.append(("index", int(item["index"])))
        else:
            key = _json_key(item["key"])
            steps.append(("key", key))
    return steps


def _json_key(value: Any) -> Any:
    if isinstance(value, dict) and "__composite__" in value:
        if value["__composite__"] == "tuple":
            return tuple(_json_key(v) for v in value["items"])
        if value["__composite__"] == "list":
            return [_json_key(v) for v in value["items"]]
    return value


def run_roundtrip(original: Any, *,
                  name: str,
                  dumper: str = "safe",
                  loader: str = "safe",
                  dump_options: dict[str, Any] | None = None) -> AuditResult:
    """Dump ``original`` with the selected dumper and read it with loader.

    The comparison is type aware and keeps string/tag/composite-key
    differences.  Dump options default to PyYAML's ordinary dump style.
    """
    dumper_cls = resolve_dumper(dumper)
    loader_cls = resolve_loader(loader)
    options = dict(DEFAULT_DUMP_OPTIONS)
    if dump_options:
        options.update(dump_options)
    result = AuditResult(
        name=name, mode="roundtrip", dumper_profile=dumper,
        loader_profile=loader, dump_options=options,
        status=AuditStatus.APPROVED.value)

    try:
        emitted, dump_root, trace = _emit_with_trace(original, dumper_cls, options)
    except Exception as exc:  # noqa: BLE001 - preserve dump failure reason
        info = exception_info(exc, "dump")
        result.error = info
        finding = Finding(
            kind=FindingKind.DUMP_ERROR.value,
            severity=Severity.BLOCKER.value, stage="dump", path="$",
            path_steps=[],
            message=f"dump 阶段失败：{info['type']}: {info['message']}",
            error=info)
        _attach_rule(finding, rules.RULE_EXCEPTION_TRACE.rule_id)
        result.findings = [finding]
        result.status = AuditStatus.ERROR.value
        return _finalize(result)

    result.emitted_yaml = emitted
    result.emitter_trace = trace

    readback, read_root, load_info = _load_or_capture(emitted, loader_cls)
    if load_info is not None:
        result.error = load_info
        result.node_inventory = node_inventory(read_root) if read_root else []
        comp_paths = find_composite_key_paths(original)
        preferred_steps = None
        if comp_paths and "unhashable key" in load_info.get("message", ""):
            preferred_steps = comp_paths[0][1]
        findings = [_load_error_finding(
            load_info, read_root, loader_cls, steps=preferred_steps)]
        for path_text, steps in find_composite_key_paths(original):
            composite = Finding(
                kind=FindingKind.COMPOSITE_KEY.value,
                severity=Severity.BLOCKER.value, stage="compare",
                path=path_text,
                path_steps=[step_to_dict(step) for step in steps],
                location="key",
                expected_type="tuple",
                actual_type="list(unhashable)",
                message="复合键在该可选链路中无法等价往返：元组/序列键经 "
                        "SafeRepresenter 输出为 !!seq 复杂键，目标安全 loader "
                        "构造出不可哈希的 list 键（或键类型漂移）。")
            _attach_rule(composite, rules.RULE_COMPOSITE_KEY.rule_id)
            findings.append(composite)
        result.findings = findings
        return _finalize(result)

    result.readback_repr = short_repr(readback)
    result.node_inventory = node_inventory(read_root)
    result.findings = compare_objects(
        original, readback, [], dump_root, read_root, loader_cls)
    return _finalize(result)


def run_yaml_text(text: str, *,
                  name: str,
                  loader: str = "safe",
                  approved: Any = None) -> AuditResult:
    """Load YAML text with the selected loader and optionally diff vs approved."""
    loader_cls = resolve_loader(loader)
    result = AuditResult(
        name=name, mode="yaml-load", dumper_profile=None,
        loader_profile=loader, dump_options={}, input_text=text,
        status=AuditStatus.APPROVED.value)
    data, root, load_info = _load_or_capture(text, loader_cls)
    result.node_inventory = node_inventory(root) if root else []
    if load_info is not None:
        result.error = load_info
        result.findings = [_load_error_finding(load_info, root, loader_cls)]
        return _finalize(result)

    result.readback_repr = short_repr(data)
    if approved is not None:
        result.findings = compare_objects(
            approved, data, [], None, root, loader_cls)
    return _finalize(result)


def run_yaml_file(path: str | Path, *,
                  name: str | None = None,
                  loader: str = "safe",
                  approved: Any = None,
                  encoding: str = "utf-8") -> AuditResult:
    file_path = Path(path)
    text = file_path.read_text(encoding=encoding)
    return run_yaml_text(
        text, name=name or f"{file_path.name}（loader={loader}）",
        loader=loader, approved=approved)


def load_approved(path: str | Path, loader: str = "safe") -> Any:
    """Load the approved semantic artifact with the selected source loader."""
    loader_cls = resolve_loader(loader)
    text = Path(path).read_text(encoding="utf-8")
    data, _node = load_document(text, loader_cls)
    return data


def scalar_resolution_table(loader: str = "safe",
                            tokens: list[str] | None = None
                            ) -> list[dict[str, Any]]:
    """Resolve bare scalar tokens with the selected loader's resolver."""
    loader_cls = resolve_loader(loader)
    rows: list[dict[str, Any]] = []
    for token in tokens or DEFAULT_SCALAR_TOKENS:
        text = f"k: {token}\n"
        try:
            data, node = load_document(text, loader_cls)
            value_node = node.value[0][1]
            trace = resolution_trace(loader_cls, token)
            rows.append({
                "raw": token,
                "tag": short_tag(value_node.tag),
                "style": style_label(value_node.style) or "plain",
                "python_type": type(data["k"]).__name__,
                "value": short_repr(data["k"], limit=60),
                "matched_rule_tag": trace["matched_tag"],
                "pattern": trace["matched_pattern"],
            })
        except Exception as exc:  # noqa: BLE001 - table keeps the reason
            info = exception_info(exc, "load")
            rows.append({"raw": token, "error": f"{info['type']}: {info['message']}"})
    return rows


def build_ticket_report(fixtures_dir: str | Path | None = None,
                        *,
                        loader: str = "safe",
                        dumper: str = "safe") -> SignoffReport:
    """Run the complete release-ticket sign-off scenario."""
    fdir = Path(fixtures_dir) if fixtures_dir else default_fixtures_dir()
    approved_path = fdir / FIXTURE_APPROVED
    approved = load_approved(approved_path, loader=loader)
    pair_a_text = (fdir / FIXTURE_PAIR_A).read_text(encoding="utf-8")
    pair_b_text = (fdir / FIXTURE_PAIR_B).read_text(encoding="utf-8")

    runs: list[AuditResult] = [
        run_yaml_text(
            pair_a_text,
            name=f"样本 A {FIXTURE_PAIR_A}：裸标量 on 交 {loader} 读回",
            loader=loader, approved=approved),
        run_yaml_text(
            pair_b_text,
            name=f"样本 B {FIXTURE_PAIR_B}：引号标量 'on' 交 {loader} 读回",
            loader=loader, approved=approved),
        run_roundtrip(
            approved,
            name=f"已审批对象默认签审链路 {dumper} Dumper → {loader} Loader",
            dumper=dumper, loader=loader),
        run_roundtrip(
            approved,
            name="解析规则不对齐演练 empty-resolver Dumper（SafeRepresenter + 空隐式表）→ safe Loader",
            dumper="empty-resolver", loader=loader),
        run_yaml_text(
            "guard:\n  feature_toggle: !guard/token on\n",
            name="标签差异演练：自定义标签 !guard/token 在 safe Loader 下",
            loader=loader),
        run_roundtrip(
            {('route', 'v1'): 'deny'},
            name="复合键演练：tuple 键经 safe Dumper → safe Loader",
            dumper="safe", loader=loader),
        run_roundtrip(
            {('route', 'v1'): 'deny'},
            name="复合键对照：tuple 键经 unsafe Dumper → Loader（!!python/tuple）",
            dumper="unsafe", loader="unsafe"),
        run_yaml_text(
            pair_a_text,
            name="对照链路：样本 A 交 yaml12 Loader（YAML 1.2 布尔规则不含 on/off）",
            loader="yaml12", approved=approved),
    ]

    ticket_lines = list(dict.fromkeys(
        line for run in runs for line in run.ticket_lines()))

    commands = [
        "python -m yaml_signoff ticket "
        "--fixtures-dir examples/yaml_signoff "
        f"--loader {loader} --dumper {dumper} "
        "--out-json examples/yaml_signoff/roundtrip_report.json "
        "--out-md examples/yaml_signoff/SIGNOFF_REPORT.md",
        "python -m yaml_signoff pair "
        f"examples/yaml_signoff/{FIXTURE_PAIR_A} "
        f"examples/yaml_signoff/{FIXTURE_PAIR_B} "
        f"--loader {loader} --approved examples/yaml_signoff/{FIXTURE_APPROVED}",
        "python -m yaml_signoff check "
        f"examples/yaml_signoff/{FIXTURE_APPROVED} "
        f"--dumper {dumper} --loader {loader}",
    ]
    notes = [
        "检查器是只读附加工具，未修改 lib/yaml 中 resolver/representer/emitter "
        "的任何默认行为，也未强制引号或其他 dump 风格。",
        f"运行环境 PyYAML {yaml.__version__}，libyaml C 扩展="
        f"{getattr(yaml, '__with_libyaml__', False)}；当前报告由纯 Python 链路生成。",
        "所有结论均来自同一次实跑的 dump 文本、节点标签/样式与读回对象。",
    ]
    return SignoffReport(
        ticket_id=TICKET_ID,
        title=TICKET_TITLE,
        selected_loader=loader,
        selected_dumper=dumper,
        runs=runs,
        scalar_table=scalar_resolution_table(loader),
        ticket_lines=ticket_lines,
        commands=commands,
        notes=notes)
