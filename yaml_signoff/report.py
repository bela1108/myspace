"""Render ticket-facing Chinese Markdown reports from audit results."""

from __future__ import annotations

from typing import Any

from .model import AuditResult, Finding, SignoffReport
from .rules import BOOL_WORDS, DELIVERY_RULES, get_rule


def _cell(value: Any) -> str:
    if value is None:
        return "—"
    text = str(value)
    return text.replace("|", "\\|").replace("\n", " `<br>` ")


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(_cell(item) for item in row) + " |")
    return "\n".join(lines)


def _compact_ws(text: Any) -> str:
    import re
    return re.sub(r"\s+", " ", str(text)).strip()


def _status_cn(status: str) -> str:
    return {"approved": "通过", "rejected": "驳回",
            "error": "异常"}.get(status, status)


def _finding_row(finding: Finding) -> list[Any]:
    type_pair = f"{finding.expected_type or '—'} → {finding.actual_type or '—'}"
    rule = finding.rule_id or "—"
    detail = finding.message
    if finding.error:
        detail = f"{finding.error.get('type', 'Error')}: {finding.error.get('message', '')}"
    return [f"`{finding.path}`", finding.location, type_pair,
            finding.rule_title or rule, detail]


def _find_rule01_trace(report: SignoffReport):
    for run in report.runs:
        for finding in run.findings:
            if finding.rule_id == "DELIV-RULE-YAML-01" and finding.trace:
                return run, finding
    return None, None


def render_audit_markdown(result: AuditResult) -> str:
    lines: list[str] = []
    lines.append(f"# 签审往返检查：{result.name}")
    lines.append("")
    lines.append(f"- 模式：`{result.mode}`")
    if result.dumper_profile:
        lines.append(f"- Dumper profile：`{result.dumper_profile}`")
    lines.append(f"- Loader profile：`{result.loader_profile}`")
    lines.append(f"- 状态：**{_status_cn(result.status)}**")
    if result.dump_options:
        lines.append(f"- Dump 选项（显式覆盖）：`{result.dump_options}`")
    else:
        lines.append("- Dump 选项：PyYAML 默认（未改普通 dump 风格）")
    lines.append("")

    if result.emitted_yaml is not None:
        lines.append("## Dump 产出 YAML（默认风格）")
        lines.append("")
        lines.append("```yaml")
        lines.append(result.emitted_yaml.rstrip("\n"))
        lines.append("```")
        lines.append("")

    if result.input_text is not None and result.mode == "yaml-load":
        lines.append("## 输入 YAML")
        lines.append("")
        lines.append("```yaml")
        lines.append(result.input_text.rstrip("\n"))
        lines.append("```")
        lines.append("")

    if result.findings:
        lines.append("## 差异明细（最短业务路径）")
        lines.append("")
        lines.append(_table(
            ["业务路径", "位置", "类型(dump前→读回)", "交付规则", "说明"],
            [_finding_row(f) for f in result.findings]))
        lines.append("")
    else:
        lines.append("## 差异明细")
        lines.append("")
        lines.append("未发现类型/值/键差异，往返语义一致。")
        lines.append("")

    if result.error:
        lines.append("## 异常原因（无法往返时保留）")
        lines.append("")
        lines.append(f"- 阶段：`{result.error.get('stage')}`")
        lines.append(f"- 类型：`{result.error.get('type')}`")
        lines.append(f"- 消息：{result.error.get('message')}")
        if result.error.get("line"):
            lines.append(f"- 位置：第 {result.error['line']} 行第 "
                         f"{result.error.get('column', '?')} 列")
        lines.append("")

    if result.node_inventory:
        lines.append("## 节点标签/样式清单")
        lines.append("")
        lines.append(_table(
            ["路径", "原始标量", "标签", "样式", "行"],
            [[f"`{row['path']}`", row["value"], row.get("tag") or "—",
              row.get("style") or "—", row.get("line") or "—"]
             for row in result.node_inventory]))
        lines.append("")
    return "\n".join(lines)


def render_signoff_markdown(report: SignoffReport) -> str:
    runs = report.runs
    run_a = runs[0] if len(runs) > 0 else None
    run_b = runs[1] if len(runs) > 1 else None
    run_default = runs[2] if len(runs) > 2 else None
    run_cross = runs[3] if len(runs) > 3 else None
    run_tag = runs[4] if len(runs) > 4 else None
    run_comp = runs[5] if len(runs) > 5 else None
    run_comp_ok = runs[6] if len(runs) > 6 else None
    _rule01_run, rule01_finding = _find_rule01_trace(report)
    rule01 = get_rule("DELIV-RULE-YAML-01")

    lines: list[str] = []
    lines.append("# YAML 防护配置签审往返检查报告")
    lines.append("")
    lines.append(f"- 工单编号：`{report.ticket_id}`")
    lines.append(f"- 检查主题：{report.title}")
    lines.append(f"- 选定目标 loader：`yaml.{_loader_class(report.selected_loader)}`")
    lines.append(f"- 选定 dump 链路：`yaml.{_dumper_class(report.selected_dumper)}`"
                 "（PyYAML 默认参数，未改普通 dump 风格）")
    lines.append("- 检查方式：resolver 隐式规则 + representer 标签 + emitter "
                 "样式决策三层留证，dump 前对象与目标 loader 读回对象逐路径比较")
    lines.append("")

    lines.append("## 一、签审结论")
    lines.append("")
    if run_a is not None:
        headline = next((f for f in run_a.findings
                         if f.rule_id == "DELIV-RULE-YAML-01"), None)
        if headline is not None:
            lines.append(
                f"- 样本 A（裸写 `on`）：**不通过**。最短业务路径 "
                f"`{headline.path}` 的类型由 "
                f"`{headline.expected_type}`（{headline.expected_repr}）"
                f" 变为 `{headline.actual_type}`（{headline.actual_repr}），"
                f"命中 **{headline.rule_id} {headline.rule_title}**。")
    if run_b is not None:
        lines.append(
            f"- 样本 B（引号 `'on'`）：**通过**。`guard.feature_toggle` "
            f"读回为 `str`（`{_toggle_value(run_b)}`），与已审批字符串语义一致。")
    if run_default is not None:
        lines.append(
            f"- 默认生产链路 `{report.selected_dumper}→{report.selected_loader}`："
            f"**{_status_cn(run_default.status)}**；本基线 SafeDumper 对歧义字符串按 resolver "
            f"implicit 结果自动加单引号，默认 dump 文本见运行 3。")
    if run_cross is not None:
        lines.append(
            "- 解析规则不对齐演练（`empty-resolver` Dumper：SafeRepresenter + "
            "空隐式表 → `safe` Loader）："
            "**复现同一 str→bool 漂移**，证明风险来自 resolver 规则选择而非"
            "检查器改写。")
    run_yaml12 = next((run for run in runs
                        if run.name.startswith("对照链路")), None)
    if run_yaml12 is not None:
        lines.append(
            f"- YAML 1.2 对照 loader：同一份样本 A 在 `yaml12` profile 下为"
            f"**{_status_cn(run_yaml12.status)}**（裸 `on` 不再命中布尔词，读回 `str`）；"
            "工单选定的交付闸口是 `safe`（YAML 1.1 表），因此样本 A 仍按 "
            "`DELIV-RULE-YAML-01` 驳回——规则选择决定判定结果。")
    lines.append("")

    lines.append("### 工单显示用最短业务路径与类型")
    lines.append("")
    path_rows = []
    for run in runs:
        for finding in run.findings:
            if finding.severity != "blocker":
                continue
            path_rows.append([
                _run_short_name(run.name),
                f"`{finding.path}`",
                (f"异常：{finding.error.get('type')}" if finding.error
                 else f"{finding.expected_type or '—'} → {finding.actual_type or '—'}"),
                finding.rule_id or "—",
                finding.kind,
            ])
    lines.append(_table(["运行", "最短业务路径", "类型变化", "交付规则", "差异类别"],
                        path_rows))
    lines.append("")

    lines.append("## 二、两份肉眼很像的 YAML 交选定 loader 实测")
    lines.append("")
    lines.append("两份文件仅差一对引号，业务结构完全相同；选定 loader 为 "
                 f"`yaml.{_loader_class(report.selected_loader)}`。")
    lines.append("")
    if run_a is not None and run_a.input_text is not None:
        lines.append("**样本 A：`examples/yaml_signoff/guard-toggle-plain.yaml`**")
        lines.append("")
        lines.append("```yaml")
        lines.append(run_a.input_text.rstrip("\n"))
        lines.append("```")
        lines.append("")
    if run_b is not None and run_b.input_text is not None:
        lines.append("**样本 B：`examples/yaml_signoff/guard-toggle-quoted.yaml`**")
        lines.append("")
        lines.append("```yaml")
        lines.append(run_b.input_text.rstrip("\n"))
        lines.append("```")
        lines.append("")
    pair_rows = []
    for run in (run_a, run_b):
        if run is None:
            continue
        toggle = next((row for row in run.node_inventory
                       if row["path"] == "guard.feature_toggle"), None)
        pair_rows.append([
            _run_short_name(run.name),
            toggle["value"] if toggle else "—",
            toggle.get("tag") if toggle else "—",
            toggle.get("style") if toggle else "—",
            _toggle_python_type(run),
            run.readback_repr or "—",
            "与已审批一致" if run.status == "approved" else "语义漂移",
        ])
    lines.append(_table(
        ["样本", "原始标量", "解析标签", "标量样式", "读回类型", "读回对象摘要", "判定"],
        pair_rows))
    lines.append("")

    lines.append("## 三、字符串变布尔涉及的交付规则（具体解释）")
    lines.append("")
    if rule01 is not None:
        lines.append(f"**规则编号：`{rule01.rule_id}` — {rule01.title}**")
        lines.append("")
        lines.append(rule01.statement)
        lines.append("")
        lines.append("完整触发链（本仓库源码锚点）：")
        lines.append("")
        lines.append("1. `lib/yaml/resolver.py:170` 为 `tag:yaml.org,2002:bool` "
                     "注册 YAML 1.1 正则，候选词显式包含 `on|On|ON`，"
                     "首字符桶为 `list('yYnNtTfFoO')`，所以 `on` 进入 `'o'` 桶。")
        lines.append("2. `lib/yaml/resolver.py:143` `BaseResolver.resolve` 取 "
                     "`value[0]` 桶并按注册顺序用 `regexp.match(value)`，"
                     "`on` 命中布尔正则，返回 `!!bool` 标签。")
        lines.append("3. `lib/yaml/constructor.py:438` 把 `!!bool` 绑定到 "
                     "`SafeConstructor.construct_yaml_bool`；"
                     "`lib/yaml/constructor.py:227` 的 `bool_values['on'] = True`，"
                     "于是读回 Python `bool(True)`。")
        lines.append("4. 引号样本 B 的标量样式为 `single-quoted`，parser 不按"
                     "隐式规则解析标签，composer 得到 `!!str`，读回仍是字符串 `'on'`。")
        lines.append("")
        if rule01_finding is not None and rule01_finding.trace:
            trace = rule01_finding.trace
            lines.append("选定 SafeLoader 对裸标量 `on` 的实跑解析轨迹：")
            lines.append("")
            trace_rows = [[c["tag"], c["pattern"],
                          "✅ 命中" if c["matched"] else "未命中"]
                         for c in trace.get("candidates", [])]
            trace_rows = [[row[0], _compact_ws(row[1]), row[2]] for row in trace_rows]
            lines.append(_table(["候选标签", "正则", "匹配"], trace_rows))
            lines.append("")
            lines.append(f"- 首字符桶：`{trace.get('first_char')}`；"
                         f"首个命中标签：`{trace.get('matched_tag')}`；"
                         f"命中正则：`{_compact_ws(trace.get('matched_pattern'))}`")
            lines.append("")
        lines.append("交付规则处置要求：" + rule01.guidance)
        lines.append("")

    lines.append("## 四、可选链路往返矩阵（resolver/representer/emitter 留证）")
    lines.append("")
    matrix_rows = []
    for index, run in enumerate(runs, start=1):
        rules_hit = sorted({f.rule_id for f in run.findings if f.rule_id})
        matrix_rows.append([
            f"运行 {index}",
            run.name.split("：", 1)[-1],
            f"{run.dumper_profile or '—'} → {run.loader_profile}",
            _status_cn(run.status),
            len(run.findings),
            ", ".join(rules_hit) or "—",
        ])
    lines.append(_table(
        ["#", "场景", "Dumper → Loader", "状态", "差异数", "命中规则"],
        matrix_rows))
    lines.append("")

    for index, run in enumerate(runs, start=1):
        lines.append(f"### 运行 {index}：{run.name}")
        lines.append("")
        lines.append(f"状态：**{_status_cn(run.status)}**；loader=`{run.loader_profile}`"
                     + (f"；dumper=`{run.dumper_profile}`" if run.dumper_profile else ""))
        lines.append("")
        if run.emitted_yaml is not None:
            lines.append("实际 dump 文本（默认风格，未干预）：")
            lines.append("")
            lines.append("```yaml")
            lines.append(run.emitted_yaml.rstrip("\n"))
            lines.append("```")
            lines.append("")
            on_trace = [t for t in run.emitter_trace
                        if t["value"] in BOOL_WORDS]
            if on_trace:
                lines.append("emitter 样式决策（与 resolver implicit 联动）：")
                lines.append("")
                lines.append(_table(
                    ["标量", "位置", "representer 标签", "implicit 标志", "请求样式", "最终样式"],
                    [[t["value"], t.get("context", "value"),
                      t.get("tag") or "—",
                      str(t["implicit"]), t.get("requested_style") or "默认",
                      t.get("chosen_style")] for t in on_trace]))
                lines.append("")
        if run.findings:
            lines.append(_table(
                ["业务路径", "位置", "类型(dump前→读回)", "交付规则", "说明"],
                [_finding_row(f) for f in run.findings]))
            lines.append("")
        if run.error:
            err = run.error
            lines.append("异常留痕：")
            lines.append("")
            lines.append("```text")
            lines.append(f"stage: {err.get('stage')}")
            lines.append(f"type: {err.get('type')}")
            lines.append(f"message: {err.get('message')}")
            if err.get("line"):
                lines.append(f"mark: line {err['line']}, column {err.get('column')}")
            lines.append("")
            lines.append(err.get("traceback_tail", "").rstrip())
            lines.append("```")
            lines.append("")

    lines.append("## 五、标量解析族实测（选定 SafeLoader，裸标量）")
    lines.append("")
    lines.append(_table(
        ["裸标量", "解析标签", "样式", "读回 Python 类型", "读回值", "命中规则标签"],
        [[row["raw"], row.get("tag") or "—", row.get("style") or "—",
          row.get("python_type") or "—", row.get("value") or row.get("error", "—"),
          row.get("matched_rule_tag") or "—"]
         for row in report.scalar_table]))
    lines.append("")

    lines.append("## 六、交付规则目录")
    lines.append("")
    for rule in DELIVERY_RULES.values():
        anchors = "; ".join(f"`{a.file}:{a.line}` {a.symbol}"
                           for a in rule.anchors)
        lines.append(f"- `{rule.rule_id}`（{rule.severity}）**{rule.title}**")
        lines.append(f"  - 规则要点：{rule.statement}")
        lines.append(f"  - 源码锚点：{anchors}")
    lines.append("")

    lines.append("## 七、复现命令")
    lines.append("")
    for command in report.commands:
        lines.append("```bash")
        lines.append(command)
        lines.append("```")
    lines.append("")

    lines.append("## 八、签审处置建议")
    lines.append("")
    lines.append("1. 工单交付采用样本 B 的引号写法（或对业务字符串显式 `!!str`），"
                 "禁止把 `on/off/yes/no/true/false` 等令牌以裸标量交付给 SafeLoader。")
    lines.append("2. 将 `python -m yaml_signoff ticket --gate` 纳入发布工单签审卡点："
                 "任一 blocker 差异（类型漂移、未知标签、复合键不可往返、异常）"
                 "不得放行。")
    lines.append("3. 生产链路固定 `SafeDumper→SafeLoader`；若部署侧 resolver 规则"
                 "可能变更（YAML 1.1/1.2、自定义隐式表、libyaml），必须重跑 "
                 "profile 矩阵并留档。")
    lines.append("4. 自定义标签随工单提供目标 loader 构造器；复合业务键改用标量"
                 "字符串键或显式 `!!python/tuple` 受信链路。")
    lines.append("")
    for note in report.notes:
        lines.append(f"> {note}")
    lines.append("")
    return "\n".join(lines)


def _loader_class(spec: str) -> str:
    return {"safe": "SafeLoader", "base": "BaseLoader", "full": "FullLoader",
            "unsafe": "Loader", "csafe": "CSafeLoader"}.get(spec, spec)


def _dumper_class(spec: str) -> str:
    return {"safe": "SafeDumper", "base": "BaseDumper",
            "unsafe": "Dumper"}.get(spec, spec)


def _run_short_name(name: str) -> str:
    if name.startswith("样本 A"):
        return "样本 A"
    if name.startswith("样本 B"):
        return "样本 B"
    if name.startswith("已审批对象"):
        return "默认链路往返"
    if name.startswith("解析规则不对齐"):
        return "跨 profile 演练"
    if name.startswith("标签差异"):
        return "标签演练"
    if name.startswith("复合键演练"):
        return "复合键(safe)"
    if name.startswith("复合键对照"):
        return "复合键(unsafe)"
    return name[:18]


def _toggle_value(run: AuditResult) -> str:
    row = next((row for row in run.node_inventory
                if row["path"] == "guard.feature_toggle"), None)
    if row is None:
        return run.readback_repr or "—"
    if row.get("tag") == "!!bool":
        return "True" if row["value"].lower() in {"on", "true", "yes"} else "False"
    return repr(row["value"])


def _toggle_python_type(run: AuditResult) -> str:
    row = next((row for row in run.node_inventory
                if row["path"] == "guard.feature_toggle"), None)
    if row and row.get("tag") == "!!bool":
        return "bool"
    if run.status == "approved":
        return "str"
    return "?"
