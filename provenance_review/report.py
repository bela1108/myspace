"""把重审结果渲染为人工可核实的 Markdown 报告与控制台摘要。

报告只包含摘要、哈希前缀/完整摘要、路径、行号、等级与理由，
不包含密钥明文，也不嵌入工件内容。
"""

from __future__ import annotations

from typing import Any
from typing import Dict
from typing import List

from .models import GRADE_LABELS
from .models import STATE_LABELS
from .models import CaseRecord


BT = chr(96)  # Markdown 行内代码标记，避免在源码中直接书写反引号
NL = chr(10)


def code(value: Any) -> str:
    return f"{BT}{value}{BT}"


def _grade_line(grade_counts: Dict[str, int]) -> str:
    order = ["L4", "L3", "L2", "L1", "L0"]
    return " / ".join(f"{grade}:{grade_counts.get(grade, 0)}" for grade in order)


def render_markdown(case: CaseRecord, result: Any) -> str:
    lines: List[str] = []
    lines.append(f"# 来源溯源重审报告 · 案件 {case.case_id}")
    lines.append("")
    lines.append(f"- 案件标题：{case.title}")
    lines.append(f"- 重审时间（UTC）：{result.reviewed_at}")
    lines.append(f"- 案件根目录：{code(result.root)}（存在：{result.root_exists}）")
    lines.append(f"- 调用方构建清单：{code(case.manifest_path)}（{case.manifest_id or '未编号'}）")
    lines.append(f"- 导入 baseline：{', '.join(code(p) for p in case.baseline_refs)}")
    if result.note:
        lines.append(f"- 重审备注：{result.note}")
    summary = result.summary
    lines.append(f"- 发现项合计：{summary['findings_total']}；等级分布 {_grade_line(summary['by_grade'])}")
    lines.append(
        f"- 缺口：{summary['gaps_total']}（未闭合 {summary['open_gaps']}）；"
        f"补录材料 {summary['supplements_total']}（哈希核验通过 {summary['supplements_verified']}）"
    )
    lines.append(f"- 重审可完成：{summary['re_reviewable']}（源路径失效不影响案件记录加载与工件侧复验）")
    lines.append("")
    lines.append("## 证据等级定义")
    lines.append("")
    lines.append("| 等级 | 含义 |")
    lines.append("| --- | --- |")
    for grade in ["L4", "L3", "L2", "L1", "L0"]:
        lines.append(f"| {grade} | {GRADE_LABELS[grade].split(' ', 1)[1]} |")
    lines.append("")
    lines.append(
        "说明：单个发现点的 detect-secrets 复现状态见下表“核验状态”；"
        "案件等级回答的是“同一摘要的证据来自源文件还是发布工件、生成链是否闭合”。"
    )
    lines.append("")

    lines.append("## 摘要级来源结论")
    lines.append("")
    lines.append(
        "| 发现项 | 检测器 | 密钥摘要(SHA-1) | 等级 | 同摘要多来源 | 现场复验 | 来源路径 |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for finding in result.findings:
        paths = "<br>".join(code(p) for p in finding["paths"]) or "（无发现点）"
        lines.append(
            f"| {finding['finding_id']} | {finding['detector_type']} | "
            f"{code(finding['hashed_secret'] or '-')} | **{finding['grade']}** "
            f"{GRADE_LABELS[finding['grade']].split(' ', 1)[1]} | "
            f"{'是' if finding['multi_source'] else '否'} | "
            f"{'是' if finding['live_verified'] else '否'} | {paths} |"
        )
    lines.append("")

    occ_check_by_id = {item["occurrence_id"]: item for item in result.occurrence_checks}
    sup_check_by_id = {item["supplement_id"]: item for item in result.supplement_checks}

    lines.append("## 发现点来源明细")
    lines.append("")
    occ_by_id = {occ.occurrence_id: occ for occ in case.occurrences}
    for finding in result.findings:
        lines.append(f"### {finding['finding_id']} · {finding['detector_type']} · {finding['grade']}")
        lines.append("")
        lines.append(f"- 等级结论：**{finding['grade_label']}**")
        for reason in finding["reasons"]:
            lines.append(f"- {reason}")
        if finding["lead_ids"]:
            lines.append(f"- 关联历史线索：{', '.join(finding['lead_ids'])}")
        if finding["supplement_ids"]:
            lines.append(f"- 关联补录材料：{', '.join(finding['supplement_ids'])}")
        lines.append("")
        if finding["occurrence_ids"]:
            lines.append("| 发现点 | 路径:行 | 角色 | 清单工件 | 重审核验状态 | 说明 |")
            lines.append("| --- | --- | --- | --- | --- | --- |")
            for occ_id in finding["occurrence_ids"]:
                occ = occ_by_id[occ_id]
                check = occ_check_by_id.get(occ_id, {})
                state = check.get("state", occ.verify_state or "unknown")
                state_text = STATE_LABELS.get(state, state)
                location = f"{code(occ.path)}" + (f":{occ.line_number}" if occ.line_number else "")
                lines.append(
                    f"| {occ_id} | {location} | {occ.role} | "
                    f"{occ.artifact_id or '-'} | {state_text} | {check.get('detail', occ.verify_detail)} |"
                )
            lines.append("")

    lines.append("## 生成链与路径哈希核验")
    lines.append("")
    lines.append("| 路径 | 存在 | SHA-256（当前） | 留痕摘要 | 比对 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for check in result.path_checks:
        compare = (
            "一致" if check["matches_recorded"] is True
            else "不一致" if check["matches_recorded"] is False
            else "无留痕可比"
        )
        current = check["sha256"] or "-"
        recorded = check["recorded_sha256"] or "-"
        current_cell = code(current[:24] + ("..." if current and len(current) > 24 else ""))
        recorded_cell = code(recorded[:24] + ("..." if recorded and len(recorded) > 24 else ""))
        lines.append(
            f"| {code(check['path'])} | {'是' if check['exists'] else '否'} | "
            f"{current_cell} | {recorded_cell} | {compare} |"
        )
    lines.append("")

    if result.gaps:
        lines.append("## 缺口清单")
        lines.append("")
        lines.append("| 缺口 ID | 代码 | 状态 | 关联发现 | 说明 |")
        lines.append("| --- | --- | --- | --- | --- |")
        for gap in result.gaps:
            lines.append(
                f"| {gap['gap_id']} | {gap['code']} | {gap['status']} | "
                f"{gap.get('finding_id') or '-'} | {gap['message']} |"
            )
        lines.append("")

    if case.supplements:
        lines.append("## 补录可追溯材料")
        lines.append("")
        lines.append("| 材料 ID | 类型 | 标题 | 提供人 | 材料路径 | SHA-256 | 核验 |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for supplement in case.supplements:
            check = sup_check_by_id.get(supplement.supplement_id, {})
            lines.append(
                f"| {supplement.supplement_id} | {supplement.kind} | {supplement.title} | "
                f"{supplement.provided_by} | {code(supplement.material_path)} | "
                f"{code(supplement.sha256[:24] + '...')} | {check.get('state', '未核验')} |"
            )
        lines.append("")

    lines.append("## 人工核实指引")
    lines.append("")
    lines.append(
        "1. 用报告中的 hashed_secret 与 detect-secrets baseline 的 results 条目比对，"
        "或对相关文件重新运行 detect-secrets scan 复现发现对象。"
    )
    lines.append(
        "2. 用 SHA-256 比对报告“生成链与路径哈希核验”表与调用方构建清单、"
        "案件 case.json 中的 pins 留痕。"
    )
    lines.append(
        "3. 沿构建清单 BuildLink 的 inputs → artifact 路径确认源文件到发布工件的生成关系；"
        "L1 缺口可通过 add-supplement 登记哈希钉住的追溯材料后重新审查。"
    )
    lines.append(
        "4. 本报告与 case.json 不含密钥明文或工件内容；如需处置真实密钥，"
        "请在受控环境中按 detect-secrets 审计流程另行处理。"
    )
    lines.append("")
    return NL.join(lines)


def render_console(case: CaseRecord, last_review: Dict[str, Any] | None) -> str:
    lines: List[str] = []
    lines.append(f"案件 {case.case_id}（{case.title}）")
    if last_review:
        summary = last_review.get("summary", {})
        lines.append(
            "等级分布 " + _grade_line(summary.get("by_grade", {}))
            + f"；未闭合缺口 {summary.get('open_gaps', '?')}"
        )
    findings = case.findings
    if not findings and last_review is None:
        lines.append("（尚未执行重审）")
    for finding in findings:
        lines.append(
            f"  [{finding.grade}] {finding.finding_id} {finding.detector_type} "
            f"摘要 {finding.hashed_secret[:12]}… "
            f"多来源={'是' if finding.multi_source else '否'} "
            f"复验={'是' if finding.live_verified else '否'} "
            f"路径 {', '.join(finding.paths)}"
        )
        for gap_code in finding.gap_codes:
            lines.append(f"        缺口: {gap_code}")
    return NL.join(lines)
