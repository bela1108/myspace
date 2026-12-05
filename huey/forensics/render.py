"""Human-readable Markdown rendering for review reports and deltas."""

from __future__ import annotations

from typing import Any, Optional

from huey.forensics.review import ReviewDelta, ReviewReport

BT = chr(96)  # backtick, kept out of source templates on purpose

STATUS_BADGE = {
    "proven": "[已证]",
    "pending": "[未决]",
    "ambiguous": "[歧义]",
    "excluded": "[排除]",
    "resolved": "[已消解]",
}

KIND_TITLE = {
    "task_status": "任务时间线结论",
    "result_key": "结果键候选",
    "chain_link": "链式调用连接",
    "revocation": "撤消连接",
    "possible_chain": "邻近候选链",
    "attribution": "Worker 归属",
    "evidence_gap": "证据缺口",
    "evidence_issue": "证据一致性问题",
}


def code(text: Any) -> str:
    return BT + str(text) + BT


def cite(report: ReviewReport, fid: str) -> str:
    index = report.evidence_index.get(fid)
    if index is None:
        return code(fid)
    return "%s (%s)" % (code(index["cite"]), code(fid))


def ref_list(report: ReviewReport, refs: list[str], limit: Optional[int] = None) -> str:
    if not refs:
        return "无"
    shown = refs if limit is None else refs[:limit]
    text = "、".join(cite(report, fid) for fid in shown)
    if limit is not None and len(refs) > limit:
        text += " 等 %d 条" % len(refs)
    return text


def _dt(value: Optional[str]) -> str:
    return value or "时间未知"


def render_markdown(report: ReviewReport) -> str:
    lines: list[str] = []
    lines.append("# Huey 本地时间线复核报告")
    lines.append("")
    lines.append("- 案件: %s" % report.case_id)
    lines.append("- 报告生成时间: %s" % report.generated_at)
    lines.append("- 模式: %s" % report.schema_version)
    lines.append(
        "- 引用校验: %s"
        % (
            "通过"
            if report.citation_check["valid"]
            else "存在未知引用 %s" % report.citation_check["unknown_refs"]
        )
    )
    lines.append("")

    summary = report.bundle_summary
    lines.append("## 证据总览")
    lines.append("")
    lines.append(
        "共 %d 个证据片段、%d 个补证批次；来源计数: %s。"
        % (
            summary.get("fragment_count", 0),
            summary.get("batch_count", 0),
            ", ".join(
                "%s=%d" % (k, v)
                for k, v in sorted(summary.get("source_kind_counts", {}).items())
            ),
        )
    )
    lines.append("")
    lines.append("| 批次 | 标签 | 接收时间 | 来源数 |")
    lines.append("| --- | --- | --- | --- |")
    for batch in summary.get("batches", []):
        lines.append(
            "| %s | %s | %s | %d |"
            % (
                batch.get("batch_id"),
                batch.get("label") or "",
                batch.get("received_at") or "",
                len(batch.get("source_ids", [])),
            )
        )
    lines.append("")

    lines.append("## 复核纪律（可证事实边界）")
    lines.append("")
    for rule in report.rules:
        lines.append("- %s %s" % (code(rule["code"]), rule["text"]))
    lines.append("")

    lines.append("## 结论清单")
    lines.append("")
    current_kind = None
    for finding in report.findings:
        if finding.kind != current_kind:
            current_kind = finding.kind
            lines.append("### %s" % KIND_TITLE.get(current_kind, current_kind))
            lines.append("")
        badge = STATUS_BADGE.get(finding.status, "[%s]" % finding.status)
        lines.append("- %s **%s** %s" % (badge, finding.title, code(finding.id)))
        lines.append("  - 结论: %s" % finding.statement)
        lines.append("  - 证据: %s" % ref_list(report, finding.evidence_refs, limit=8))
        if finding.history:
            lines.append(
                "  - 修订历史: %d 次（首见批次 %s，最近更新 %s）"
                % (
                    len(finding.history),
                    finding.first_seen_batch,
                    finding.last_updated_batch,
                )
            )
    lines.append("")

    lines.append("## 任务时间线")
    lines.append("")
    for case in report.cases:
        name = case.get("task_name") or "未命名"
        lines.append("### %s · %s" % (case.get("task_id") or case["case_id"], name))
        lines.append("")
        lines.append(
            "- 状态: **%s**（原因码 %s）" % (case["status"], case.get("status_reason"))
        )
        lines.append("- 完成时间（实测）: %s" % _dt(case.get("completed_at")))
        planned = case.get("planned_times") or []
        if planned:
            lines.append(
                "- 计划时间（不得当作完成）: %s"
                % "；".join(
                    "%s %s" % (item["at"], ref_list(report, item["fids"], limit=2))
                    for item in planned
                )
            )
        if case.get("item_refs"):
            lines.append("- 保密件/业务引用: %s" % ", ".join(case["item_refs"]))
        if case.get("worker_keys"):
            lines.append("- 出现的 worker 标识: %s" % ", ".join(case["worker_keys"]))
        lines.append("")
        lines.append("| 时间 | 角色 | 阶段 | Worker | 证据 |")
        lines.append("| --- | --- | --- | --- | --- |")
        for node in case["nodes"]:
            worker = (
                ", ".join(
                    w.get("display", w.get("key", "")) for w in node.get("workers", [])
                )
                or ""
            )
            role = {"observed": "实测", "planned": "计划"}.get(
                node.get("time_role"), node.get("time_role") or ""
            )
            refs = ", ".join(cite(report, fid) for fid in node["fids"])
            lines.append(
                "| %s | %s | %s | %s | %s |"
                % (_dt(node.get("at")), role, node.get("phase"), worker, refs)
            )
        attempts = case.get("attempts") or []
        if attempts:
            lines.append("")
            lines.append("- 执行尝试:")
            for attempt in attempts:
                lines.append(
                    "  - #%s executing@%s → 终态 %s@%s；执行证据 %s"
                    % (
                        attempt["attempt"],
                        _dt(attempt.get("executing_at")),
                        attempt.get("terminal_phase") or "未观测到",
                        _dt(attempt.get("terminal_at")),
                        ref_list(report, attempt.get("executing_refs", []), limit=2),
                    )
                )
        lines.append("")

    lines.append("## 连接关系")
    lines.append("")
    if not report.links:
        lines.append("（无）")
        lines.append("")
    for link in report.links:
        mark = "已证" if link["proven"] else "未证实"
        target = link.get("target") or ""
        lines.append(
            "- [%s] %s: %s -> %s %s"
            % (
                mark,
                link["type"],
                link["subject"],
                target,
                ("（%s）" % link.get("detail", {}).get("basis", ""))
                if link.get("detail", {}).get("basis")
                else "",
            )
        )
        lines.append("  - 证据: %s" % ref_list(report, link["evidence_refs"]))
    lines.append("")

    lines.append("## 结果键候选")
    lines.append("")
    for key_info in report.result_keys:
        lines.append("### %s" % key_info["key"])
        lines.append("")
        lines.append(
            "- 关联任务: %s；候选数: %d；歧义: %s；已印证候选: %s"
            % (
                key_info.get("case_id") or key_info.get("task_id_hint") or "未知",
                len(key_info["candidates"]),
                "是" if key_info["ambiguous"] else "否",
                ", ".join(key_info["corroborated_candidate_fids"]) or "无",
            )
        )
        lines.append("")
        lines.append("| 候选片段 | 批次/来源 | 摘要类型 | 摘要 | 摘要值 | 导出时间 |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for candidate in key_info["candidates"]:
            lines.append(
                "| %s | %s / %s | %s | %s | %s | %s |"
                % (
                    cite(report, candidate["fid"]),
                    candidate["batch_id"],
                    candidate["source_id"],
                    candidate.get("outcome_hint") or "",
                    candidate.get("preview") or "",
                    code(candidate.get("digest") or ""),
                    candidate.get("exported_at") or "",
                )
            )
        lines.append("")

    lines.append("## Worker 归属（保密件）")
    lines.append("")
    if not report.attributions:
        lines.append("（无）")
        lines.append("")
    for attribution in report.attributions:
        worker = attribution.get("worker") or {}
        lines.append(
            "- %s | 件 %s | 任务 %s | 判定 **%s** | 阶段 %s"
            % (
                worker.get("display") or attribution["worker_key"],
                attribution["item"],
                attribution["case_id"],
                attribution["verdict"],
                ", ".join(attribution.get("phases", [])),
            )
        )
        lines.append(
            "  - 证据: %s" % ref_list(report, attribution["evidence_refs"], limit=8)
        )
        if attribution.get("comparison"):
            comp = attribution["comparison"]
            lines.append(
                "  - 同名对照: 本案实例 %s vs 补来实例 %s；补来件 %s"
                % (
                    comp.get("incident_task_id"),
                    comp.get("other_task_id"),
                    ", ".join(comp.get("other_item_refs") or []) or "无",
                )
            )
    lines.append("")

    lines.append("## 同名任务对照")
    lines.append("")
    for group in report.same_name_groups:
        lines.append(
            "- 任务名 %s 出现 %d 个不同实例:"
            % (group["task_name"], len(group["cases"]))
        )
        for case in group["cases"]:
            lines.append(
                "  - %s（状态 %s，引用件 %s，worker %s）"
                % (
                    case["task_id"],
                    case["status"],
                    ", ".join(case["item_refs"]) or "无",
                    ", ".join(case["worker_keys"]) or "无",
                )
            )
    lines.append("")

    lines.append("## 未证实的邻近链式候选")
    lines.append("")
    if not report.possible_chains:
        lines.append("（无）")
        lines.append("")
    for candidate in report.possible_chains:
        lines.append(
            "- %s -> %s，间隔 %.0f 秒；原因 %s；证据 %s"
            % (
                candidate["parent_case"],
                candidate["child_case"],
                candidate["gap_seconds"],
                candidate["reason"],
                ref_list(report, candidate["evidence_refs"], limit=4),
            )
        )
    lines.append("")

    lines.append("## 证据缺口")
    lines.append("")
    for gap in report.gaps:
        worker = gap.get("worker") or {}
        lines.append(
            "- [%s] %s: %s；相关任务 %s；证据 %s"
            % (
                gap["status"],
                gap["kind"],
                worker.get("display") or gap["worker_key"],
                ", ".join(gap.get("related_cases", [])) or "无",
                ref_list(report, gap["evidence_refs"], limit=6),
            )
        )
    lines.append("")

    lines.append("## 证据片段索引")
    lines.append("")
    lines.append("| fid | 定位 | 类型 | 批次 | 摘要 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for fid, index in sorted(report.evidence_index.items()):
        lines.append(
            "| %s | %s | %s | %s | %s |"
            % (
                code(fid),
                code(index["cite"]),
                index["source_kind"],
                index["batch_id"],
                code((index["digest"] or "")[:12]),
            )
        )
    lines.append("")
    return "\n".join(lines)


def render_delta(delta: ReviewDelta) -> str:
    lines = ["# 补证增量更新 · 批次 %s" % delta.batch_id, ""]
    lines.append(delta.summary)
    lines.append("")
    lines.append("- 新增片段: %d" % len(delta.added_fragment_ids))
    lines.append("- 受影响主体: %s" % (", ".join(delta.touched_subjects) or "无"))
    lines.append("- 新增结论: %s" % (", ".join(delta.new_findings) or "无"))
    lines.append("- 消解结论: %s" % (", ".join(delta.resolved_findings) or "无"))
    lines.append("- 未变结论: %d" % delta.unchanged_findings)
    lines.append("")
    if delta.updated_findings:
        lines.append("## 局部更新的结论")
        lines.append("")
        for change in delta.updated_findings:
            lines.append(
                "- %s (%s): %s -> %s"
                % (
                    change["id"],
                    change["kind"],
                    change["before_status"],
                    change["after_status"],
                )
            )
            if change["added_refs"]:
                lines.append("  - 新增证据: %s" % ", ".join(change["added_refs"]))
            if change["removed_refs"]:
                lines.append("  - 移除证据: %s" % ", ".join(change["removed_refs"]))
    lines.append("")
    return "\n".join(lines)
