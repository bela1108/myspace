"""Build and render the before-handover and after-reconfirmation reports."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from fleet_offline.model import (
    DeviceDecision,
    PhaseKey,
    PhaseReport,
    ReconfirmationSummary,
    ReplayOutcome,
    RoleInfo,
    TargetQueryOutcome,
    UpdatePlan,
)
from fleet_offline.scenario import ScenarioBundle

STATUS_LABELS: dict[str, str] = {
    "approvable": "可批准",
    "blocked_missing_role": "缺少必要角色",
    "blocked_approval": "批准属性未通过",
    "blocked_scope": "超出设备适用范围",
    "no_target": "无适用目标",
}

TIMELINE_LABELS: dict[str, str] = {
    "plan_at": "运营离线策划时刻（交班前）",
    "handover_at": "交班时刻",
    "confirm_at": "次日现场工作员确认时刻",
    "plan_valid_until": "计划有效期限截止（创建后固定）",
    "late_replay_at": "超过计划期限的重放探针",
    "metadata_expires_at": "TUF 缓存元数据有效期截止",
    "metadata_expired_probe_at": "TUF 元数据逻辑过期探针（测试）",
}


def summarize_decisions(
    decisions: list[DeviceDecision], roles: list[RoleInfo]
) -> dict[str, Any]:
    counts = Counter(decision.status for decision in decisions)
    affected: dict[str, list[str]] = {}
    for role in roles:
        if not role.verified:
            affected[role.name] = [
                decision.device_id
                for decision in decisions
                if decision.affected_role == role.name
            ]
    return {
        "total_devices": len(decisions),
        "status_counts": dict(sorted(counts.items())),
        "approvable_device_ids": [
            decision.device_id
            for decision in decisions
            if decision.status == "approvable"
        ],
        "affected_by_missing_role": affected,
        "blocked_device_ids": [
            decision.device_id
            for decision in decisions
            if decision.status != "approvable"
        ],
    }


def build_phase_report(
    *,
    phase_key: PhaseKey,
    title: str,
    generated_at: datetime,
    logical_now: datetime,
    bundle: ScenarioBundle,
    roles: list[RoleInfo],
    queries: list[TargetQueryOutcome],
    decisions: list[DeviceDecision],
    plan: UpdatePlan | None,
    replays: list[ReplayOutcome],
    reconfirmation: ReconfirmationSummary | None = None,
) -> PhaseReport:
    summary = summarize_decisions(decisions, roles)
    summary["logical_now"] = logical_now.isoformat()
    summary["plan_id"] = plan.plan_id if plan else None
    summary["plan_valid_until"] = plan.valid_until.isoformat() if plan else None
    if reconfirmation is not None:
        summary["reconfirmed_device_ids"] = reconfirmation.confirmed_device_ids
        summary["reconfirmation_mismatches"] = reconfirmation.entry_mismatches
        summary["plan_window_accepted_at_confirm"] = (
            reconfirmation.plan_window_accepted
        )
    return PhaseReport(
        phase_key=phase_key,
        title=title,
        generated_at=generated_at,
        logical_now=logical_now,
        cache_dir=str(bundle.cache_dir),
        workdir=str(bundle.workdir),
        clock_notes=dict(bundle.times),
        cache_files=list(bundle.cache_manifest["files"]),
        roles=roles,
        queries=queries,
        decisions=decisions,
        plan=plan,
        replays=replays,
        reconfirmation=reconfirmation,
        summary=summary,
    )


def write_report_files(
    report: PhaseReport,
    output_dir: Path,
    stem: str,
) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    markdown_path = output_dir / f"{stem}.md"
    json_path = output_dir / f"{stem}.json"
    markdown_path.write_text(render_markdown(report), encoding="utf-8")
    json_path.write_text(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return markdown_path, json_path


# ---------------------------------------------------------------------------
# Markdown rendering
# ---------------------------------------------------------------------------


def _iso(moment: datetime | str) -> str:
    if isinstance(moment, datetime):
        return moment.isoformat()
    return str(moment)


def _short_hash(value: str | None, length: int = 16) -> str:
    if not value:
        return "—"
    return value[:length]


def _table(headers: list[str], rows: list[list[str]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for row in rows:
        escaped = [
            str(cell).replace("|", "／").replace("\n", " ") for cell in row
        ]
        lines.append("| " + " | ".join(escaped) + " |")
    return "\n".join(lines)


def render_markdown(report: PhaseReport) -> str:
    lines: list[str] = [
        f"# {report.title}",
        "",
        "本报告由离线策划程序基于**临时缓存中已验签的 TUF 元数据**与**逻辑时钟**"
        "生成，策划与再确认均不访问网络或远程仓库。",
        "",
        "**报告元信息**",
        "",
        f"- 报告阶段：`{report.phase_key}`",
        f"- 逻辑当前时间：`{_iso(report.logical_now)}`",
        f"- 报告生成（逻辑记录）：`{_iso(report.generated_at)}`",
        f"- 临时 TUF 缓存目录：`{report.cache_dir}`",
        f"- 临时工作目录：`{report.workdir}`",
        "- TUF 实现：`python-tuf` 7.0.1（`TrustedMetadataSet` + `ngclient.Updater`）",
        "",
    ]
    lines.extend(_render_timeline(report))
    lines.extend(_render_gates())
    lines.extend(_render_roles(report))
    lines.extend(_render_decisions(report))
    lines.extend(_render_approvable(report))
    lines.extend(_render_missing_role(report))
    lines.extend(_render_blocked(report))
    lines.extend(_render_plan(report))
    lines.extend(_render_queries(report))
    lines.extend(_render_footer(report))
    return "\n".join(lines) + "\n"


def _render_timeline(report: PhaseReport) -> list[str]:
    rows = [
        [label, f"`{report.clock_notes[key]}`"]
        for key, label in TIMELINE_LABELS.items()
        if key in report.clock_notes
    ]
    return [
        "## 1. 逻辑时间线（交班前后）",
        "",
        _table(["事件", "逻辑时间（Asia/Shanghai）"], rows),
        "",
    ]


def _render_gates() -> list[str]:
    return [
        "## 2. 两阶段共同核对的三项闸门",
        "",
        "1. **设备适用范围**：目标 `custom.fleet_scope.models/batches` 必须同时"
        "匹配设备型号与管理批次。",
        "2. **目标批准属性**：目标 `custom.approval.status` 必须为 `approved`、"
        "带批准单号，且 `required_role` 与实际签名该目标的 TUF 委派角色一致。",
        "3. **计划有效期限**：策划时刻与次日再确认时刻都必须落在计划固定的"
        "`created_at .. valid_until` 窗口内；重放只读取原截止时间，不延长。",
        "",
        "此外，TUF 元数据本身的签名、快照哈希/版本与过期时间由"
        "`TrustedMetadataSet` 在同一逻辑时钟下校验；必要委派角色缺失时"
        "对应目标不可查询、不可批准。",
        "",
    ]


def _render_roles(report: PhaseReport) -> list[str]:
    rows: list[list[str]] = []
    for role in report.roles:
        status = "已验签缓存" if role.verified else "缓存缺失（必要角色）"
        cache_file = f"{role.name}.json" if role.cached else "—"
        rows.append(
            [
                role.name,
                cache_file,
                status,
                str(role.version if role.version is not None else "—"),
                str(role.threshold),
                _short_hash(role.keyids[0] if role.keyids else None, 12),
                "<br>".join(role.paths) if role.paths else "—",
            ]
        )
    return [
        "## 3. 已验缓存与委派信息",
        "",
        _table(
            [
                "委派角色",
                "缓存文件",
                "状态",
                "版本",
                "阈值",
                "keyid",
                "委派路径",
            ],
            rows,
        ),
        "",
        f"缓存内元数据文件（sha256 见 JSON 报告）："
        f"{', '.join(item['file'] for item in report.cache_files)}。",
        "",
    ]


def _decision_approval_cell(decision: DeviceDecision) -> str:
    record = decision.matched
    if record is not None and record.approval is not None:
        approval = record.approval
        return f"{approval.status}（{approval.approval_id or '无单号'}）"
    if decision.status == "blocked_approval":
        return "未批准（pending/rejected）"
    if decision.status == "blocked_missing_role":
        return "无法核验（角色缺失）"
    return "—"


def _plan_window_cell(report: PhaseReport, decision: DeviceDecision) -> str:
    plan = report.plan
    if plan is None:
        return "—"
    moment = report.logical_now
    if decision.status == "approvable":
        ok = plan.is_valid_at(moment)
        return f"{'在有效期内' if ok else '已过期'}（截止 {plan.valid_until.strftime('%m-%d %H:%M')}）"
    if decision.status == "blocked_missing_role":
        return "不进入计划"
    return "不进入计划"


def _render_decisions(report: PhaseReport) -> list[str]:
    rows: list[list[str]] = []
    for decision in report.decisions:
        scope_cell = "命中" if decision.checks.get("device_scope") else "未命中"
        role_cell = (
            decision.matched.role
            if decision.matched
            else (decision.affected_role or "—")
        )
        reason = "；".join(decision.reasons)
        if len(reason) > 160:
            reason = reason[:157] + "..."
        rows.append(
            [
                decision.device_id,
                decision.device.model,
                decision.device.batch,
                scope_cell,
                _decision_approval_cell(decision),
                role_cell,
                STATUS_LABELS[decision.status],
                _plan_window_cell(report, decision),
                reason,
            ]
        )
    summary = report.summary
    return [
        "## 4. 逐设备三闸核对结果",
        "",
        f"共核对 **{summary['total_devices']}** 台设备；"
        f"可批准 **{len(summary['approvable_device_ids'])}** 台；"
        f"阻断/影响 **{len(summary['blocked_device_ids'])}** 台。",
        "",
        _table(
            [
                "设备ID",
                "型号",
                "管理批次",
                "适用范围",
                "目标批准属性",
                "TUF 角色",
                "结论",
                "计划有效期",
                "核对依据",
            ],
            rows,
        ),
        "",
    ]


def _render_approvable(report: PhaseReport) -> list[str]:
    plan = report.plan
    entries = plan.entries if plan is not None else []
    rows = [
        [
            str(index),
            entry.device_id,
            f"{_device_model_batch(report, entry.device_id)}",
            f"`{entry.target_path}`",
            entry.role,
            entry.approval_id,
            _short_hash(entry.target_sha256, 20),
        ]
        for index, entry in enumerate(entries, start=1)
    ]
    header = [
        "#",
        "设备ID",
        "型号/批次",
        "批准目标路径",
        "签名角色",
        "批准单号",
        "目标 sha256",
    ]
    title = (
        "## 5. 可批准设备清单（继续出计划）"
        if report.phase_key == "before_handover"
        else "## 5. 次日再确认通过的可批准设备清单"
    )
    lines = [title, ""]
    if rows:
        lines.append(
            "以下设备三项闸门全部通过，计划仅包含这些设备；"
            "缺少角色影响的设备不在本清单内。"
        )
        lines.append("")
        lines.append(_table(header, rows))
    else:
        lines.append("当前没有可批准设备。")
    lines.append("")
    return lines


def _device_model_batch(report: PhaseReport, device_id: str) -> str:
    for decision in report.decisions:
        if decision.device_id == device_id:
            return f"{decision.device.model}/{decision.device.batch}"
    return "—"


def _render_missing_role(report: PhaseReport) -> list[str]:
    missing_roles = [role for role in report.roles if not role.verified]
    lines = ["## 6. 缺少必要角色时的受影响设备", ""]
    if not missing_roles:
        lines.append("本次缓存的委派链完整，没有缺失的必要角色。")
        lines.append("")
        return lines
    for role in missing_roles:
        affected = report.summary["affected_by_missing_role"].get(role.name, [])
        lines.append(f"### 角色 `{role.name}`")
        lines.append("")
        lines.append(
            f"- 委派方：`{role.delegator}`；阈值：{role.threshold}；"
            f"keyid：`{_short_hash(role.keyids[0] if role.keyids else None, 64)}`"
        )
        lines.append(
            "- 委派路径：" + ", ".join(f"`{path}`" for path in role.paths)
        )
        cache_note = role.note or "角色元数据缺失"
        lines.append(f"- 缓存状态：`{cache_note}`")
        lines.append(
            f"- 明确受影响设备（**{len(affected)}** 台）："
            + ("、".join(f"`{device_id}`" for device_id in affected) or "无")
        )
        lines.append(
            "- 处理：这些设备的目标无法经 updater 目标查询验证，"
            "不得批准；其余已验角色覆盖的设备仍在第 5 节清单中继续出计划。"
        )
        lines.append("")
    return lines


def _render_blocked(report: PhaseReport) -> list[str]:
    blocked = [
        decision
        for decision in report.decisions
        if decision.status not in ("approvable", "blocked_missing_role")
    ]
    rows = [
        [
            decision.device_id,
            f"{decision.device.model}/{decision.device.batch}",
            STATUS_LABELS[decision.status],
            "；".join(decision.reasons),
        ]
        for decision in blocked
    ]
    lines = ["## 7. 其余阻塞设备", ""]
    if rows:
        lines.append(_table(["设备ID", "型号/批次", "结论", "原因"], rows))
    else:
        lines.append("无。")
    lines.append("")
    return lines


def _render_plan(report: PhaseReport) -> list[str]:
    plan = report.plan
    lines = ["## 8. 计划有效期与重放（期限不延长）", ""]
    if plan is None:
        lines.append("本报告未关联计划。")
        lines.append("")
        return lines
    ttl = plan.valid_until - plan.created_at
    lines.extend(
        [
            f"- 计划编号：`{plan.plan_id}`",
            f"- 创建时刻：`{_iso(plan.created_at)}`",
            f"- 固定截止时刻：`{_iso(plan.valid_until)}`（有效期 {ttl}）",
            f"- 计划条目数：{len(plan.entries)}（仅可批准设备）",
            "- 重放规则：任何重放都使用上述固定截止时刻重新判断，"
            "不会把 `valid_until` 向后刷新。",
            "",
        ]
    )
    if report.reconfirmation is not None:
        reconf = report.reconfirmation
        lines.append("**次日再确认结果**")
        lines.append("")
        lines.append(
            f"- 再确认时刻：`{_iso(reconf.confirmed_at)}`；"
            f"计划窗口：{'通过' if reconf.plan_window_accepted else '未通过'}"
        )
        lines.append(
            f"- 重新核对后确认设备（{len(reconf.confirmed_device_ids)} 台）："
            + "、".join(
                f"`{device_id}`" for device_id in reconf.confirmed_device_ids
            )
        )
        if reconf.entry_mismatches:
            lines.append(
                "- 计划条目不一致：" + "；".join(reconf.entry_mismatches)
            )
        else:
            lines.append("- 计划条目与再确认的目标/角色完全一致，无漂移。")
        lines.append("")
    if report.replays:
        rows = [
            [
                _iso(replay.replayed_at),
                "接受" if replay.accepted else "拒绝（过期）",
                str(replay.entry_count),
                f"截止仍为 `{_iso(replay.valid_until)}`",
                replay.reason,
            ]
            for replay in report.replays
        ]
        lines.append(
            _table(["重放时刻", "判定", "条目数", "原截止时刻", "说明"], rows)
        )
        lines.append("")
    return lines


def _render_queries(report: PhaseReport) -> list[str]:
    rows: list[list[str]] = []
    for query in report.queries:
        if query.returned:
            result = f"命中 TargetFile（approval={query.approval_status}）"
        elif query.error_type:
            result = f"{query.error_type}: {query.error_message}"
        else:
            result = query.error_message or "未命中"
        rows.append([f"`{query.path}`", "已执行", query.role or "—", result])
    return [
        "## 9. updater 目标查询记录（离线）",
        "",
        _table(["目标路径", "查询", "委派角色", "结果"], rows),
        "",
    ]


def _render_footer(report: PhaseReport) -> list[str]:
    return [
        "---",
        "",
        "生成方式：`python -m fleet_offline`；场景元数据由"
        "`fleet_offline.scenario` 用 `tuf.api.metadata` 签名生成并写入临时缓存，"
        "策划逻辑见 `fleet_offline.planner`。",
        "",
    ]
