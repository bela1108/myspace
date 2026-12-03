"""Render the handoff preview report and the two acceptance checklists.

All Markdown is generated locally from the merged PreviewResult. The module
writes one human-readable preview, one Markdown + one JSON checklist per
routing bucket, plus a merge-audit JSON and the full machine result.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .pipeline import (
    BLOCKED_EXCEPTION_FLAG,
    CLASS_LABELS_ZH,
    CONFLICT_FLAG,
    CROSS_PACKET_FLAG,
    DELEGATED_EXCEPTION_FLAG,
    DISPOSITION_LABELS_ZH,
    DRIFT_FLAG,
    DUPLICATE_FLAG,
    RAW_DUP_FLAG,
    REASON_LABELS_ZH,
    ROUTE_TRANSFER,
    ROUTE_WAIT_ORIGINAL,
    STALE_FLAG,
    MergedItem,
    PreviewResult,
)

# Backtick/newline are built from code points so this source stays portable
# across patch transport layers.
BT = chr(96)
NL = chr(10)

FLAG_LABELS_ZH = {
    DUPLICATE_FLAG: "合并重复",
    CROSS_PACKET_FLAG: "跨包重复提交",
    DRIFT_FLAG: "行号漂移",
    STALE_FLAG: "版本落后",
    CONFLICT_FLAG: "标注冲突",
    RAW_DUP_FLAG: "包内重复行折叠",
    BLOCKED_EXCEPTION_FLAG: "批准例外当前不可移交",
    DELEGATED_EXCEPTION_FLAG: "批准例外已委托接手",
}


def code(value: Any) -> str:
    return f"{BT}{value}{BT}"


def line_label(item: MergedItem) -> str:
    if not item.line_numbers:
        return "行号未知"
    if item.line_drift:
        return "行 " + "→".join(str(number) for number in item.line_numbers) + "（漂移）"
    return f"行 {item.line_numbers[-1]}"


def flag_labels(item: MergedItem) -> str:
    return " ".join(code(FLAG_LABELS_ZH.get(flag, flag)) for flag in item.flags)


def detail_lines(item: MergedItem) -> list[str]:
    lines = [
        f"  - 位置：{code(item.filename)}，{line_label(item)}；检测类型：{item.secret_type}",
        f"  - 占位哈希：{code(item.hashed_secret)}；有效条目版本：v{item.entry_version}",
        f"  - 归属团队：{item.owner_team or '未确认'}；已委托团队："
        + (", ".join(item.delegated_teams) if item.delegated_teams else "无"),
    ]

    if item.effective_annotation is not None:
        annotation = item.effective_annotation
        disposition_zh = DISPOSITION_LABELS_ZH.get(
            annotation.disposition, annotation.disposition
        )
        lines.append(
            f"  - 人工处置：{disposition_zh}（{annotation.disposition}，"
            f"事由码 {annotation.reason_code or '无'}，标注版本 v{annotation.annotation_version}）"
        )
        if annotation.reason_text:
            lines.append(f"  - 处置事由（占位）：{annotation.reason_text}")
        lines.append(
            f"  - 标注人：{annotation.annotator or '占位标注人'}；"
            f"标注时间：{annotation.annotated_at or '未注明'}"
        )
    elif item.record_class == "scan_auto":
        lines.append("  - 扫描状态：基线自动记录（is_verified=false），尚无人工处置事由。")

    if item.approval is not None:
        approval = item.approval
        lines.append(
            f"  - 例外审批：{approval.approval_id}，批准人 {approval.approved_by or '占位审批人'}，"
            f"有效期至 {approval.expires_at or '未注明'}，范围 {approval.scope or '未注明'}，"
            f"移交委托={'是' if approval.handoff_delegation else '否'}"
        )

    if item.block_reasons:
        reasons = "；".join(REASON_LABELS_ZH.get(reason, reason) for reason in item.block_reasons)
        lines.append(f"  - 阻断原因：{reasons}")

    if item.flags:
        lines.append(f"  - 标记：{flag_labels(item)}")

    for action in item.actions:
        lines.append(f"  - 交接动作：{action}")
    return lines


def checklist_blocks(result: PreviewResult, route: str) -> list[str]:
    items = [item for item in result.items if item.route == route]
    blocks: list[str] = []
    for item in items:
        blocks.append(
            f"- [ ] **{item.item_id}** — {code(item.filename)} {line_label(item)} · "
            f"{item.secret_type} · {CLASS_LABELS_ZH[item.record_class]}"
        )
        blocks.extend(detail_lines(item))
        blocks.append("")
    return blocks


def render_checklist_md(result: PreviewResult, route: str) -> str:
    if route == ROUTE_TRANSFER:
        title = "移交清单一：可移给接手人（占位演示）"
        team = result.successor_team
        note = (
            "以下条目具备移交条件：人工处置事由或扫描状态可由接手团队签收；"
            "重复提交已合并，版本落后、标注冲突与行号漂移均在动作项中显式提示。"
        )
    else:
        title = "移交清单二：等待原团队（占位演示）"
        team = result.original_team
        note = (
            "以下条目因权限边界、审批过期或归属未确认，接手人无法独立处置，"
            "保留为原团队待办；合并与版本问题同样在动作项中说明。"
        )
    count = sum(1 for item in result.items if item.route == route)
    header = [
        f"# {title}",
        "",
        f"- 预览基准日：{code(result.as_of)}",
        f"- 责任团队：{code(team)}",
        f"- 条目数：{count}",
        "- 全部路径、哈希、人员、工单、审批号均为占位值，不含真实密钥。",
        "",
        f"> {note}",
        "",
        "## 验收勾选",
        "",
    ]
    return NL.join(header + checklist_blocks(result, route)).rstrip() + NL


def _merge_summary(group: dict[str, Any]) -> str:
    submissions = group.get("annotation_submissions") or []
    if not submissions:
        return "无人工标注（扫描行合并）"
    parts = []
    for submission in submissions:
        packet_short = str(submission["packet"]).replace("PKT-PLACEHOLDER-", "")
        parts.append(
            f"{packet_short}: ann v{submission['annotation_version']} / {submission['disposition']}"
        )
    return "；".join(parts)


def render_preview_md(result: PreviewResult) -> str:
    stats = result.stats
    transfer_items = [item for item in result.items if item.route == ROUTE_TRANSFER]
    waiting_items = [item for item in result.items if item.route == ROUTE_WAIT_ORIGINAL]
    class_counts = stats["class_counts"]

    lines: list[str] = [
        "# detect-secrets 基线本地移交预览（占位演示）",
        "",
        "> 本地生成的休假交接预览：合并两份半重叠 detect-secrets 基线包，",
        "> 区分人工标注、扫描自动状态与曾批准但当前不可移交的例外，",
        "> 处理合并后重复提交与条目版本落后，输出两张验收清单。",
        "> 所有团队、人员、路径、哈希、工单与审批号均为占位值。",
        "",
        "## 1. 交接参数",
        "",
        f"- 预览基准日 as-of：{code(result.as_of)}",
        f"- 当前条目记录版本：v{result.current_entry_version}（有效版本低于它即标记版本落后）",
        f"- 接手团队：{code(result.successor_team)}",
        f"- 权限原团队：{code(result.original_team)}",
        "- 输入基线包：",
    ]
    for packet in result.packets:
        lines.append(
            f"  - {code(packet['packet_id'])}（{packet['packet_file']}）："
            f"提交人 {packet['submitted_by']}，提交时间 {packet['submitted_at']}，"
            f"基线记录版本 v{packet['entry_record_version']}，"
            f"结果行 {packet['raw_rows_total']}，折叠重复行 "
            f"{packet['collapsed_raw_duplicates']}，交接记录 {packet['handoff_record_count']} 条"
        )

    lines.extend(
        [
            "",
            "## 2. 总览",
            "",
            "| 指标 | 数值 |",
            "| --- | ---: |",
            f"| 输入基线包 | {stats['packet_count']} |",
            f"| 基线结果行（含包内完全重复行） | {stats['raw_result_rows']} |",
            f"| 折叠的包内完全重复行 | {stats['collapsed_exact_duplicate_rows']} |",
            f"| 合并后唯一条目（身份键：类型+文件+哈希） | {stats['unique_findings']} |",
            f"| 跨包重复提交组 | {stats['cross_packet_duplicate_groups']} |",
            f"| 合并审计条目（含包内重复） | {stats['merge_audit_groups']} |",
            f"| 版本落后条目（合并后有效版本 < v{result.current_entry_version}） | "
            f"{len(stats['stale_entry_items'])}（{', '.join(stats['stale_entry_items'])}） |",
            f"| 行号漂移条目 | {len(stats['line_drift_items'])}（{', '.join(stats['line_drift_items'])}） |",
            f"| 标注冲突条目 | {len(stats['conflict_items'])}（{', '.join(stats['conflict_items'])}） |",
            f"| 人工标注类 | {class_counts.get('manual_annotation', 0)} |",
            f"| 扫描自动状态类 | {class_counts.get('scan_auto', 0)} |",
            f"| 曾批准的例外类 | {class_counts.get('approved_exception', 0)}"
            f"（其中当前不可移交：{', '.join(stats['approved_exception_blocked'])}） |",
            f"| 清单一：可移给接手人 | {stats['transfer_count']} |",
            f"| 清单二：等待原团队 | {stats['wait_original_count']} |",
            "",
            "## 3. 分类与路由口径",
            "",
            "- 人工标注：交接侧附带人工处置事由（误报、测试夹具、已轮换、真实待轮换、冲突重判）；"
            "同一身份有多条标注时，以 annotation_version 与标注时间最新者为有效结论，旧版留痕。",
            "- 扫描自动状态：基线中仅有扫描结果且 is_verified=false、无人工事由；"
            "原样保留扫描状态，由对应责任团队首次分诊。",
            "- 曾被批准但当前不能移交的例外：带审批记录的风险例外，"
            "若归属/权限在原团队且未委托接手人、审批已过期或归属未确认，则进入清单二；"
            "审批有效且明确委托接手团队的例外（演示 ITEM-07）随清单一移交。",
            "- 身份合并沿用 detect-secrets 的 PotentialSecret 口径 (type, filename, hashed_secret)，"
            "不含行号；合并后行号不一致记为行号漂移，只作复核提示。",
            "- 路由规则：存在 permission_boundary、approval_expired、ownership_unresolved "
            "任一阻断原因即进入清单二；其余进入清单一，陈旧版本/冲突/重复以标记和动作保留。",
            "",
            "## 4. 合并审计：重复提交与版本裁决",
            "",
            "| 条目 | 位置 | 来源包 | 标注版本裁决 | 冲突 | 合并处理 |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for group in result.merge_groups:
        location = f"{group['filename']}:{('/'.join(str(n) for n in group['source_lines'])) or '?'}"
        packets = ", ".join(group["packets"])
        conflict = "是：" + " / ".join(group["conflicting_dispositions"]) if group["conflict"] else "否"
        lines.append(
            f"| {group['item_id']} | {location} | {packets} | {_merge_summary(group)} "
            f"| {conflict} | {group['resolution']} |"
        )

    stale_items = [item for item in result.items if item.stale_version]
    drift_items = [item for item in result.items if item.line_drift]
    lines.extend(
        [
            "",
            "## 5. 版本落后与行号漂移",
            "",
            "| 条目 | 位置 | 有效版本 | 类别 | 处置 |",
            "| --- | --- | ---: | --- | --- |",
        ]
    )
    for item in stale_items:
        lines.append(
            f"| {item.item_id} | {item.filename} {line_label(item)} | v{item.entry_version} "
            f"→ v{result.current_entry_version} | {CLASS_LABELS_ZH[item.record_class]} "
            f"| 已标记「{FLAG_LABELS_ZH[STALE_FLAG]}」（{STALE_FLAG}），"
            "要求按当前基线重新绑定后再签收/回传 |"
        )
    if not stale_items:
        lines.append("| （无） | | | | |")
    lines.append("")
    lines.append("行号漂移（身份不变、行号变化）：")
    for item in drift_items:
        lines.append(
            f"- {item.item_id}：{code(item.filename)} {line_label(item)}；"
            f"合并后按哈希身份视为同一条目。"
        )
    if not drift_items:
        lines.append("- （无）")

    lines.extend(
        [
            "",
            f"## 6. 清单一：可移给接手人（{len(transfer_items)} 项）",
            "",
            "机器可读文件："
            + code("checklist_transfer_to_successor.json")
            + "；勾选版："
            + code("checklist_transfer_to_successor.md"),
            "",
        ]
    )
    lines.extend(checklist_blocks(result, ROUTE_TRANSFER))

    lines.extend(
        [
            f"## 7. 清单二：等待原团队（{len(waiting_items)} 项）",
            "",
            "机器可读文件："
            + code("checklist_wait_original_team.json")
            + "；勾选版："
            + code("checklist_wait_original_team.md"),
            "",
        ]
    )
    lines.extend(checklist_blocks(result, ROUTE_WAIT_ORIGINAL))

    lines.extend(
        [
            "## 8. 复现与验收",
            "",
            "- 重新生成预览：python3 -m handoff_preview build",
            "- 运行两张清单的验收断言：python3 -m handoff_preview accept",
            "- 运行单元测试：python3 -m unittest discover -s handoff_preview/tests -v",
            "- 完整机器结果：" + code("handoff_preview/out/handoff_preview_result.json"),
            "- 合并审计：" + code("handoff_preview/out/merge_audit.json"),
            "",
        ]
    )
    return NL.join(lines).rstrip() + NL


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + NL,
        encoding="utf-8",
    )


def write_outputs(result: PreviewResult, out_dir: str | Path) -> dict[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written: dict[str, str] = {}

    result_path = out / "handoff_preview_result.json"
    _write_json(result_path, asdict(result))
    written["result_json"] = str(result_path)

    checklist_specs = [
        (ROUTE_TRANSFER, "transfer_to_successor", result.successor_team),
        (ROUTE_WAIT_ORIGINAL, "wait_original_team", result.original_team),
    ]
    for route, checklist_id, team in checklist_specs:
        items = [asdict(item) for item in result.items if item.route == route]
        json_path = out / f"checklist_{checklist_id}.json"
        _write_json(
            json_path,
            {
                "checklist_id": checklist_id,
                "as_of": result.as_of,
                "responsible_team": team,
                "count": len(items),
                "items": items,
            },
        )
        written[f"{checklist_id}_json"] = str(json_path)

        md_path = out / f"checklist_{checklist_id}.md"
        md_path.write_text(render_checklist_md(result, route), encoding="utf-8")
        written[f"{checklist_id}_md"] = str(md_path)

    audit_path = out / "merge_audit.json"
    _write_json(
        audit_path,
        {
            "as_of": result.as_of,
            "current_entry_version": result.current_entry_version,
            "stats": result.stats,
            "packets": result.packets,
            "merge_groups": result.merge_groups,
        },
    )
    written["merge_audit_json"] = str(audit_path)

    preview_path = out / "handoff_preview.md"
    preview_path.write_text(render_preview_md(result), encoding="utf-8")
    written["preview_md"] = str(preview_path)

    return written
