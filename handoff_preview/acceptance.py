"""Acceptance checks for the two demo checklists.

The demo scenario is designed so the two half-overlapping baseline packets
produce an exact, reviewable roster. verify_demo raises AssertionError with
all mismatches collected; the CLI and the unit tests call it.
"""

from __future__ import annotations

from .pipeline import (
    BLOCKED_EXCEPTION_FLAG,
    CONFLICT_FLAG,
    DRIFT_FLAG,
    STALE_FLAG,
    PreviewResult,
    ROUTE_TRANSFER,
    ROUTE_WAIT_ORIGINAL,
)

EXPECTED_TRANSFER_IDS = [
    "ITEM-01",  # overlap duplicate, newest annotation v3 wins, line drift resolved
    "ITEM-02",  # manual annotation, successor-owned
    "ITEM-03",  # manual annotation in post-merge packet
    "ITEM-04",  # overlap identical resubmission, rotated disposition
    "ITEM-05",  # scan-auto, successor-owned, exact raw duplicate row collapsed
    "ITEM-06",  # scan-auto but stale entry version -> transfer with rebase action
    "ITEM-07",  # approved exception, valid and explicitly delegated to successor
    "ITEM-12",  # overlap conflicting annotations -> newest tentative, conflict flag
]

EXPECTED_WAIT_IDS = [
    "ITEM-08",  # manual reason but permission boundary with original team
    "ITEM-09",  # approved exception blocked by permission + stale version
    "ITEM-10",  # approved exception expired + original-team permission
    "ITEM-11",  # scan-auto in original-owned path with line drift
]


def verify_demo(result: PreviewResult) -> dict[str, object]:
    errors: list[str] = []
    by_id = {item.item_id: item for item in result.items}

    expected_all = EXPECTED_TRANSFER_IDS + EXPECTED_WAIT_IDS
    if sorted(by_id) != sorted(expected_all):
        errors.append(
            f"条目集合不符：实际 {sorted(by_id)}，期望 {sorted(expected_all)}"
        )

    transfer = [item.item_id for item in result.items if item.route == ROUTE_TRANSFER]
    waiting = [item.item_id for item in result.items if item.route == ROUTE_WAIT_ORIGINAL]
    if transfer != EXPECTED_TRANSFER_IDS:
        errors.append(f"移交清单顺序/成员不符：{transfer} != {EXPECTED_TRANSFER_IDS}")
    if waiting != EXPECTED_WAIT_IDS:
        errors.append(f"原团队待办清单顺序/成员不符：{waiting} != {EXPECTED_WAIT_IDS}")

    stats = result.stats
    if stats["unique_findings"] != 12:
        errors.append(f"唯一条目数应为 12，实际 {stats['unique_findings']}")
    if stats["raw_result_rows"] != 17:
        errors.append(f"基线原始结果行应为 17（含 1 行包内重复），实际 {stats['raw_result_rows']}")
    if stats["collapsed_exact_duplicate_rows"] != 1:
        errors.append("应折叠 1 行包内完全重复行")
    cross_packet_group_ids = sorted(
        group["item_id"]
        for group in result.merge_groups
        if len(group["packets"]) > 1
    )
    if cross_packet_group_ids != ["ITEM-01", "ITEM-04", "ITEM-11", "ITEM-12"]:
        errors.append("跨包重复组应为 ITEM-01/04/11/12")
    if stats["stale_entry_items"] != ["ITEM-06", "ITEM-09"]:
        errors.append(f"版本落后条目应为 ITEM-06/09，实际 {stats['stale_entry_items']}")
    if stats["line_drift_items"] != ["ITEM-01", "ITEM-11"]:
        errors.append(f"行号漂移条目应为 ITEM-01/11，实际 {stats['line_drift_items']}")
    if stats["conflict_items"] != ["ITEM-12"]:
        errors.append(f"冲突条目应为 ITEM-12，实际 {stats['conflict_items']}")
    if stats["class_counts"].get("manual_annotation") != 6:
        errors.append("人工标注类应为 6 条")
    if stats["class_counts"].get("scan_auto") != 3:
        errors.append("扫描自动状态类应为 3 条")
    if stats["class_counts"].get("approved_exception") != 3:
        errors.append("批准例外类应为 3 条")
    if stats["approved_exception_blocked"] != ["ITEM-09", "ITEM-10"]:
        errors.append(
            "当前不可移交的批准例外应为 ITEM-09/10，"
            f"实际 {stats['approved_exception_blocked']}"
        )

    def require(item_id: str, predicate, description: str) -> None:
        item = by_id.get(item_id)
        if item is None:
            return
        if not predicate(item):
            errors.append(f"{item_id} 未满足：{description}")

    require("ITEM-01", lambda i: i.route == ROUTE_TRANSFER and i.entry_version == 3
            and i.effective_annotation is not None
            and i.effective_annotation.annotation_id == "ANN-PLACEHOLDER-01-B"
            and DRIFT_FLAG in i.flags and "cross_packet_duplicate" in i.flags,
            "ITEM-01 应合并重复、采用 B 包 v3 标注、记录行号漂移并进入移交清单")
    require("ITEM-05", lambda i: i.route == ROUTE_TRANSFER and i.record_class == "scan_auto"
            and i.collapsed_raw_duplicates == 1 and "raw_duplicate_rows_collapsed" in i.flags,
            "ITEM-05 应折叠包内重复行并以扫描状态移交")
    require("ITEM-06", lambda i: i.route == ROUTE_TRANSFER and STALE_FLAG in i.flags
            and i.entry_version == 2,
            "ITEM-06 版本落后但归属接手团队，应带重新绑定动作进入移交清单")
    require("ITEM-07", lambda i: i.route == ROUTE_TRANSFER and i.record_class == "approved_exception"
            and BLOCKED_EXCEPTION_FLAG not in i.flags and i.approval is not None
            and i.approval.approval_id == "APR-PLACEHOLDER-DELEG-07",
            "ITEM-07 应是有效且已委托的批准例外，可移交")
    require("ITEM-08", lambda i: i.route == ROUTE_WAIT_ORIGINAL
            and "permission_boundary" in i.block_reasons
            and i.record_class == "manual_annotation",
            "ITEM-08 有人工事由但权限在原团队，应进入原团队待办")
    require("ITEM-09", lambda i: i.route == ROUTE_WAIT_ORIGINAL
            and "permission_boundary" in i.block_reasons and STALE_FLAG in i.flags
            and BLOCKED_EXCEPTION_FLAG in i.flags,
            "ITEM-09 应同时命中权限边界、版本落后与例外阻断")
    require("ITEM-10", lambda i: i.route == ROUTE_WAIT_ORIGINAL
            and "approval_expired" in i.block_reasons
            and "permission_boundary" in i.block_reasons
            and i.approval is not None and i.approval.approval_id == "APR-PLACEHOLDER-EXPIRED-10",
            "ITEM-10 应因审批过期且归属原团队进入待办")
    require("ITEM-11", lambda i: i.route == ROUTE_WAIT_ORIGINAL
            and "permission_boundary" in i.block_reasons and DRIFT_FLAG in i.flags
            and i.record_class == "scan_auto",
            "ITEM-11 应为原团队路径下的扫描自动条目，带漂移并等待原团队")
    require("ITEM-12", lambda i: i.route == ROUTE_TRANSFER and i.conflict
            and CONFLICT_FLAG in i.flags
            and i.effective_annotation is not None
            and i.effective_annotation.disposition == "suspected_real",
            "ITEM-12 应保留冲突、以最新 suspected_real 为暂定结论并随移交清单复核")

    if errors:
        raise AssertionError("验收失败：" + "；".join(errors))

    return {
        "transfer_count": len(transfer),
        "wait_original_count": len(waiting),
        "unique_findings": stats["unique_findings"],
        "duplicate_groups": stats["cross_packet_duplicate_groups"],
        "stale_items": stats["stale_entry_items"],
        "conflict_items": stats["conflict_items"],
    }
