"""Core logic for the local detect-secrets handoff preview.

The module is stdlib-only. It loads two (or more) placeholder baseline
packets in detect-secrets baseline shape (a normal baseline JSON document
plus an extra handoff block), merges overlapping findings using the same
identity notion as detect-secrets itself: (type, filename, hashed_secret),
resolves duplicate submissions and stale entry versions, and routes every
consolidated item to exactly one checklist:

* transfer_to_successor -- the successor may take the disposition over;
* wait_original_team -- access or approval stays with the original team.

Every value shipped in the demo fixtures is a synthetic placeholder.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any

PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_FIXTURES_DIR = PACKAGE_DIR / "fixtures"
DEFAULT_OUT_DIR = PACKAGE_DIR / "out"
DEFAULT_AS_OF = "2026-12-04"

#: Entry-record version currently understood by the handoff preview policy.
CURRENT_ENTRY_VERSION = 3

SUCCESSOR_TEAM = "team-successor-placeholder"
ORIGINAL_TEAM = "team-original-placeholder"

CLASS_MANUAL = "manual_annotation"
CLASS_SCAN = "scan_auto"
CLASS_APPROVED = "approved_exception"

ROUTE_TRANSFER = "transfer_to_successor"
ROUTE_WAIT_ORIGINAL = "wait_original_team"

#: Field separator for the canonical identity key (control char, safe in keys).
SEP = chr(31)

DUPLICATE_FLAG = "duplicate_merged"
CROSS_PACKET_FLAG = "cross_packet_duplicate"
DRIFT_FLAG = "line_drift"
STALE_FLAG = "stale_entry_version"
CONFLICT_FLAG = "annotation_conflict"
RAW_DUP_FLAG = "raw_duplicate_rows_collapsed"
BLOCKED_EXCEPTION_FLAG = "approved_exception_blocked"
DELEGATED_EXCEPTION_FLAG = "approved_exception_delegated"

CLASS_LABELS_ZH = {
    CLASS_MANUAL: "人工标注",
    CLASS_SCAN: "扫描自动状态",
    CLASS_APPROVED: "曾批准的例外",
}

DISPOSITION_LABELS_ZH = {
    "confirmed_false_positive": "人工确认误报",
    "placeholder_test_fixture": "占位测试夹具",
    "remediated_rotated": "已轮换/已修复留痕",
    "accepted_risk_exception": "批准风险例外",
    "confirmed_real_needs_rotation": "确认真实，待轮换",
    "suspected_real": "疑似真实，待复验",
    "needs_triage": "待分诊",
}

REASON_LABELS_ZH = {
    "permission_boundary": "权限边界：条目归属原团队，接手人无仓库/工单/审批访问权限",
    "approval_expired": "例外批准已过期，需原批准团队续批",
    "ownership_unresolved": "归属团队未确认，保守保留待协调",
}


def parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def parse_date(value: str | None) -> date | None:
    if not value:
        return None
    return date.fromisoformat(str(value)[:10])


def datetime_sort_key(value: str | None) -> float:
    parsed = parse_datetime(value)
    return parsed.timestamp() if parsed is not None else 0.0


def canonical_key(entry: dict[str, Any]) -> str:
    """Identity key aligned with PotentialSecret.fields_to_compare.

    Line numbers are deliberately excluded: detect-secrets treats line as a
    triage hint because lines shift after merges/rebase.
    """
    return SEP.join(
        [
            str(entry.get("type", "")),
            str(entry.get("filename", "")),
            str(entry.get("hashed_secret", "")),
        ]
    )


@dataclass
class SourceRef:
    key: str
    packet_id: str
    packet_file: str
    submitted_by: str | None
    submitted_at: str | None
    packet_entry_version: int | None
    line_number: int | None
    is_verified: bool
    raw_index: int


@dataclass
class AnnotationRecord:
    item_id: str
    annotation_id: str | None
    disposition: str
    reason_code: str | None
    reason_text: str | None
    annotator: str | None
    annotated_at: str | None
    annotation_version: int
    entry_version: int
    source_packet: str


@dataclass
class ApprovalRecord:
    approval_id: str
    approved_by: str | None
    approved_at: str | None
    expires_at: str | None
    scope: str | None
    delegated_teams: list[str]
    handoff_delegation: bool
    entry_version: int
    source_packet: str


@dataclass
class HandoffRecord:
    packet_id: str
    submitted_at: str | None
    item_id: str
    key: str
    entry_version: int
    owner_team: str | None
    delegated_teams: list[str]
    line_hint: int | None
    annotation: AnnotationRecord | None
    approval: ApprovalRecord | None


@dataclass
class Packet:
    path: Path
    data: dict[str, Any]
    packet_id: str
    submitted_by: str | None
    submitted_at: str | None
    entry_record_version: int | None
    sources: list[SourceRef] = field(default_factory=list)
    handoff_records: list[HandoffRecord] = field(default_factory=list)
    raw_rows_total: int = 0
    collapsed_raw_duplicates: int = 0
    collapsed_by_key: dict[str, int] = field(default_factory=dict)


def load_packet(path: str | Path) -> Packet:
    """Load one baseline packet: detect-secrets baseline plus handoff block."""
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    handoff = data.get("handoff") or {}

    packet = Packet(
        path=path,
        data=data,
        packet_id=str(handoff.get("packet_id") or path.stem),
        submitted_by=handoff.get("submitted_by"),
        submitted_at=handoff.get("submitted_at"),
        entry_record_version=handoff.get("entry_record_version"),
    )

    seen_fingerprints: set[str] = set()
    for _filename, rows in (data.get("results") or {}).items():
        for raw_index, entry in enumerate(rows or []):
            packet.raw_rows_total += 1
            fingerprint = json.dumps(entry, sort_keys=True, ensure_ascii=False)
            key = canonical_key(entry)
            if fingerprint in seen_fingerprints:
                packet.collapsed_raw_duplicates += 1
                packet.collapsed_by_key[key] = packet.collapsed_by_key.get(key, 0) + 1
                continue
            seen_fingerprints.add(fingerprint)
            line = entry.get("line_number")
            packet.sources.append(
                SourceRef(
                    key=key,
                    packet_id=packet.packet_id,
                    packet_file=path.name,
                    submitted_by=packet.submitted_by,
                    submitted_at=packet.submitted_at,
                    packet_entry_version=packet.entry_record_version,
                    line_number=int(line) if isinstance(line, int) else None,
                    is_verified=bool(entry.get("is_verified", False)),
                    raw_index=raw_index,
                )
            )

    for record_index, item in enumerate(handoff.get("items") or []):
        match = item.get("match") or {}
        key = canonical_key(match)
        fallback_item_id = f"ITEM-{record_index + 1:02d}"
        item_id = str(item.get("item_id") or fallback_item_id)
        record_entry_version = int(
            item.get("entry_version", packet.entry_record_version or 0)
        )

        annotation_data = item.get("annotation")
        annotation = None
        if annotation_data:
            annotation = AnnotationRecord(
                item_id=item_id,
                annotation_id=annotation_data.get("annotation_id"),
                disposition=str(annotation_data.get("disposition", "needs_triage")),
                reason_code=annotation_data.get("reason_code"),
                reason_text=annotation_data.get("reason_text"),
                annotator=annotation_data.get("annotator"),
                annotated_at=annotation_data.get("annotated_at"),
                annotation_version=int(annotation_data.get("annotation_version", 1)),
                entry_version=record_entry_version,
                source_packet=packet.packet_id,
            )

        approval_data = item.get("approval")
        approval = None
        if approval_data:
            approval = ApprovalRecord(
                approval_id=str(approval_data.get("approval_id", "APR-PLACEHOLDER-UNKNOWN")),
                approved_by=approval_data.get("approved_by"),
                approved_at=approval_data.get("approved_at"),
                expires_at=approval_data.get("expires_at"),
                scope=approval_data.get("scope"),
                delegated_teams=list(approval_data.get("delegated_teams") or []),
                handoff_delegation=bool(approval_data.get("handoff_delegation", False)),
                entry_version=int(
                    approval_data.get("approval_record_version", record_entry_version)
                ),
                source_packet=packet.packet_id,
            )

        packet.handoff_records.append(
            HandoffRecord(
                packet_id=packet.packet_id,
                submitted_at=packet.submitted_at,
                item_id=item_id,
                key=key,
                entry_version=record_entry_version,
                owner_team=item.get("owner_team"),
                delegated_teams=list(item.get("delegated_teams") or []),
                line_hint=item.get("line_number_hint"),
                annotation=annotation,
                approval=approval,
            )
        )

    return packet


def load_packets(fixtures_dir: str | Path = DEFAULT_FIXTURES_DIR) -> list[Packet]:
    directory = Path(fixtures_dir)
    paths = sorted(directory.glob("*.json"))
    if not paths:
        raise FileNotFoundError(f"no baseline JSON packets found in {directory}")
    return [load_packet(path) for path in paths]


@dataclass
class MergedItem:
    item_id: str
    key: str
    secret_type: str
    filename: str
    hashed_secret: str
    line_numbers: list[int]
    sources: list[SourceRef]
    annotations: list[AnnotationRecord]
    approvals: list[ApprovalRecord]
    effective_annotation: AnnotationRecord | None
    approval: ApprovalRecord | None
    owner_team: str | None
    delegated_teams: list[str]
    entry_version: int
    record_class: str
    route: str = ROUTE_TRANSFER
    block_reasons: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)
    conflict: bool = False
    conflicting_dispositions: list[str] = field(default_factory=list)
    line_drift: bool = False
    stale_version: bool = False
    duplicate_group: bool = False
    cross_packet_duplicate: bool = False
    collapsed_raw_duplicates: int = 0


def _annotation_rank(annotation: AnnotationRecord) -> tuple[int, float]:
    return annotation.annotation_version, datetime_sort_key(annotation.annotated_at)


def build_actions(item: MergedItem) -> list[str]:
    actions: list[str] = []
    if item.route == ROUTE_WAIT_ORIGINAL:
        if "permission_boundary" in item.block_reasons:
            owner = item.owner_team or ORIGINAL_TEAM
            actions.append(
                f"保留为原团队待办：由 {owner} 依据权限边界核对原始处置事由与证据，"
                "决定授权移交、补充委托或轮换占位凭据。"
            )
        if "approval_expired" in item.block_reasons and item.approval is not None:
            actions.append(
                f"例外 {item.approval.approval_id} 已于 {item.approval.expires_at} 到期，"
                "请原批准团队续批或轮换对应凭据。"
            )
        if "ownership_unresolved" in item.block_reasons:
            actions.append("先确认条目归属团队与访问范围，再决定移交路径。")
        if item.stale_version:
            actions.append(
                f"条目版本 v{item.entry_version} 落后于当前 v{CURRENT_ENTRY_VERSION}，"
                "原团队处理时需按合并后基线重新绑定身份。"
            )
        if item.conflict:
            actions.append("重复提交存在处置冲突，需原团队核对两份提交后裁决。")
        return actions

    if item.record_class == CLASS_MANUAL and item.effective_annotation is not None:
        annotation = item.effective_annotation
        disposition_zh = DISPOSITION_LABELS_ZH.get(
            annotation.disposition, annotation.disposition
        )
        reason_code = annotation.reason_code or "无处置事由码"
        actions.append(
            f"接手人签收人工处置结论「{disposition_zh}」"
            f"（事由码 {reason_code}，标注 {annotation.annotation_id or '无编号'}），"
            "按占位事由完成复核后归档。"
        )
    elif item.record_class == CLASS_SCAN:
        actions.append("接手人对扫描自动条目执行首次分诊，确认误报或真实风险并补录处置事由。")
    elif item.approval is not None:
        approval = item.approval
        actions.append(
            f"接手人按已明确委托的例外 {approval.approval_id} 继续监控"
            f"（有效期至 {approval.expires_at or '未注明'}），到期前发起续批。"
        )

    if item.stale_version:
        actions.append(
            f"先按当前条目版本 v{CURRENT_ENTRY_VERSION} 重新扫描，刷新行号/哈希绑定"
            f"（合并后有效版本仍为 v{item.entry_version}）。"
        )
    if item.conflict and item.effective_annotation is not None:
        actions.append(
            "合并后重复提交的处置不一致（"
            + " / ".join(item.conflicting_dispositions)
            + f"）：暂以最新标注 {item.effective_annotation.annotation_id or '无编号'}"
            + f"（annotation v{item.effective_annotation.annotation_version}）为暂定结论，"
            "需重新验证后定稿。"
        )
    if item.line_drift:
        actions.append(
            "重复提交间行号漂移（"
            + "、".join(str(line) for line in item.line_numbers)
            + "）；已按 detect-secrets 身份键（类型+文件+哈希）合并，复核以哈希为准。"
        )
    if item.cross_packet_duplicate:
        packet_count = len({source.packet_id for source in item.sources})
        actions.append(f"已合并 {packet_count} 份基线包中的重复提交，两张清单均不重复计数。")
    if item.collapsed_raw_duplicates:
        actions.append("已折叠基线结果中完全重复的行，避免重复处置。")
    return actions


def apply_routing(item: MergedItem, as_of: date) -> None:
    block_reasons: list[str] = []
    if item.owner_team == ORIGINAL_TEAM and SUCCESSOR_TEAM not in item.delegated_teams:
        block_reasons.append("permission_boundary")
    elif item.owner_team is None:
        block_reasons.append("ownership_unresolved")

    if item.approval is not None and item.approval.expires_at:
        expiry = parse_date(item.approval.expires_at)
        if expiry is not None and expiry < as_of:
            block_reasons.append("approval_expired")

    item.block_reasons = block_reasons
    item.route = ROUTE_WAIT_ORIGINAL if block_reasons else ROUTE_TRANSFER

    flags: list[str] = []
    if item.duplicate_group:
        flags.append(DUPLICATE_FLAG)
    if item.cross_packet_duplicate:
        flags.append(CROSS_PACKET_FLAG)
    if item.line_drift:
        flags.append(DRIFT_FLAG)
    if item.stale_version:
        flags.append(STALE_FLAG)
    if item.conflict:
        flags.append(CONFLICT_FLAG)
    if item.collapsed_raw_duplicates:
        flags.append(RAW_DUP_FLAG)
    if item.record_class == CLASS_APPROVED:
        if item.route == ROUTE_WAIT_ORIGINAL:
            flags.append(BLOCKED_EXCEPTION_FLAG)
        else:
            flags.append(DELEGATED_EXCEPTION_FLAG)
    item.flags = flags
    item.actions = build_actions(item)


def merge_packets(packets: list[Packet], as_of: date) -> list[MergedItem]:
    raw_index: dict[str, list[SourceRef]] = {}
    collapsed_by_key: dict[str, int] = {}
    for packet in packets:
        for source in packet.sources:
            raw_index.setdefault(source.key, []).append(source)
        for key, count in packet.collapsed_by_key.items():
            collapsed_by_key[key] = collapsed_by_key.get(key, 0) + count

    handoff_index: dict[str, list[HandoffRecord]] = {}
    for packet in packets:
        for record in packet.handoff_records:
            handoff_index.setdefault(record.key, []).append(record)

    items: list[MergedItem] = []
    for key in sorted(set(raw_index) | set(handoff_index)):
        identity_parts = key.split(SEP, 2)
        if len(identity_parts) == 3:
            secret_type, filename, hashed_secret = identity_parts
        else:
            secret_type, filename, hashed_secret = "unknown", key, ""

        sources = sorted(raw_index.get(key, []), key=lambda s: datetime_sort_key(s.submitted_at))
        records = sorted(
            handoff_index.get(key, []), key=lambda r: datetime_sort_key(r.submitted_at)
        )

        line_numbers: list[int] = []
        for source in sources:
            if source.line_number and source.line_number not in line_numbers:
                line_numbers.append(source.line_number)

        annotations = [record.annotation for record in records if record.annotation is not None]
        annotations.sort(key=_annotation_rank, reverse=True)
        effective_annotation = annotations[0] if annotations else None

        dispositions = sorted({annotation.disposition for annotation in annotations})
        conflict = len(dispositions) > 1

        approvals = [record.approval for record in records if record.approval is not None]
        approvals.sort(
            key=lambda approval: (
                datetime_sort_key(approval.approved_at),
                approval.approval_id,
            ),
            reverse=True,
        )
        approval = approvals[0] if approvals else None

        latest_record = records[-1] if records else None
        owner_team = latest_record.owner_team if latest_record is not None else None
        delegated_teams = sorted(
            {
                team
                for record in records
                for team in record.delegated_teams
            }
            | {team for approval_record in approvals for team in approval_record.delegated_teams}
        )
        if latest_record is not None:
            entry_version = latest_record.entry_version
        elif sources:
            entry_version = sources[-1].packet_entry_version or CURRENT_ENTRY_VERSION
        else:
            entry_version = CURRENT_ENTRY_VERSION

        if latest_record is not None:
            item_id = latest_record.item_id
        else:
            item_id = f"SCAN-{hashed_secret[:8].upper()}"

        packet_ids_from_sources = {source.packet_id for source in sources}
        packet_ids_from_records = {record.packet_id for record in records}
        cross_packet = len(packet_ids_from_sources | packet_ids_from_records) > 1
        collapsed_count = collapsed_by_key.get(key, 0)
        duplicate_group = cross_packet or len(records) > 1 or collapsed_count > 0
        line_drift = len(set(line_numbers)) > 1
        stale_version = entry_version < CURRENT_ENTRY_VERSION

        if approval is not None:
            record_class = CLASS_APPROVED
        elif effective_annotation is not None:
            record_class = CLASS_MANUAL
        else:
            record_class = CLASS_SCAN

        item = MergedItem(
            item_id=item_id,
            key=key,
            secret_type=secret_type,
            filename=filename,
            hashed_secret=hashed_secret,
            line_numbers=line_numbers,
            sources=sources,
            annotations=annotations,
            approvals=approvals,
            effective_annotation=effective_annotation,
            approval=approval,
            owner_team=owner_team,
            delegated_teams=delegated_teams,
            entry_version=entry_version,
            record_class=record_class,
            conflict=conflict,
            conflicting_dispositions=dispositions,
            line_drift=line_drift,
            stale_version=stale_version,
            duplicate_group=duplicate_group,
            cross_packet_duplicate=cross_packet,
            collapsed_raw_duplicates=collapsed_count,
        )
        apply_routing(item, as_of)
        items.append(item)

    items.sort(key=lambda merged: merged.item_id)
    return items


def build_merge_group(item: MergedItem) -> dict[str, Any]:
    annotation_submissions = [
        {
            "packet": annotation.source_packet,
            "annotation_id": annotation.annotation_id,
            "annotation_version": annotation.annotation_version,
            "entry_version": annotation.entry_version,
            "disposition": annotation.disposition,
            "annotated_at": annotation.annotated_at,
        }
        for annotation in item.annotations
    ]
    if item.conflict:
        resolution = "冲突保留：全部提交留痕，最新标注为暂定结论，标记冲突待复验裁决"
    elif item.collapsed_raw_duplicates and not item.cross_packet_duplicate:
        resolution = "包内完全重复行已折叠，按规范身份保留一条"
    elif len(annotation_submissions) > 1 and len(
        {entry["annotation_version"] for entry in annotation_submissions}
    ) > 1:
        resolution = "跨包重复提交：按最新 annotation_version/时间合并，旧版本留痕"
    elif len(annotation_submissions) > 1:
        resolution = "跨包重复提交内容一致：去重并保留最新提交"
    elif item.line_drift or len(item.sources) > 1:
        resolution = "扫描行按 detect-secrets 身份键合并，行号漂移仅作提示"
    else:
        resolution = "重复身份合并"

    return {
        "item_id": item.item_id,
        "filename": item.filename,
        "secret_type": item.secret_type,
        "hashed_secret": item.hashed_secret,
        "canonical_identity": {
            "type": item.secret_type,
            "filename": item.filename,
            "hashed_secret": item.hashed_secret,
        },
        "packets": sorted(
            {source.packet_id for source in item.sources}
            | {annotation.source_packet for annotation in item.annotations}
        ),
        "source_lines": item.line_numbers,
        "source_count": len(item.sources),
        "collapsed_raw_duplicate_rows": item.collapsed_raw_duplicates,
        "annotation_submissions": annotation_submissions,
        "winning_annotation_id": (
            item.effective_annotation.annotation_id
            if item.effective_annotation is not None
            else None
        ),
        "conflict": item.conflict,
        "conflicting_dispositions": item.conflicting_dispositions,
        "line_drift": item.line_drift,
        "resolution": resolution,
    }


@dataclass
class PreviewResult:
    as_of: str
    generated_at: str
    current_entry_version: int
    successor_team: str
    original_team: str
    fixtures_dir: str
    packets: list[dict[str, Any]]
    items: list[MergedItem]
    merge_groups: list[dict[str, Any]]
    stats: dict[str, Any]


def build_preview(
    fixtures_dir: str | Path = DEFAULT_FIXTURES_DIR,
    as_of: str = DEFAULT_AS_OF,
) -> PreviewResult:
    packets = load_packets(fixtures_dir)
    as_of_date = parse_date(as_of) or date.today()
    items = merge_packets(packets, as_of_date)
    merge_groups = [build_merge_group(item) for item in items if item.duplicate_group]

    transfer_ids = [item.item_id for item in items if item.route == ROUTE_TRANSFER]
    waiting_ids = [item.item_id for item in items if item.route == ROUTE_WAIT_ORIGINAL]
    class_counts: dict[str, int] = {}
    for item in items:
        class_counts[item.record_class] = class_counts.get(item.record_class, 0) + 1

    stats = {
        "packet_count": len(packets),
        "packet_ids": [packet.packet_id for packet in packets],
        "raw_result_rows": sum(packet.raw_rows_total for packet in packets),
        "collapsed_exact_duplicate_rows": sum(
            packet.collapsed_raw_duplicates for packet in packets
        ),
        "unique_findings": len(items),
        "cross_packet_duplicate_groups": sum(1 for item in items if item.cross_packet_duplicate),
        "merge_audit_groups": len(merge_groups),
        "stale_entry_items": [item.item_id for item in items if item.stale_version],
        "line_drift_items": [item.item_id for item in items if item.line_drift],
        "conflict_items": [item.item_id for item in items if item.conflict],
        "class_counts": class_counts,
        "approved_exception_blocked": [
            item.item_id
            for item in items
            if BLOCKED_EXCEPTION_FLAG in item.flags
        ],
        "transfer_count": len(transfer_ids),
        "wait_original_count": len(waiting_ids),
        "transfer_ids": transfer_ids,
        "wait_original_ids": waiting_ids,
    }

    return PreviewResult(
        as_of=as_of,
        generated_at=datetime.now().isoformat(timespec="seconds"),
        current_entry_version=CURRENT_ENTRY_VERSION,
        successor_team=SUCCESSOR_TEAM,
        original_team=ORIGINAL_TEAM,
        fixtures_dir=str(Path(fixtures_dir).resolve()),
        packets=[
            {
                "packet_id": packet.packet_id,
                "packet_file": packet.path.name,
                "submitted_by": packet.submitted_by,
                "submitted_at": packet.submitted_at,
                "entry_record_version": packet.entry_record_version,
                "raw_rows_total": packet.raw_rows_total,
                "collapsed_raw_duplicates": packet.collapsed_raw_duplicates,
                "handoff_record_count": len(packet.handoff_records),
            }
            for packet in packets
        ],
        items=items,
        merge_groups=merge_groups,
        stats=stats,
    )
