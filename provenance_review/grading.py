"""证据等级判定：把核验上下文归并为摘要级来源结论与缺口清单。

判定维度彼此独立：

* 发现点核验状态来自 detect-secrets 重扫 + 文件哈希比对（review.py 采集）；
* 多来源来自同一 (检测器类型, hashed_secret) 在 source / artifact 角色上的出现；
* 生成链闭合来自调用方构建清单的 BuildLink 及其输入节点的哈希留痕；
* 补录材料只能在材料哈希核验通过后，把链缺口佐证升级到 L2，不能伪造现场复验。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict
from typing import List
from typing import Optional

from .fingerprints import finding_id
from .fingerprints import gap_id
from .fingerprints import short_digest
from .models import GAP_CHAIN_INPUT_UNMAPPED
from .models import GAP_CHAIN_NODE_UNPINNED
from .models import GAP_DIGEST_MISMATCH
from .models import GAP_FINDING_NOT_REPRODUCED
from .models import GAP_LEAD_UNMATCHED
from .models import GAP_MISSING_MANIFEST_ENTRY
from .models import GAP_ARTIFACT_UNAVAILABLE
from .models import GAP_SOURCE_UNAVAILABLE
from .models import GRADE_L0
from .models import GRADE_L1
from .models import GRADE_L2
from .models import GRADE_L3
from .models import GRADE_L4
from .models import GRADE_LABELS
from .models import ROLE_ARTIFACT
from .models import ROLE_SOURCE
from .models import STATE_HASH_CHANGED
from .models import STATE_MISSING
from .models import STATE_NOT_REPRODUCED
from .models import STATE_RESCAN_CONFIRMED
from .models import CaseFinding
from .models import CaseRecord
from .models import Gap
from .models import Occurrence


@dataclass
class PathCheck:
    path: str
    exists: bool
    sha256: Optional[str]
    size: Optional[int]
    recorded_sha256: Optional[str]
    matches_recorded: Optional[bool]


@dataclass
class OccurrenceCheck:
    occurrence_id: str
    state: str
    detail: str
    rescan_matched: bool
    hash_matches_pin: Optional[bool]
    current_sha256: Optional[str]


@dataclass
class SupplementCheck:
    supplement_id: str
    state: str  # verified | digest_mismatch | missing | recorded_only
    material_present: bool
    digest_matches: Optional[bool]
    detail: str


@dataclass
class Evaluation:
    findings: List[CaseFinding]
    gaps: List[Gap]


def _role_cn(role: str) -> str:
    return {
        ROLE_SOURCE: "源文件",
        ROLE_ARTIFACT: "发布工件",
        "unknown": "角色未定",
    }.get(role, role)


def evaluate_case(
    case: CaseRecord,
    occurrence_checks: List[OccurrenceCheck],
    path_checks: List[PathCheck],
    supplement_checks: List[SupplementCheck],
) -> Evaluation:
    occ_check_by_id = {check.occurrence_id: check for check in occurrence_checks}
    path_check_by_path = {check.path: check for check in path_checks}
    sup_check_by_id = {check.supplement_id: check for check in supplement_checks}

    artifact_by_path = {link.path: link for link in case.links}

    # 按 (检测器类型, 密钥摘要) 聚合发现点，保持首次出现顺序。
    groups: List[tuple[str, str, List[Occurrence]]] = []
    group_index: Dict[tuple[str, str], int] = {}
    for occurrence in case.occurrences:
        key = (occurrence.detector_type, occurrence.hashed_secret)
        if key not in group_index:
            group_index[key] = len(groups)
            groups.append((occurrence.detector_type, occurrence.hashed_secret, []))
        groups[group_index[key]][2].append(occurrence)

    findings: List[CaseFinding] = []
    gaps: List[Gap] = []

    for detector_type, hashed_secret, group_occurrences in groups:
        fid = finding_id(detector_type, hashed_secret)
        group_gaps: List[Gap] = []
        reasons: List[str] = []
        gap_codes: List[str] = []

        def add_gap(code: str, message: str, paths: Optional[List[str]] = None) -> Gap:
            gap = Gap(
                gap_id=gap_id(code, fid, paths or []),
                code=code,
                message=message,
                finding_id=fid,
                paths=list(paths or []),
            )
            group_gaps.append(gap)
            gaps.append(gap)
            if code not in gap_codes:
                gap_codes.append(code)
            return gap

        paths = [occ.path for occ in group_occurrences]
        roles: List[str] = []
        for occ in group_occurrences:
            if occ.role not in roles:
                roles.append(occ.role)

        source_occs = [o for o in group_occurrences if o.role == ROLE_SOURCE]
        artifact_occs = [o for o in group_occurrences if o.role == ROLE_ARTIFACT]
        multi_source = bool(source_occs and artifact_occs)
        live_verified = any(
            occ_check_by_id.get(o.occurrence_id) is not None
            and occ_check_by_id[o.occurrence_id].state == STATE_RESCAN_CONFIRMED
            for o in group_occurrences
        )

        # --- 来源点逐项核验状态 ---
        location_desc: List[str] = []
        for occ in group_occurrences:
            check = occ_check_by_id.get(occ.occurrence_id)
            line = f":{occ.line_number}" if occ.line_number else ""
            location_desc.append(
                f"{occ.path}{line}（{_role_cn(occ.role)}）"
            )
            if check is None:
                continue
            if check.state == STATE_MISSING:
                code = (
                    GAP_SOURCE_UNAVAILABLE
                    if occ.role == ROLE_SOURCE
                    else GAP_ARTIFACT_UNAVAILABLE
                )
                add_gap(
                    code,
                    f"来源路径当前不可读：{occ.path}；案件仍保留建案时的发现对象与哈希留痕。",
                    [occ.path],
                )
                reasons.append(f"路径失效：{occ.path} 当前不可读（{check.detail}）")
            elif check.state == STATE_HASH_CHANGED:
                add_gap(
                    GAP_DIGEST_MISMATCH,
                    f"文件当前 SHA-256 与留痕不一致：{occ.path}",
                    [occ.path],
                )
                reasons.append(f"哈希变化：{occ.path}")
            elif check.state == STATE_NOT_REPRODUCED:
                add_gap(
                    GAP_FINDING_NOT_REPRODUCED,
                    f"detect-secrets 重扫未复现该摘要：{occ.path}",
                    [occ.path],
                )
                reasons.append(f"摘要未复现：{occ.path}")
            elif check.state == STATE_RESCAN_CONFIRMED:
                reasons.append(
                    f"现场复验一致：{occ.path}{line} 经 detect-secrets 重新扫描复现 "
                    f"{detector_type} 摘要，文件哈希与留痕匹配。"
                )

        reasons.insert(
            0,
            f"同一摘要 {detector_type} / {short_digest(hashed_secret, 16)} "
            f"共 {len(group_occurrences)} 处发现：" + "、".join(location_desc) + "。",
        )
        if multi_source:
            reasons.append(
                "同摘要多来源：该摘要同时存在于源文件与发布工件，"
                "可用于判定证据跨越构建链传播。"
            )

        # --- 构建链闭合检查（按工件条目） ---
        chain_closed = True
        chain_fully_live = True
        seen_links: set[str] = set()
        for occ in artifact_occs:
            link = artifact_by_path.get(occ.path)
            if link is None:
                chain_closed = False
                chain_fully_live = False
                add_gap(
                    GAP_MISSING_MANIFEST_ENTRY,
                    f"工件侧发现路径 {occ.path} 未出现在调用方构建清单中，"
                    "无法指认其构建来源。",
                    [occ.path],
                )
                continue
            if link.artifact_id in seen_links:
                continue
            seen_links.add(link.artifact_id)

            input_desc = "、".join(i.path for i in link.inputs) or "（无登记输入）"
            reasons.append(
                f"构建清单 {link.artifact_id} 声明工件 {link.path}"
                f"（{link.kind}/{link.build_step}）由输入 {input_desc} 生成。"
            )

            node_paths = [link.path] + [item.path for item in link.inputs]
            if not link.inputs:
                chain_closed = False
                chain_fully_live = False
                add_gap(
                    GAP_CHAIN_INPUT_UNMAPPED,
                    f"清单条目 {link.artifact_id}（{link.path}）未登记构建输入，"
                    "生成链缺少源端起点。",
                    node_paths,
                )
            for node_path in node_paths:
                node_check = path_check_by_path.get(node_path)
                pinned = node_path in case.pins
                manifest_digest = _manifest_digest_for(case, node_path)
                if not pinned and not manifest_digest:
                    chain_closed = False
                    chain_fully_live = False
                    add_gap(
                        GAP_CHAIN_NODE_UNPINNED,
                        f"构建链节点 {node_path} 缺少 SHA-256 留痕，无法人工核对。",
                        [node_path],
                    )
                if node_check is None or not node_check.exists:
                    chain_fully_live = False
                elif node_check.matches_recorded is False:
                    chain_fully_live = False
                    add_gap(
                        GAP_DIGEST_MISMATCH,
                        f"构建链节点哈希与留痕不符：{node_path}",
                        [node_path],
                    )

        # --- 历史线索挂接（含路径迁移说明） ---
        lead_ids: List[str] = []
        for lead in case.leads:
            matches_summary = (
                lead.detector_type == detector_type
                and lead.hashed_secret == hashed_secret
            )
            matches_path = (
                lead.original_path in paths or lead.current_path in paths
            )
            if matches_summary or matches_path:
                lead_ids.append(lead.lead_id)
                migration = ""
                if lead.original_path and lead.current_path:
                    migration = (
                        f"线索路径迁移：原记录 {lead.original_path} → "
                        f"当前 {lead.current_path}（生成目录）。"
                    )
                reasons.append(
                    f"历史线索 {lead.lead_id} 已挂接：{lead.summary} {migration}"
                )

        # --- 补录材料核验与缺口修复 ---
        group_gap_ids = {gap.gap_id for gap in group_gaps}
        repair_supplement_ids: List[str] = []
        for supplement in case.supplements:
            targets_finding = (
                supplement.target_type == "finding" and supplement.target_id == fid
            )
            targets_gap = (
                supplement.target_type == "gap"
                and supplement.target_id in group_gap_ids
            )
            targets_chain = (
                supplement.target_type == "chain"
                and supplement.target_id in seen_links
            )
            if not (targets_finding or targets_gap or targets_chain):
                continue
            check = sup_check_by_id.get(supplement.supplement_id)
            if supplement.attests_chain and check is not None and check.state == "verified":
                repair_supplement_ids.append(supplement.supplement_id)
                reasons.append(
                    f"补录材料 {supplement.supplement_id}《{supplement.title}》"
                    f"哈希核验通过（{short_digest(supplement.sha256, 12)}），"
                    "对生成链缺口提供可追溯佐证；最终归属仍需审查组人工确认。"
                )
                for gap in group_gaps:
                    if gap.code in (
                        GAP_CHAIN_INPUT_UNMAPPED,
                        GAP_MISSING_MANIFEST_ENTRY,
                        GAP_CHAIN_NODE_UNPINNED,
                    ):
                        gap.status = "supplemented"
                        if supplement.supplement_id not in gap.supplement_ids:
                            gap.supplement_ids.append(supplement.supplement_id)
            else:
                reasons.append(
                    f"补录材料 {supplement.supplement_id}《{supplement.title}》已登记，"
                    f"但核验状态为 {check.state if check else '未核验'}，暂不能修复链缺口。"
                )

        # --- 等级判定（从强到弱的确定性规则） ---
        if multi_source and chain_closed and chain_fully_live and live_verified:
            grade = GRADE_L4
        elif multi_source and chain_closed and live_verified:
            grade = GRADE_L3
        elif chain_closed:
            grade = GRADE_L2
        elif repair_supplement_ids:
            grade = GRADE_L2
        else:
            grade = GRADE_L1

        finding_grade_label = GRADE_LABELS[grade]
        if grade == GRADE_L4:
            reasons.append("等级判定：多来源 + 构建链闭合 + 全部节点重审复验一致，定为 L4。")
        elif grade == GRADE_L3:
            reasons.append(
                "等级判定：同摘要多来源且清单链留痕完整，至少一个节点现场复验；"
                "部分节点当前不可读（如源路径失效），定为 L3。"
            )
        elif grade == GRADE_L2:
            if repair_supplement_ids and not chain_closed:
                reasons.append(
                    "等级判定：原生成链存在缺口，但经哈希核验的补录材料可佐证链路，定为 L2。"
                )
                finding_grade_label = "L2 补录佐证·链路可溯"
            else:
                reasons.append("等级判定：清单与哈希留痕可指认生成关系，定为 L2。")
        else:
            reasons.append(
                "等级判定：存在 detect-secrets 发现，但生成链关系缺失或断裂，定为 L1；"
                "可补录可追溯材料后重新审查。"
            )

        findings.append(
            CaseFinding(
                finding_id=fid,
                detector_type=detector_type,
                hashed_secret=hashed_secret,
                occurrence_ids=[o.occurrence_id for o in group_occurrences],
                paths=paths,
                roles=roles,
                multi_source=multi_source,
                grade=grade,
                grade_label=finding_grade_label,
                reasons=reasons,
                gap_codes=gap_codes,
                gap_ids=[g.gap_id for g in group_gaps],
                lead_ids=lead_ids,
                supplement_ids=repair_supplement_ids,
                live_verified=live_verified,
            )
        )

    # --- 未匹配到任何发现的历史线索 → L0 ---
    matched_lead_ids = {
        lead_id
        for finding in findings
        for lead_id in finding.lead_ids
    }
    for lead in case.leads:
        if lead.lead_id in matched_lead_ids:
            continue
        fid = "LEAD-" + lead.lead_id
        gap = Gap(
            gap_id=gap_id(GAP_LEAD_UNMATCHED, fid, [
                p for p in (lead.original_path, lead.current_path) if p
            ]),
            code=GAP_LEAD_UNMATCHED,
            message=(
                f"历史线索 {lead.lead_id} 未匹配到任何 baseline 发现对象或清单路径，"
                "无法判定证据来自源文件还是发布工件。"
            ),
            finding_id=fid,
            paths=[p for p in (lead.original_path, lead.current_path) if p],
        )
        gaps.append(gap)
        findings.append(
            CaseFinding(
                finding_id=fid,
                detector_type=lead.detector_type or "未知类型",
                hashed_secret=lead.hashed_secret or "",
                occurrence_ids=[],
                paths=[p for p in (lead.original_path, lead.current_path) if p],
                roles=[],
                multi_source=False,
                grade=GRADE_L0,
                grade_label=GRADE_LABELS[GRADE_L0],
                reasons=[
                    f"历史线索：{lead.summary}",
                    f"交接路径 original={lead.original_path} current={lead.current_path}；"
                    "在已导入的 baseline 与构建清单中均无对应证据。",
                    "等级判定：仅文字线索，定为 L0；补录 baseline/清单/材料后可重新建案审查。",
                ],
                gap_codes=[GAP_LEAD_UNMATCHED],
                gap_ids=[gap.gap_id],
                lead_ids=[lead.lead_id],
            )
        )

    # 按等级从高到低、再按 finding_id 排序，便于报告阅读。
    grade_rank = {grade: index for index, grade in enumerate(
        ["L4", "L3", "L2", "L1", "L0"]
    )}
    findings.sort(key=lambda item: (grade_rank[item.grade], item.finding_id))
    gaps.sort(key=lambda item: (item.code, item.gap_id))
    return Evaluation(findings=findings, gaps=gaps)


def _manifest_digest_for(case: CaseRecord, path: str) -> Optional[str]:
    for link in case.links:
        if link.path == path and link.sha256:
            return link.sha256
        for item in link.inputs:
            if item.path == path and item.sha256:
                return item.sha256
    return None
