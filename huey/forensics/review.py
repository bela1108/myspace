"""Review report, stable findings and incremental supplementation.

A ReviewReport is the deterministic result of analysing an EvidenceBundle.
Findings carry stable ids derived from their subject (task instance, result
key, worker/item pair or relation), so a second evidence batch can update
the same conclusion in place and produce a ReviewDelta describing exactly
what changed.

ReviewSession owns the merged bundle and the current report and supports
JSON state save/load for resumable, local updates.
"""

from __future__ import annotations

import dataclasses
import json
import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from huey.forensics.evidence import (
    load_paths_into_bundle,
    normalize,
)
from huey.forensics.model import (
    EvidenceBundle,
    SCHEMA_VERSION,
    ATTR_DEQUEUED_ONLY,
    ATTR_PROVEN,
    ATTR_SAME_NAME_UNRELATED,
    F_AMBIGUOUS,
    F_PENDING,
    F_PROVEN,
    ST_AWAITING_RETRY,
    ST_CANCELED,
    ST_COMPLETED,
    ST_EXECUTION_PENDING,
    ST_EXPIRED,
    ST_FAILED,
    ST_REVOKED,
)
from huey.forensics.timeline import analyze


REVIEW_RULES: list[dict[str, str]] = [
    {
        "code": "R1_EVIDENCE_FIRST",
        "text": "每条结论都回指证据片段（fid 与 源文件:行/记录 定位）；没有证据支持的环节只列为缺口或候选。",
    },
    {
        "code": "R2_PLANNED_NOT_COMPLETION",
        "text": "调度列表条目与 eta/planned_at/scheduled_at 只是计划时间；完成时间只能来自 complete/executed 实测信号或带可信时间戳的完成记录。",
    },
    {
        "code": "R3_CANDIDATES_PER_KEY",
        "text": "同一个结果键允许并存多个候选值；在被独立证据（如完成日志中的摘要）印证前，不静默选定任一候选。",
    },
    {
        "code": "R4_PENDING_DISCIPLINE",
        "text": "只看到出队与重排、缺少执行/完成证据的任务维持 execution_pending，不得据出队推断其已执行或已处理保密件。",
    },
    {
        "code": "R5_IDENTITY_STRICT",
        "text": "任务实例身份以 task_id 为准；任务名相同不等于同一实例，记录不得按名称跨实例合并。",
    },
    {
        "code": "R6_ATTRIBUTION",
        "text": "认定某 worker 处理过保密件，需要 worker 身份与具体任务实例及保密件引用通过显式键连接；补来的无关 worker 同名任务记录只能判定 same_name_unrelated。",
    },
    {
        "code": "R7_INCREMENTAL",
        "text": "补证按批次并入只增不改的证据集；结论以稳定 id 局部更新，保留修订历史，并输出新增/变更/消解的 delta。",
    },
]


STATUS_LABELS_ZH = {
    ST_COMPLETED: "已完成（有完成证据）",
    ST_REVOKED: "已撤消",
    ST_CANCELED: "已取消",
    ST_EXPIRED: "已过期",
    ST_FAILED: "失败且无后续重试",
    ST_AWAITING_RETRY: "等待重试/重新排队",
    ST_EXECUTION_PENDING: "执行未决（证据不足）",
}


@dataclass
class Finding:
    id: str
    kind: str
    subject: str
    title: str
    statement: str
    status: str
    evidence_refs: list[str]
    detail: dict[str, Any] = field(default_factory=dict)
    first_seen_batch: Optional[str] = None
    last_updated_batch: Optional[str] = None
    history: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "subject": self.subject,
            "title": self.title,
            "statement": self.statement,
            "status": self.status,
            "evidence_refs": list(self.evidence_refs),
            "detail": self.detail,
            "first_seen_batch": self.first_seen_batch,
            "last_updated_batch": self.last_updated_batch,
            "history": list(self.history),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(
            id=data["id"],
            kind=data["kind"],
            subject=data["subject"],
            title=data.get("title", ""),
            statement=data.get("statement", ""),
            status=data.get("status", F_PENDING),
            evidence_refs=list(data.get("evidence_refs", [])),
            detail=data.get("detail", {}),
            first_seen_batch=data.get("first_seen_batch"),
            last_updated_batch=data.get("last_updated_batch"),
            history=list(data.get("history", [])),
        )


@dataclass
class ReviewReport:
    case_id: str
    generated_at: str
    bundle_summary: dict[str, Any]
    evidence_index: dict[str, dict[str, Any]]
    cases: list[dict[str, Any]]
    result_keys: list[dict[str, Any]]
    links: list[dict[str, Any]]
    attributions: list[dict[str, Any]]
    same_name_groups: list[dict[str, Any]]
    possible_chains: list[dict[str, Any]]
    gaps: list[dict[str, Any]]
    issues: list[str]
    findings: list[Finding]
    rules: list[dict[str, str]]
    citation_check: dict[str, Any]
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "case_id": self.case_id,
            "generated_at": self.generated_at,
            "bundle_summary": self.bundle_summary,
            "evidence_index": self.evidence_index,
            "cases": self.cases,
            "result_keys": self.result_keys,
            "links": self.links,
            "attributions": self.attributions,
            "same_name_groups": self.same_name_groups,
            "possible_chains": self.possible_chains,
            "gaps": self.gaps,
            "issues": self.issues,
            "findings": [f.to_dict() for f in self.findings],
            "rules": self.rules,
            "citation_check": self.citation_check,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ReviewReport":
        return cls(
            case_id=data.get("case_id", "case"),
            generated_at=data.get("generated_at", ""),
            bundle_summary=data.get("bundle_summary", {}),
            evidence_index=data.get("evidence_index", {}),
            cases=data.get("cases", []),
            result_keys=data.get("result_keys", []),
            links=data.get("links", []),
            attributions=data.get("attributions", []),
            same_name_groups=data.get("same_name_groups", []),
            possible_chains=data.get("possible_chains", []),
            gaps=data.get("gaps", []),
            issues=data.get("issues", []),
            findings=[Finding.from_dict(item) for item in data.get("findings", [])],
            rules=data.get("rules", list(REVIEW_RULES)),
            citation_check=data.get(
                "citation_check", {"valid": True, "unknown_refs": []}
            ),
            schema_version=data.get("schema_version", SCHEMA_VERSION),
        )

    def finding(self, finding_id: str) -> Optional[Finding]:
        return next((f for f in self.findings if f.id == finding_id), None)


@dataclass
class ReviewDelta:
    batch_id: str
    added_fragment_ids: list[str]
    touched_subjects: list[str]
    new_findings: list[str]
    updated_findings: list[dict[str, Any]]
    resolved_findings: list[str]
    unchanged_findings: int
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat()


def _batch_for_refs(
    bundle: EvidenceBundle, refs: list[str]
) -> tuple[Optional[str], Optional[str]]:
    ranks: list[tuple[int, str]] = []
    for fid in refs:
        fragment = bundle.get(fid)
        if fragment is not None:
            ranks.append((bundle.batch_rank(fragment.batch_id), fragment.batch_id))
    if not ranks:
        return None, None
    ranks.sort()
    return ranks[0][1], ranks[-1][1]


def _task_statement(case: dict[str, Any]) -> tuple[str, str]:
    name = case.get("task_name") or case["case_id"]
    status = case["status"]
    if status == ST_COMPLETED:
        at = case.get("completed_at")
        return (
            "任务 %s（%s）" % (case["task_id"], name),
            "任务 %s（%s）有完成证据，完成时间为 %s；该时间来自完成实测记录，"
            "不是调度计划时间。" % (case["task_id"], name, at or "未知"),
        )
    if status == ST_REVOKED:
        return (
            "任务 %s（%s）已撤消" % (case["task_id"], name),
            "任务 %s（%s）观察到撤消生效信号（revoked），其后无执行。"
            % (case["task_id"], name),
        )
    if status == ST_FAILED:
        return (
            "任务 %s（%s）最终失败" % (case["task_id"], name),
            "任务 %s（%s）以失败终态结束且之后没有重试/重排证据，原因码 %s。"
            % (case["task_id"], name, case.get("status_reason")),
        )
    if status == ST_AWAITING_RETRY:
        return (
            "任务 %s（%s）等待重试" % (case["task_id"], name),
            "任务 %s（%s）出现 retrying 并已转入调度/重新排队，尚未观察到下一次终态，"
            "原因码 %s。" % (case["task_id"], name, case.get("status_reason")),
        )
    reason = case.get("status_reason")
    return (
        "任务 %s（%s）执行未决" % (case["task_id"] or case["case_id"], name),
        "现有证据只支持执行未决：%s。不得把出队或计划时间当作完成。" % reason,
    )


def build_review(
    bundle: EvidenceBundle, case_id: str = "huey-timeline-review"
) -> ReviewReport:
    analysis = analyze(bundle)

    evidence_index: dict[str, dict[str, Any]] = {}
    for fragment in bundle.fragments:
        evidence_index[fragment.fid] = {
            "fid": fragment.fid,
            "cite": fragment.cite,
            "source_id": fragment.source_id,
            "source_kind": fragment.source_kind,
            "batch_id": fragment.batch_id,
            "seq": fragment.seq,
            "digest": fragment.digest,
            "path": fragment.path,
        }

    findings: list[Finding] = []

    # 1) One stable lifecycle finding per task case.
    for case_id_key in analysis.case_order:
        case = analysis.cases[case_id_key]
        title, statement = _task_statement(case)
        basis_refs = [fid for node in case["nodes"] for fid in node["fids"]]
        if not basis_refs:
            basis_refs = list(case["evidence_refs"])
        status_map = {
            ST_COMPLETED: F_PROVEN,
            ST_REVOKED: F_PROVEN,
            ST_CANCELED: F_PROVEN,
            ST_EXPIRED: F_PROVEN,
            ST_FAILED: F_PROVEN,
            ST_AWAITING_RETRY: F_PENDING,
            ST_EXECUTION_PENDING: F_PENDING,
        }
        first_batch, last_batch = _batch_for_refs(bundle, basis_refs)
        findings.append(
            Finding(
                id="TS:" + case_id_key,
                kind="task_status",
                subject=case_id_key,
                title=title,
                statement=statement,
                status=status_map.get(case["status"], F_PENDING),
                evidence_refs=list(dict.fromkeys(basis_refs)),
                detail={
                    "task_id": case["task_id"],
                    "task_name": case["task_name"],
                    "status": case["status"],
                    "status_reason": case["status_reason"],
                    "completed_at": case["completed_at"],
                    "planned_times": case["planned_times"],
                    "attempts": case["attempts"],
                    "item_refs": case["item_refs"],
                    "worker_keys": case["worker_keys"],
                    "result_keys": case["result_keys"],
                    "node_count": len(case["nodes"]),
                    "all_evidence_refs": case["evidence_refs"],
                },
                first_seen_batch=first_batch,
                last_updated_batch=last_batch,
            )
        )

    # 2) Result-key candidate findings.
    for key, key_info in sorted(analysis.result_keys.items()):
        candidate_refs = [c["fid"] for c in key_info["candidates"]]
        corroborated = key_info["corroborated_candidate_fids"]
        link_refs = [
            ref
            for link in analysis.links
            if link.type == "result_corroboration" and link.target == key
            for ref in link.evidence_refs
        ]
        refs = list(dict.fromkeys(candidate_refs + link_refs))
        if corroborated:
            status = F_PROVEN
            statement = (
                "结果键 %s 有 %d 个候选；其中 %s 与完成/日志中的摘要相互印证，"
                "可作为当前可证候选，其余候选仍保留。"
                % (key, len(key_info["candidates"]), ", ".join(corroborated))
            )
        elif key_info["ambiguous"]:
            status = F_AMBIGUOUS
            statement = (
                "结果键 %s 存在 %d 个不同候选（来源批次/摘要不同）；"
                "在独立证据印证前不得唯一选定，全部候选已保留。"
                % (key, len(key_info["candidates"]))
            )
        else:
            status = F_PROVEN
            statement = "结果键 %s 有 1 个结果候选（%s）。" % (
                key,
                key_info["candidates"][0]["outcome_hint"] or "unknown",
            )
        first_batch, last_batch = _batch_for_refs(bundle, refs)
        findings.append(
            Finding(
                id="RK:" + key,
                kind="result_key",
                subject=key,
                title="结果键候选: %s" % key,
                statement=statement,
                status=status,
                evidence_refs=refs,
                detail={
                    "key": key,
                    "case_id": key_info["case_id"],
                    "task_id_hint": key_info["task_id_hint"],
                    "candidate_count": len(key_info["candidates"]),
                    "ambiguous": key_info["ambiguous"],
                    "corroborated_candidate_fids": corroborated,
                    "candidates": key_info["candidates"],
                },
                first_seen_batch=first_batch,
                last_updated_batch=last_batch,
            )
        )

    # 3) Relation findings: chains and revocations.
    for link in analysis.links:
        if link.type == "chain":
            findings.append(
                Finding(
                    id="CH:%s->%s" % (link.subject, link.target),
                    kind="chain_link",
                    subject="%s->%s" % (link.subject, link.target),
                    title="链式调用: %s -> %s" % (link.subject, link.target),
                    statement=(
                        "子任务 %s 的记录携带显式关联键（parent/chain），"
                        "可证其由父任务 %s 的链式调用入队。"
                        % (link.target, link.subject)
                    ),
                    status=F_PROVEN,
                    evidence_refs=list(link.evidence_refs),
                    detail=link.to_dict(),
                )
            )
        elif link.type == "revocation":
            if link.proven:
                findings.append(
                    Finding(
                        id="RV:" + link.subject,
                        kind="revocation",
                        subject=link.subject,
                        title="撤消已生效: %s" % link.subject,
                        statement=(
                            "撤消控制记录 %s 与 revoked 信号 %s 按任务实例/"
                            "revoke 键连接，撤消可证。" % (link.subject, link.target)
                        ),
                        status=F_PROVEN,
                        evidence_refs=list(link.evidence_refs),
                        detail=link.to_dict(),
                    )
                )
            else:
                findings.append(
                    Finding(
                        id="RV:" + link.subject,
                        kind="revocation",
                        subject=link.subject,
                        title="撤消请求待印证: %s" % link.subject,
                        statement=(
                            "观察到撤消请求 %s，但缺少对应的 revoked 信号或执行侧记录，"
                            "撤消是否生效未决。" % link.subject
                        ),
                        status=F_PENDING,
                        evidence_refs=list(link.evidence_refs),
                        detail=link.to_dict(),
                    )
                )

    # 4) Proximity-only chain candidates stay explicit, unproven findings.
    for candidate in analysis.possible_chains:
        refs = list(dict.fromkeys(candidate["evidence_refs"]))
        findings.append(
            Finding(
                id="PC:%s->%s" % (candidate["parent_case"], candidate["child_case"]),
                kind="possible_chain",
                subject="%s->%s" % (candidate["parent_case"], candidate["child_case"]),
                title="邻近但无关联键: %s -> %s"
                % (candidate["parent_case"], candidate["child_case"]),
                statement=(
                    "两任务时间相邻（间隔 %.0f 秒），但没有显式 parent/chain 关联；"
                    "只能列为候选链式关系，不能作为可证连接。"
                    % candidate["gap_seconds"]
                ),
                status=F_PENDING,
                evidence_refs=refs,
                detail=candidate,
            )
        )

    # 5) Worker x item attribution findings.
    for attribution in analysis.attributions:
        worker = attribution.get("worker") or {}
        worker_display = worker.get("display") or attribution["worker_key"]
        item = attribution["item"]
        finding_id = "AT:%s::%s" % (attribution["worker_key"], item)
        verdict = attribution["verdict"]
        comparison = attribution.get("comparison") or {}
        if verdict == ATTR_PROVEN:
            status = F_PROVEN
            statement = (
                "Worker %s 的记录与任务实例 %s 及保密件 %s 通过显式 task_id/"
                "item 引用连接，且出现执行/完成证据，可认定该 worker 处理过保密件 %s。"
                % (worker_display, attribution["case_id"], item, item)
            )
        elif verdict == ATTR_DEQUEUED_ONLY:
            status = F_PENDING
            statement = (
                "Worker %s 仅在任务实例 %s（保密件 %s）上留下出队类证据，"
                "缺少执行/完成片段；只能认定其取走任务，不能认定处理过保密件 %s。"
                % (worker_display, attribution["case_id"], item, item)
            )
        elif verdict == ATTR_SAME_NAME_UNRELATED:
            status = F_PENDING
            other_items = (
                ", ".join(comparison.get("other_item_refs") or []) or "无保密件引用"
            )
            statement = (
                "补来的 Worker %s 记录虽与任务名 %s 相同，但属于另一任务实例 %s"
                "（关联件：%s），与本案实例 %s（保密件 %s）不是同一任务；"
                "同名记录不能证明该 worker 处理过保密件 %s。"
                % (
                    worker_display,
                    attribution.get("task_name"),
                    comparison.get("other_task_id"),
                    other_items,
                    comparison.get("incident_task_id"),
                    item,
                    item,
                )
            )
        else:
            status = F_PENDING
            statement = "Worker %s 与保密件 %s 的处理关系缺少可证连接。" % (
                worker_display,
                item,
            )
        findings.append(
            Finding(
                id=finding_id,
                kind="attribution",
                subject="%s::%s" % (attribution["worker_key"], item),
                title="Worker 归属: %s / %s" % (worker_display, item),
                statement=statement,
                status=status,
                evidence_refs=list(dict.fromkeys(attribution["evidence_refs"])),
                detail=attribution,
            )
        )

    # 6) Open evidence-gap findings (closed gaps stay in report.gaps).
    for gap in analysis.gaps:
        if gap["status"] != "open":
            continue
        worker = gap.get("worker") or {}
        findings.append(
            Finding(
                id="GAP:" + gap["worker_key"],
                kind="evidence_gap",
                subject=gap["worker_key"],
                title="缺少 worker 日志: %s"
                % (worker.get("display") or gap["worker_key"]),
                statement=(
                    "Worker %s 有出队/执行类信号但批次内没有其 worker 日志片段，"
                    "执行细节与归属无法进一步核对；相关任务维持相应未决状态。"
                    % (worker.get("display") or gap["worker_key"])
                ),
                status=F_PENDING,
                evidence_refs=list(gap["evidence_refs"]),
                detail=gap,
            )
        )

    # 7) Analytical issues (dangling correlations etc.).
    for index, issue in enumerate(analysis.issues):
        issue_hash = hashlib.sha1(issue.encode("utf-8")).hexdigest()[:8]
        findings.append(
            Finding(
                id="IS:%03d-%s" % (index, issue_hash),
                kind="evidence_issue",
                subject=issue[:80],
                title="证据一致性问题",
                statement=issue,
                status=F_PENDING,
                evidence_refs=[],
                detail={"issue": issue},
            )
        )

    kind_order = {
        "task_status": 0,
        "result_key": 1,
        "chain_link": 2,
        "revocation": 3,
        "possible_chain": 4,
        "attribution": 5,
        "evidence_gap": 6,
        "evidence_issue": 7,
    }
    for finding in findings:
        if finding.first_seen_batch is None:
            first_batch, last_batch = _batch_for_refs(bundle, finding.evidence_refs)
            finding.first_seen_batch = first_batch
            finding.last_updated_batch = last_batch
    findings.sort(key=lambda f: (kind_order.get(f.kind, 9), f.id))

    used_refs = {ref for finding in findings for ref in finding.evidence_refs}
    unknown_refs = sorted(ref for ref in used_refs if ref not in evidence_index)
    citation_check = {
        "valid": not unknown_refs,
        "unknown_refs": unknown_refs,
        "cited_fragment_count": len(used_refs),
    }

    return ReviewReport(
        case_id=case_id,
        generated_at=_now_iso(),
        bundle_summary=bundle.summary(),
        evidence_index=evidence_index,
        cases=[analysis.cases[key] for key in analysis.case_order],
        result_keys=list(analysis.result_keys.values()),
        links=[link.to_dict() for link in analysis.links],
        attributions=analysis.attributions,
        same_name_groups=analysis.same_name_groups,
        possible_chains=analysis.possible_chains,
        gaps=analysis.gaps,
        issues=analysis.issues,
        findings=findings,
        rules=list(REVIEW_RULES),
        citation_check=citation_check,
    )


def diff_reports(
    old: Optional[ReviewReport],
    new: ReviewReport,
    batch_id: str,
    added_fragment_ids: list[str],
    touched_subjects: list[str],
) -> ReviewDelta:
    old_findings = {f.id: f for f in (old.findings if old else [])}
    new_findings = {f.id: f for f in new.findings}
    new_ids = [f.id for f in new.findings]

    new_ids_list = [fid for fid in new_ids if fid not in old_findings]
    resolved = [fid for fid in old_findings if fid not in new_findings]
    updated: list[dict[str, Any]] = []
    updated_ids: set[str] = set()
    for fid in new_ids:
        old_finding = old_findings.get(fid)
        new_finding = new_findings[fid]
        if old_finding is None:
            continue
        refs_before = set(old_finding.evidence_refs)
        refs_after = set(new_finding.evidence_refs)
        if (
            old_finding.status != new_finding.status
            or refs_before != refs_after
            or old_finding.statement != new_finding.statement
        ):
            updated_ids.add(fid)
            updated.append(
                {
                    "id": fid,
                    "kind": new_finding.kind,
                    "subject": new_finding.subject,
                    "before_status": old_finding.status,
                    "after_status": new_finding.status,
                    "added_refs": sorted(refs_after - refs_before),
                    "removed_refs": sorted(refs_before - refs_after),
                    "status_changed": old_finding.status != new_finding.status,
                }
            )
    unchanged = sum(
        1 for fid in new_ids if fid in old_findings and fid not in updated_ids
    )

    parts = [
        "批次 %s 新增片段 %d 条；新结论 %d；更新结论 %d；消解结论 %d；未变结论 %d。"
        % (
            batch_id,
            len(added_fragment_ids),
            len(new_ids_list),
            len(updated),
            len(resolved),
            unchanged,
        )
    ]
    if updated:
        parts.append("更新: " + ", ".join(item["id"] for item in updated))
    if resolved:
        parts.append("消解: " + ", ".join(resolved))
    return ReviewDelta(
        batch_id=batch_id,
        added_fragment_ids=list(added_fragment_ids),
        touched_subjects=touched_subjects,
        new_findings=new_ids_list,
        updated_findings=updated,
        resolved_findings=resolved,
        unchanged_findings=unchanged,
        summary=" ".join(parts),
    )


class ReviewSession:
    """Stateful review that supports repeated supplemental batches."""

    def __init__(
        self,
        bundle: Optional[EvidenceBundle] = None,
        report: Optional[ReviewReport] = None,
        case_id: str = "huey-timeline-review",
    ) -> None:
        self.bundle = bundle or EvidenceBundle()
        self.report = report
        self.case_id = case_id

    @classmethod
    def start(
        cls,
        paths: list[Any],
        batch_id: str = "batch-1",
        label: str = "",
        received_at: Optional[str] = None,
        case_id: str = "huey-timeline-review",
    ) -> "ReviewSession":
        bundle = EvidenceBundle()
        load_paths_into_bundle(
            bundle, list(paths), batch_id=batch_id, label=label, received_at=received_at
        )
        report = build_review(bundle, case_id=case_id)
        return cls(bundle, report, case_id)

    def ingest_paths(
        self,
        paths: list[Any],
        batch_id: str,
        label: str = "",
        received_at: Optional[str] = None,
    ) -> ReviewDelta:
        added = load_paths_into_bundle(
            self.bundle,
            list(paths),
            batch_id=batch_id,
            label=label,
            received_at=received_at,
        )
        return self._apply_batch(batch_id, [fragment.fid for fragment in added])

    def ingest_records(
        self,
        records: list[dict[str, Any]],
        source_id: str,
        source_kind: str,
        batch_id: str,
    ) -> ReviewDelta:
        from huey.forensics.evidence import add_records

        added = add_records(self.bundle, records, source_id, source_kind, batch_id)
        return self._apply_batch(batch_id, [fragment.fid for fragment in added])

    def _touched_subjects(self, added_fids: list[str]) -> list[str]:
        subjects: set[str] = set()
        for fid in added_fids:
            fragment = self.bundle.get(fid)
            if fragment is None:
                continue
            obs = normalize(fragment)
            if obs.task_id:
                subjects.add("task:" + obs.task_id)
            if obs.result_key:
                subjects.add("result_key:" + obs.result_key)
            if obs.worker_key():
                subjects.add("worker:" + obs.worker_key())
            for item in obs.item_refs:
                subjects.add("item:" + item)
            if obs.chain_id:
                subjects.add("chain:" + obs.chain_id)
        return sorted(subjects)

    def _apply_batch(self, batch_id: str, added_fids: list[str]) -> ReviewDelta:
        old_report = self.report
        new_report = build_review(self.bundle, case_id=self.case_id)
        touched = self._touched_subjects(added_fids)
        delta = diff_reports(old_report, new_report, batch_id, added_fids, touched)
        self._merge_history(old_report, new_report, batch_id, delta)
        self.report = new_report
        return delta

    @staticmethod
    def _merge_history(
        old: Optional[ReviewReport],
        new: ReviewReport,
        batch_id: str,
        delta: ReviewDelta,
    ) -> None:
        old_by_id = {f.id: f for f in (old.findings if old else [])}
        updated_ids = {item["id"] for item in delta.updated_findings}
        for finding in new.findings:
            previous = old_by_id.get(finding.id)
            if previous is None:
                finding.history.append(
                    {
                        "batch_id": batch_id,
                        "changed_at": _now_iso(),
                        "event": "created",
                        "status": finding.status,
                    }
                )
                finding.first_seen_batch = batch_id
                finding.last_updated_batch = batch_id
                continue
            finding.history = list(previous.history)
            finding.first_seen_batch = (
                previous.first_seen_batch or finding.first_seen_batch
            )
            if finding.id in updated_ids:
                change = next(
                    item for item in delta.updated_findings if item["id"] == finding.id
                )
                finding.history.append(
                    {
                        "batch_id": batch_id,
                        "changed_at": _now_iso(),
                        "event": "updated",
                        "from_status": change["before_status"],
                        "to_status": change["after_status"],
                        "added_refs": change["added_refs"],
                        "removed_refs": change["removed_refs"],
                    }
                )
                finding.last_updated_batch = batch_id
            else:
                finding.last_updated_batch = (
                    previous.last_updated_batch or finding.last_updated_batch
                )

    def state_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "case_id": self.case_id,
            "bundle": self.bundle.to_dict(),
            "report": self.report.to_dict() if self.report else None,
        }

    def save_state(self, path: Any) -> None:
        Path(path).write_text(
            json.dumps(self.state_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    @classmethod
    def from_state(cls, data: dict[str, Any]) -> "ReviewSession":
        bundle = EvidenceBundle.from_dict(data.get("bundle", {}))
        report_data = data.get("report")
        report = ReviewReport.from_dict(report_data) if report_data else None
        return cls(bundle, report, case_id=data.get("case_id", "huey-timeline-review"))

    @classmethod
    def load_state(cls, path: Any) -> "ReviewSession":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_state(data)


def run_review(
    paths: list[Any], case_id: str = "huey-timeline-review", batch_id: str = "batch-1"
) -> ReviewReport:
    session = ReviewSession.start(paths, batch_id=batch_id, case_id=case_id)
    assert session.report is not None
    return session.report
