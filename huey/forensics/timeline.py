"""Timeline reconstruction and fact linking.

This module is the reasoning core.  It consumes normalized observations and
produces, for every task instance, an ordered timeline with an evidence-backed
state.  Relations (retries, requeues, revocations, chains) are only asserted
when an explicit correlation key or a direct event sequence supports them;
time proximity alone is reported as an unproven candidate.

Discipline rules enforced here:

* a scheduled/eta time is a planned time and is never used as completion;
* a result-store key may have several candidates; none is silently chosen;
* dequeue/requeue without execution evidence leaves the case execution pending;
* a shared task name does not identify a task instance or attribute work to
  a worker.
"""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path
from typing import Any, Optional

from huey.forensics.evidence import Observation, normalize_all
from huey.forensics.model import (
    ATTR_DEQUEUED_ONLY,
    ATTR_PROVEN,
    ATTR_SAME_NAME_UNRELATED,
    EvidenceBundle,
    WorkerIdentity,
    SRC_RESULTS,
    P_CANCELED,
    P_COMPLETE,
    P_DEQUEUED,
    P_ENQUEUED,
    P_ERROR,
    P_EXECUTING,
    P_EXPIRED,
    P_INTERRUPTED,
    P_LOCKED,
    P_RATE_LIMITED,
    P_REQUEUED,
    P_RETRYING,
    P_REVOKED,
    P_REVOKE_REQUEST,
    P_SCHEDULED,
    P_TIMEOUT,
    parse_timestamp,
    REASON_DEQUEUE_ONLY,
    REASON_DEQUEUE_REQUEUE_ONLY,
    REASON_EXPLICIT_CORRELATION,
    REASON_EXECUTING_NO_TERMINAL,
    REASON_MISSING_WORKER_LOG,
    REASON_PROXIMITY_ONLY,
    REASON_RESULT_ONLY,
    REASON_SAME_NAME_DIFFERENT_INSTANCE,
    ST_AWAITING_RETRY,
    ST_CANCELED,
    ST_COMPLETED,
    ST_EXECUTION_PENDING,
    ST_EXPIRED,
    ST_FAILED,
    ST_REVOKED,
    TERMINAL_STOP,
    time_sort_key,
)

QUEUE_ENTRY_PHASES = frozenset({P_ENQUEUED, P_REQUEUED, P_SCHEDULED})
EXECUTION_PHASES = frozenset(
    {
        P_EXECUTING,
        P_COMPLETE,
        P_ERROR,
        P_TIMEOUT,
        P_RATE_LIMITED,
        P_LOCKED,
        P_CANCELED,
        P_INTERRUPTED,
        P_REVOKED,
        P_EXPIRED,
    }
)
WORKER_ACTIVITY_PHASES = EXECUTION_PHASES | frozenset({P_DEQUEUED, P_REQUEUED})
STRONG_EXECUTION_PHASES = frozenset(
    {
        P_EXECUTING,
        P_COMPLETE,
        P_ERROR,
        P_TIMEOUT,
        P_RATE_LIMITED,
        P_LOCKED,
        P_CANCELED,
        P_INTERRUPTED,
    }
)


@dataclasses.dataclass
class Link:
    id: str
    type: str
    subject: str
    target: Optional[str]
    proven: bool
    evidence_refs: list[str]
    detail: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class Analysis:
    observations: list[Observation]
    cases: dict[str, dict[str, Any]]
    case_order: list[str]
    result_keys: dict[str, dict[str, Any]]
    links: list[Link]
    attributions: list[dict[str, Any]]
    same_name_groups: list[dict[str, Any]]
    possible_chains: list[dict[str, Any]]
    gaps: list[dict[str, Any]]
    item_index: dict[str, list[str]]
    worker_index: dict[str, dict[str, Any]]
    issues: list[str]


def _iso(dt: Any) -> Optional[str]:
    return dt.isoformat() if dt is not None else None


def _propagate_source_workers(observations: list[Observation]) -> None:
    """Attach source-level worker identity to lines that omit it.

    A worker log belongs to a specific worker: identity may be carried by a
    banner line inside the file or by the file name (e.g.
    worker-short-7f3a.partial.log).  Task lines inherit that source identity;
    explicit per-line identity fields remain authoritative.
    """
    source_worker: dict[str, WorkerIdentity] = {}
    for obs in observations:
        if obs.fragment.source_kind != "worker_log" or obs.worker is None:
            continue
        current = source_worker.get(obs.fragment.source_id)
        richness = sum(1 for value in obs.worker.to_dict().values() if value)
        current_richness = (
            sum(1 for value in current.to_dict().values() if value) if current else -1
        )
        if current is None or richness > current_richness:
            source_worker[obs.fragment.source_id] = obs.worker

    for obs in observations:
        if obs.fragment.source_kind != "worker_log":
            continue
        if obs.fragment.source_id in source_worker:
            continue
        match = re.search(
            r"worker[-_]([A-Za-z0-9]+(?:-[A-Za-z0-9]+)*)",
            Path(obs.fragment.source_id).name,
            re.IGNORECASE,
        )
        if match:
            source_worker[obs.fragment.source_id] = WorkerIdentity(
                worker_id="worker-" + match.group(1).lower()
            )

    for obs in observations:
        if obs.worker is None and obs.fragment.source_kind == "worker_log":
            identity = source_worker.get(obs.fragment.source_id)
            if identity is not None:
                obs.worker = identity


def _node_from_observation(obs: Observation, seq: int) -> dict[str, Any]:
    worker = obs.worker.to_dict() if obs.worker else None
    summary_parts = [obs.phase or "record"]
    if obs.task_name:
        summary_parts.append(obs.task_name)
    if obs.reason:
        summary_parts.append(obs.reason)
    detail: dict[str, Any] = dict(obs.extras)
    if obs.planned_at is not None:
        detail["planned_at"] = _iso(obs.planned_at)
    if obs.attempt is not None:
        detail["attempt"] = obs.attempt
    if obs.result_digest:
        detail["result_digest"] = obs.result_digest
    return {
        "seq": seq,
        "phase": obs.phase,
        "at": _iso(obs.at),
        "time_role": obs.time_role,
        "planned_at": _iso(obs.planned_at),
        "fids": [obs.fid],
        "cites": [obs.cite],
        "workers": [worker] if worker else [],
        "worker_keys": [obs.worker_key()] if obs.worker else [],
        "summary": " ".join(summary_parts),
        "reason": obs.reason,
        "detail": detail,
    }


def _sort_observations(
    observations: list[Observation], bundle: EvidenceBundle
) -> list[Observation]:
    return sorted(
        observations,
        key=lambda o: (
            time_sort_key(o.at),
            bundle.batch_rank(o.fragment.batch_id),
            o.fragment.source_id,
            o.fragment.seq,
        ),
    )


def _derive_status(
    nodes: list[dict[str, Any]], result_count: int
) -> tuple[str, str, Optional[str], list[str]]:
    """Return (status, reason_code, completed_at_iso, completed_fids)."""
    phases = [node["phase"] for node in nodes]
    phase_set = set(phases)
    complete_nodes = [n for n in nodes if n["phase"] == P_COMPLETE]

    last_terminal: Optional[dict[str, Any]] = None
    for node in nodes:
        if node["phase"] == P_COMPLETE or node["phase"] in TERMINAL_STOP:
            last_terminal = node

    if last_terminal is not None and last_terminal["phase"] == P_COMPLETE:
        first_complete = complete_nodes[0]
        return (
            ST_COMPLETED,
            "completion_signal_observed",
            first_complete["at"],
            [fid for node in complete_nodes for fid in node["fids"]],
        )

    if last_terminal is not None:
        terminal_phase = last_terminal["phase"]
        terminal_index = nodes.index(last_terminal)
        tail = nodes[terminal_index + 1 :]
        tail_phases = [n["phase"] for n in tail]
        if terminal_phase == P_REVOKED:
            return ST_REVOKED, "revoked_signal_observed", None, []
        if terminal_phase == P_CANCELED:
            return ST_CANCELED, "canceled_signal_observed", None, []
        if terminal_phase == P_EXPIRED:
            return ST_EXPIRED, "expired_signal_observed", None, []
        if terminal_phase == P_INTERRUPTED:
            if any(p in QUEUE_ENTRY_PHASES or p == P_DEQUEUED for p in tail_phases):
                return (
                    ST_EXECUTION_PENDING,
                    "interrupted_then_requeued_without_execution",
                    None,
                    [],
                )
            return (
                ST_EXECUTION_PENDING,
                "interrupted_without_terminal_outcome",
                None,
                [],
            )
        if terminal_phase in (P_ERROR, P_TIMEOUT, P_RATE_LIMITED, P_LOCKED):
            if any(p == P_EXECUTING for p in tail_phases):
                return ST_EXECUTION_PENDING, REASON_EXECUTING_NO_TERMINAL, None, []
            if P_RETRYING in tail_phases:
                return (
                    ST_AWAITING_RETRY,
                    "retry_signaled_waiting_for_next_attempt",
                    None,
                    [],
                )
            return ST_FAILED, "terminal_failure_without_retry_evidence", None, []

    # No terminal event: the recovered record cannot close the case.
    if P_EXECUTING in phase_set:
        reason = REASON_EXECUTING_NO_TERMINAL
    elif P_DEQUEUED in phase_set and P_REQUEUED in phase_set:
        reason = REASON_DEQUEUE_REQUEUE_ONLY
    elif P_DEQUEUED in phase_set:
        reason = REASON_DEQUEUE_ONLY
    elif P_SCHEDULED in phase_set or P_ENQUEUED in phase_set:
        reason = "queued_or_scheduled_without_dequeue_or_execution"
    elif result_count:
        reason = REASON_RESULT_ONLY
    else:
        reason = "no_terminal_lifecycle_evidence"
    return ST_EXECUTION_PENDING, reason, None, []


def _build_attempts(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    attempts: list[dict[str, Any]] = []
    for index, node in enumerate(nodes):
        if node["phase"] != P_EXECUTING:
            continue
        dequeue_refs: list[str] = []
        queue_refs: list[str] = []
        for prior in reversed(nodes[:index]):
            if not dequeue_refs and prior["phase"] == P_DEQUEUED:
                dequeue_refs = list(prior["fids"])
            if not queue_refs and prior["phase"] in QUEUE_ENTRY_PHASES:
                queue_refs = list(prior["fids"])
            if dequeue_refs and queue_refs:
                break
        terminal = None
        for later in nodes[index + 1 :]:
            if later["phase"] == P_EXECUTING:
                break
            if later["phase"] == P_COMPLETE or later["phase"] in TERMINAL_STOP:
                terminal = later
                break
        attempts.append(
            {
                "attempt": node["detail"].get("attempt") or len(attempts) + 1,
                "executing_at": node["at"],
                "executing_refs": list(node["fids"]),
                "dequeue_refs": dequeue_refs,
                "queue_refs": queue_refs,
                "terminal_phase": terminal["phase"] if terminal else None,
                "terminal_at": terminal["at"] if terminal else None,
                "terminal_refs": list(terminal["fids"]) if terminal else [],
                "outcome": terminal["phase"] if terminal else "open",
            }
        )
    return attempts


def _build_case(
    case_id: str,
    task_id: Optional[str],
    observations: list[Observation],
    bundle: EvidenceBundle,
) -> dict[str, Any]:
    ordered = _sort_observations(observations, bundle)
    nodes: list[dict[str, Any]] = []
    for seq, obs in enumerate(ordered):
        if obs.phase is not None:
            nodes.append(_node_from_observation(obs, seq))

    names = [o.task_name for o in ordered if o.task_name]
    unique_names = list(dict.fromkeys(names))
    task_name = unique_names[0] if unique_names else None

    item_refs = list(dict.fromkeys(item for obs in ordered for item in obs.item_refs))
    worker_keys = list(
        dict.fromkeys(obs.worker_key() for obs in ordered if obs.worker_key())
    )
    result_keys = list(
        dict.fromkeys(obs.result_key for obs in ordered if obs.result_key)
    )
    evidence_refs = [obs.fid for obs in ordered]
    first_batch = min(
        (bundle.batch_rank(o.fragment.batch_id) for o in ordered),
        default=len(bundle.batch_order),
    )

    status, reason, completed_at, completed_fids = _derive_status(
        nodes, result_count=len(result_keys)
    )
    planned_times = [
        {"at": node["planned_at"], "fids": node["fids"], "cites": node["cites"]}
        for node in nodes
        if node.get("planned_at")
    ]

    return {
        "case_id": case_id,
        "task_id": task_id,
        "task_name": task_name,
        "name_conflicts": unique_names[1:],
        "status": status,
        "status_reason": reason,
        "completed_at": completed_at,
        "completed_evidence": completed_fids,
        "planned_times": planned_times,
        "nodes": nodes,
        "attempts": _build_attempts(nodes),
        "item_refs": item_refs,
        "worker_keys": worker_keys,
        "result_keys": result_keys,
        "evidence_refs": evidence_refs,
        "first_batch_rank": first_batch,
    }


def _parse_revoke_key_target(revoke_key: Optional[str]) -> Optional[str]:
    if not revoke_key:
        return None
    if revoke_key.startswith("r:"):
        return revoke_key[2:]
    return None


def analyze(bundle: EvidenceBundle) -> Analysis:
    observations = normalize_all(bundle)
    _propagate_source_workers(observations)
    issues: list[str] = []

    # Group observations into task-instance cases.  Records without an id but
    # with a name form explicit name-only groups (never merged with id cases).
    groups: dict[str, list[Observation]] = {}
    for obs in observations:
        if obs.task_id:
            key = obs.task_id
        elif obs.task_name:
            key = "name:" + obs.task_name
        else:
            # Identity-less fragments (manifests, worker banners) still feed
            # the worker index and evidence index, but do not form task cases.
            continue
        groups.setdefault(key, []).append(obs)

    cases: dict[str, dict[str, Any]] = {}
    case_order: list[str] = []
    for key in sorted(groups):
        obs_list = groups[key]
        task_id = (
            key
            if not key.startswith("name:") and key != "unidentified"
            else next((o.task_id for o in obs_list if o.task_id), None)
        )
        case = _build_case(key, task_id, obs_list, bundle)
        cases[key] = case
        case_order.append(key)

    links: list[Link] = []
    link_seq: dict[str, int] = {}

    def next_link_id(kind: str, subject: str) -> str:
        counter = link_seq.get(kind, 0) + 1
        link_seq[kind] = counter
        return "LK-%s-%s-%d" % (kind, subject.replace(":", "_")[:48], counter)

    # Result-key candidate index.
    result_keys: dict[str, dict[str, Any]] = {}
    for obs in observations:
        if not obs.result_key:
            continue
        key_info = result_keys.setdefault(
            obs.result_key,
            {
                "key": obs.result_key,
                "task_id_hint": obs.task_id,
                "candidates": [],
                "case_id": None,
                "ambiguous": False,
                "corroborated_candidate_fids": [],
            },
        )
        raw = obs.fragment.raw
        stored_at = raw.get("stored_at") or raw.get("written_at")
        candidate = {
            "fid": obs.fid,
            "batch_id": obs.fragment.batch_id,
            "source_id": obs.fragment.source_id,
            "cite": obs.cite,
            "digest": obs.result_digest or obs.fragment.digest,
            "fragment_digest": obs.fragment.digest,
            "stored_at": _iso(parse_timestamp(stored_at)) if stored_at else None,
            "exported_at": raw.get("exported_at") or raw.get("snapshot_at"),
            "outcome_hint": obs.outcome_hint,
            "preview": obs.result_preview,
            "worker_key": obs.worker_key(),
        }
        key_info["candidates"].append(candidate)
        if obs.task_id and not key_info["task_id_hint"]:
            key_info["task_id_hint"] = obs.task_id

    for key_info in result_keys.values():
        key_info["candidates"] = sorted(
            key_info["candidates"], key=lambda c: (c["batch_id"], c["cite"])
        )
        key_info["ambiguous"] = len(key_info["candidates"]) > 1
        hinted = key_info["task_id_hint"]
        if hinted and hinted in cases:
            key_info["case_id"] = hinted
        else:
            for case in cases.values():
                if key_info["key"] in case["result_keys"]:
                    key_info["case_id"] = case["case_id"]
                    break

    # Attach result keys to cases and build corroboration links.
    for case in cases.values():
        for result_key in case["result_keys"]:
            key_info = result_keys.get(result_key)
            if key_info is None:
                continue
            matching_digests = {
                o.result_digest
                for o in groups.get(case["case_id"], [])
                if o.result_digest and o.fragment.source_kind != SRC_RESULTS
            }
            for candidate in key_info["candidates"]:
                if candidate["digest"] in matching_digests:
                    key_info["corroborated_candidate_fids"].append(candidate["fid"])
                    links.append(
                        Link(
                            id=next_link_id("result_corroboration", result_key),
                            type="result_corroboration",
                            subject=case["case_id"],
                            target=result_key,
                            proven=True,
                            evidence_refs=[candidate["fid"]]
                            + [
                                o.fid
                                for o in groups.get(case["case_id"], [])
                                if o.result_digest == candidate["digest"]
                                and o.fragment.source_kind != SRC_RESULTS
                            ],
                            detail={"candidate_digest": candidate["digest"]},
                        )
                    )

    # Per-case retry / requeue links from ordered nodes.
    for case in cases.values():
        nodes = case["nodes"]
        retry_count = 0
        requeue_count = 0
        for index, node in enumerate(nodes):
            if node["phase"] == P_RETRYING:
                retry_count += 1
                transition = next(
                    (
                        n
                        for n in nodes[index + 1 :]
                        if n["phase"] in (P_SCHEDULED, P_ENQUEUED, P_REQUEUED)
                    ),
                    None,
                )
                refs = list(node["fids"])
                detail: dict[str, Any] = {"attempt": node["detail"].get("attempt")}
                if transition is not None:
                    refs.extend(transition["fids"])
                    detail["transition_phase"] = transition["phase"]
                    if transition.get("planned_at"):
                        detail["planned_at"] = transition["planned_at"]
                prior_failure = next(
                    (n for n in reversed(nodes[:index]) if n["phase"] in TERMINAL_STOP),
                    None,
                )
                if prior_failure is not None:
                    refs.extend(prior_failure["fids"])
                    detail["failure_phase"] = prior_failure["phase"]
                links.append(
                    Link(
                        id="LK-retry-%s-%d" % (case["case_id"][:40], retry_count),
                        type="retry",
                        subject=case["case_id"],
                        target=case["case_id"],
                        proven=transition is not None,
                        evidence_refs=list(dict.fromkeys(refs)),
                        detail=detail,
                    )
                )
            if node["phase"] == P_REQUEUED:
                requeue_count += 1
                anchor = next(
                    (
                        n
                        for n in reversed(nodes[:index])
                        if n["phase"] in (P_DEQUEUED, P_INTERRUPTED, P_ERROR, P_TIMEOUT)
                    ),
                    None,
                )
                refs = list(node["fids"])
                detail = {"reason": node.get("reason")}
                if anchor is not None:
                    refs.extend(anchor["fids"])
                    detail["anchor_phase"] = anchor["phase"]
                links.append(
                    Link(
                        id="LK-requeue-%s-%d" % (case["case_id"][:40], requeue_count),
                        type="requeue",
                        subject=case["case_id"],
                        target=case["case_id"],
                        proven=anchor is not None,
                        evidence_refs=list(dict.fromkeys(refs)),
                        detail=detail,
                    )
                )

    # Revocation control records -> revoked signals.
    for obs in observations:
        if obs.phase != P_REVOKE_REQUEST:
            continue
        target_tid = obs.task_id or _parse_revoke_key_target(obs.revoke_key)
        target_case = cases.get(target_tid) if target_tid else None
        revoked_nodes = target_case["nodes"] if target_case else []
        revoked_nodes = [n for n in revoked_nodes if n["phase"] == P_REVOKED]
        refs = [obs.fid]
        detail = {
            "revoke_key": obs.revoke_key,
            "revoke_once": obs.revoke_once,
            "revoke_until": _iso(obs.revoke_until),
            "requested_by": obs.extras.get("requested_by"),
        }
        if revoked_nodes:
            refs.extend(fid for node in revoked_nodes for fid in node["fids"])
            links.append(
                Link(
                    id=next_link_id("revocation", obs.revoke_key or obs.fid),
                    type="revocation",
                    subject=obs.revoke_key or target_tid or obs.fid,
                    target=target_tid,
                    proven=True,
                    evidence_refs=list(dict.fromkeys(refs)),
                    detail=detail,
                )
            )
        else:
            links.append(
                Link(
                    id=next_link_id("revocation-request", obs.revoke_key or obs.fid),
                    type="revocation",
                    subject=obs.revoke_key or target_tid or obs.fid,
                    target=target_tid,
                    proven=False,
                    evidence_refs=refs,
                    detail=dict(
                        detail,
                        confirmed=False,
                        note="revocation request observed but no revoked signal",
                    ),
                )
            )
            issues.append("revocation request without revoked signal: %s" % obs.cite)

    # Explicit chain/correlation links.
    chain_groups: dict[str, list[str]] = {}
    for obs in observations:
        if obs.chain_id:
            chain_groups.setdefault(obs.chain_id, [])
            if obs.task_id and obs.task_id not in chain_groups[obs.chain_id]:
                chain_groups[obs.chain_id].append(obs.task_id)
        if not obs.parent_task_id:
            continue
        child = obs.task_id
        parent = obs.parent_task_id
        if parent in cases and child in cases:
            links.append(
                Link(
                    id=next_link_id("chain", "%s->%s" % (parent, child)),
                    type="chain",
                    subject=parent,
                    target=child,
                    proven=True,
                    evidence_refs=[obs.fid],
                    detail={
                        "chain_id": obs.chain_id,
                        "basis": REASON_EXPLICIT_CORRELATION,
                        "correlation": {
                            "parent_task_id": parent,
                            "root_task_id": obs.root_task_id,
                            "chain_id": obs.chain_id,
                        },
                    },
                )
            )
        else:
            issues.append(
                "dangling chain correlation at %s: parent=%s child=%s"
                % (obs.cite, parent, child)
            )

    # Proximity-only chain candidates (never asserted as facts).
    proven_chain_pairs = {
        (link.subject, link.target) for link in links if link.type == "chain"
    }
    possible_chains: list[dict[str, Any]] = []
    completed_by_case = {}
    enqueued_by_case: dict[str, Optional[str]] = {}
    for case in cases.values():
        completes = [n for n in case["nodes"] if n["phase"] == P_COMPLETE and n["at"]]
        if completes:
            completed_by_case[case["case_id"]] = completes[0]["at"]
        enqueues = [n for n in case["nodes"] if n["phase"] == P_ENQUEUED and n["at"]]
        if enqueues:
            enqueued_by_case[case["case_id"]] = enqueues[0]["at"]
    for parent_id, completed_at in completed_by_case.items():
        for child_id, enqueued_at in enqueued_by_case.items():
            if parent_id == child_id or (parent_id, child_id) in proven_chain_pairs:
                continue
            try:
                from datetime import datetime

                pdt = datetime.fromisoformat(completed_at)
                cdt = datetime.fromisoformat(enqueued_at)
                gap = (cdt - pdt).total_seconds()
            except (ValueError, TypeError):
                continue
            if 0 <= gap <= 120:
                parent_case = cases[parent_id]
                child_case = cases[child_id]
                shared_workers = sorted(
                    set(parent_case["worker_keys"]) & set(child_case["worker_keys"])
                )
                possible_chains.append(
                    {
                        "parent_case": parent_id,
                        "child_case": child_id,
                        "parent_completed_at": completed_at,
                        "child_enqueued_at": enqueued_at,
                        "gap_seconds": gap,
                        "shared_worker_keys": shared_workers,
                        "reason": REASON_PROXIMITY_ONLY,
                        "evidence_refs": parent_case["completed_evidence"]
                        + [
                            n["fids"][0]
                            for n in child_case["nodes"]
                            if n["phase"] == P_ENQUEUED
                        ][:1],
                    }
                )

    # Item index and worker index.
    item_index: dict[str, list[str]] = {}
    for case in cases.values():
        for item in case["item_refs"]:
            item_index.setdefault(item, [])
            if case["case_id"] not in item_index[item]:
                item_index[item].append(case["case_id"])

    worker_index: dict[str, dict[str, Any]] = {}
    for obs in observations:
        if obs.worker is None:
            continue
        key = obs.worker.key()
        entry = worker_index.setdefault(
            key,
            {
                "worker": obs.worker.to_dict(),
                "fids": [],
                "phases": set(),
                "source_kinds": set(),
                "cases": set(),
            },
        )
        entry["fids"].append(obs.fid)
        if obs.phase:
            entry["phases"].add(obs.phase)
        entry["source_kinds"].add(obs.fragment.source_kind)
        if obs.task_id:
            entry["cases"].add(obs.task_id)
    for entry in worker_index.values():
        entry["phases"] = sorted(entry["phases"])
        entry["source_kinds"] = sorted(entry["source_kinds"])
        entry["cases"] = sorted(entry["cases"])
        entry["fids"] = list(dict.fromkeys(entry["fids"]))

    # Attribution assessments for worker x confidential item.
    attributions: list[dict[str, Any]] = []
    for item, case_ids in sorted(item_index.items()):
        for case_id in case_ids:
            case = cases[case_id]
            for worker_key in case["worker_keys"]:
                worker_obs = [
                    o for o in groups.get(case_id, []) if o.worker_key() == worker_key
                ]
                phases = {o.phase for o in worker_obs if o.phase}
                if not (phases & WORKER_ACTIVITY_PHASES):
                    continue
                if phases & STRONG_EXECUTION_PHASES:
                    verdict = ATTR_PROVEN
                else:
                    verdict = ATTR_DEQUEUED_ONLY
                identity = next(
                    (o.worker.to_dict() for o in worker_obs if o.worker is not None),
                    None,
                )
                attributions.append(
                    {
                        "worker_key": worker_key,
                        "worker": identity,
                        "item": item,
                        "case_id": case_id,
                        "task_name": case["task_name"],
                        "verdict": verdict,
                        "phases": sorted(p for p in phases if p),
                        "evidence_refs": [o.fid for o in worker_obs],
                        "basis": "exact_task_instance_and_item_correlation",
                    }
                )

    # Same-name different-instance comparisons (the unrelated-worker trap).
    name_to_cases: dict[str, list[dict[str, Any]]] = {}
    for case in cases.values():
        if case["task_name"] and case["task_id"]:
            name_to_cases.setdefault(case["task_name"], []).append(case)
    same_name_groups: list[dict[str, Any]] = []
    for name, name_cases in name_to_cases.items():
        if len({c["task_id"] for c in name_cases}) < 2:
            continue
        group = {
            "task_name": name,
            "cases": [
                {
                    "case_id": c["case_id"],
                    "task_id": c["task_id"],
                    "status": c["status"],
                    "item_refs": c["item_refs"],
                    "worker_keys": c["worker_keys"],
                    "evidence_refs": c["evidence_refs"][:6],
                }
                for c in name_cases
            ],
        }
        same_name_groups.append(group)
        for incident in name_cases:
            for other in name_cases:
                if incident["case_id"] == other["case_id"]:
                    continue
                for worker_key in other["worker_keys"]:
                    worker_obs = [
                        o
                        for o in groups.get(other["case_id"], [])
                        if o.worker_key() == worker_key
                    ]
                    phases = {o.phase for o in worker_obs if o.phase}
                    # Same-name attribution requires demonstrated execution
                    # of the other instance, not merely a dequeue tag.
                    if not (phases & STRONG_EXECUTION_PHASES):
                        continue
                    identity = next(
                        (
                            o.worker.to_dict()
                            for o in worker_obs
                            if o.worker is not None
                        ),
                        None,
                    )
                    for item in incident["item_refs"]:
                        attributions.append(
                            {
                                "worker_key": worker_key,
                                "worker": identity,
                                "item": item,
                                "case_id": incident["case_id"],
                                "task_name": name,
                                "verdict": ATTR_SAME_NAME_UNRELATED,
                                "phases": sorted(p for p in phases if p),
                                "evidence_refs": list(
                                    dict.fromkeys(
                                        [o.fid for o in worker_obs]
                                        + incident["evidence_refs"][:4]
                                    )
                                ),
                                "basis": REASON_SAME_NAME_DIFFERENT_INSTANCE,
                                "comparison": {
                                    "incident_task_id": incident["task_id"],
                                    "other_task_id": other["task_id"],
                                    "other_item_refs": other["item_refs"],
                                },
                            }
                        )

    # De-duplicate attributions by (worker, item, case, verdict).
    deduped: dict[tuple, dict[str, Any]] = {}
    for attribution in attributions:
        signature = (
            attribution["worker_key"],
            attribution["item"],
            attribution["case_id"],
            attribution["verdict"],
        )
        if signature in deduped:
            existing = deduped[signature]
            existing["evidence_refs"] = list(
                dict.fromkeys(existing["evidence_refs"] + attribution["evidence_refs"])
            )
            existing["phases"] = sorted(
                set(existing["phases"]) | set(attribution["phases"])
            )
        else:
            deduped[signature] = attribution
    attributions = sorted(
        deduped.values(), key=lambda a: (a["item"], a["worker_key"], a["case_id"])
    )

    # Evidence gaps: worker-side identities without any worker-log source.
    gaps: list[dict[str, Any]] = []
    for worker_key, entry in worker_index.items():
        if not (set(entry["phases"]) & WORKER_ACTIVITY_PHASES):
            continue
        has_log = "worker_log" in entry["source_kinds"]
        related_cases = [cid for cid in entry["cases"] if cid in cases]
        if not has_log:
            gaps.append(
                {
                    "gap_id": "GAP-worker-log-" + worker_key.replace(":", "-"),
                    "kind": REASON_MISSING_WORKER_LOG,
                    "worker_key": worker_key,
                    "worker": entry["worker"],
                    "related_cases": related_cases,
                    "phases": entry["phases"],
                    "evidence_refs": entry["fids"],
                    "status": "open",
                }
            )
        else:
            gaps.append(
                {
                    "gap_id": "GAP-worker-log-" + worker_key.replace(":", "-"),
                    "kind": "worker_log_present",
                    "worker_key": worker_key,
                    "worker": entry["worker"],
                    "related_cases": related_cases,
                    "phases": entry["phases"],
                    "evidence_refs": entry["fids"],
                    "status": "closed",
                }
            )

    return Analysis(
        observations=observations,
        cases=cases,
        case_order=case_order,
        result_keys=result_keys,
        links=links,
        attributions=attributions,
        same_name_groups=same_name_groups,
        possible_chains=possible_chains,
        gaps=gaps,
        item_index=item_index,
        worker_index=worker_index,
        issues=issues,
    )
