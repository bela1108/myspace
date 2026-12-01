"""The correlation engine: turn parsed packets into one evidence report.

Merge policy (the forensic core of the task):

1. Packets are sessionized per collection point into five-tuple flows and
   TCP incarnations; retransmissions and same-tuple continuations are tagged.
2. Exact packet identity across points (same observed five-tuple, sequence
   and payload within capture skew) proves *duplicate collection* and the
   copies are deduplicated into one evidence leg set.
3. Cross-point NAT-style merging requires an explicit :class:`MappingEvent`
   whose complete endpoints translate the incarnation's client endpoint and
   whose validity window covers the incarnation, plus the session window
   constraints.  Sequence alignment is recorded as corroboration only.
4. A mapping candidate with a missing peer endpoint/capture, or an
   incomplete mapping (missing port), is emitted as ``unproven`` -- never as a
   proven merge.
5. Two incarnations that look sequence-similar but have no valid mapping
   link are explicitly ``rejected`` (``no_mapping_proof``) and remain
   separate sessions.  This is the negative-control guarantee.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .models import (
    AnalysisReport,
    CorrelationDecision,
    Endpoint,
    EvidenceLeg,
    EvidenceSession,
    MappingEvent,
    MergeBasis,
    PointPacket,
    RelationKind,
    RelationRecord,
    Verdict,
    WindowPolicy,
)
from .mappings import MappingIndex
from .tcpview import (
    ObservedFlow,
    Incarnation,
    align_segments,
    sequence_similarity,
    sessionize_point,
)


@dataclass
class _IncRef:
    incarnation: Incarnation
    flow: ObservedFlow
    packets: List[PointPacket]


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dup_signature(pkt: PointPacket) -> Tuple[Any, ...]:
    return (
        pkt.src_ip,
        pkt.src_port,
        pkt.dst_ip,
        pkt.dst_port,
        pkt.flags,
        pkt.seq,
        pkt.ack,
        pkt.payload_sha256,
    )


def _interval_gap(start_a: float, end_a: float, start_b: float, end_b: float) -> float:
    return max(0.0, max(start_a, start_b) - min(end_a, end_b))


class _IdGenerator:
    def __init__(self, prefix: str):
        self.prefix = prefix
        self.counter = 0

    def next(self) -> str:
        self.counter += 1
        return f"{self.prefix}-{self.counter:04d}"


def analyze_report(
    point_packets: Dict[str, List[PointPacket]],
    mapping_events: Sequence[MappingEvent],
    policy: Optional[WindowPolicy] = None,
    *,
    generated_at: Optional[str] = None,
    source_paths: Optional[Dict[str, str]] = None,
) -> AnalysisReport:
    policy = policy or WindowPolicy()
    source_paths = source_paths or {}
    point_ids = list(point_packets.keys())

    rel_retx = _IdGenerator("rel-retx")
    rel_cont = _IdGenerator("rel-cont")
    rel_dup = _IdGenerator("rel-dup")
    session_tmp = _IdGenerator("sess-tmp")
    decision_counter = _IdGenerator("dec")

    flows_by_point: Dict[str, List[ObservedFlow]] = {
        pid: sessionize_point(pid, list(point_packets[pid]), policy) for pid in point_ids
    }
    flows: List[ObservedFlow] = [
        flow for pid in point_ids for flow in flows_by_point[pid]
    ]
    pkt_to_flow: Dict[str, ObservedFlow] = {}
    inc_refs: Dict[str, _IncRef] = {}
    for flow in flows:
        for pkt in flow.packets:
            pkt_to_flow[pkt.record_id] = flow
        for inc in flow.incarnations:
            inc_packets = [pkt for pkt in flow.packets if pkt.incarnation_id == inc.incarnation_id]
            inc_refs[inc.incarnation_id] = _IncRef(inc, flow, inc_packets)

    relations: List[RelationRecord] = []
    decisions: List[CorrelationDecision] = []
    sessions: List[EvidenceSession] = []
    session_inc_ids: set[str] = set()
    decided_inc_ids: set[str] = set()

    # ------------------------------------------------------------------ #
    # Relationship ledger: retransmissions and same-tuple continuations   #
    # ------------------------------------------------------------------ #
    for pkt in sorted(
        (pkt for pid in point_ids for pkt in point_packets[pid]),
        key=lambda item: (item.ts, item.index),
    ):
        if pkt.segment_role == "retransmit":
            relations.append(
                RelationRecord(
                    kind=RelationKind.RETRANSMISSION.value,
                    relation_id=rel_retx.next(),
                    detail={
                        "record_id": pkt.record_id,
                        "point_id": pkt.point_id,
                        "incarnation_id": pkt.incarnation_id,
                        "flow_id": pkt_to_flow[pkt.record_id].flow_id,
                        "ts": round(pkt.ts, 6),
                        "direction": pkt.direction,
                        "seq": pkt.seq,
                        "payload_len": pkt.payload_len,
                        "payload_sha256": pkt.payload_sha256,
                        "retransmit_of": pkt.retransmit_of,
                        "classification": "retransmitted_sequence_interval",
                    },
                )
            )

    for flow in flows:
        for previous, current in zip(flow.incarnations, flow.incarnations[1:]):
            relations.append(
                RelationRecord(
                    kind=RelationKind.SAME_TUPLE_CONTINUATION.value,
                    relation_id=rel_cont.next(),
                    detail={
                        "point_id": flow.point_id,
                        "flow_id": flow.flow_id,
                        "observed_key": flow.key_string,
                        "from_incarnation": previous.incarnation_id,
                        "to_incarnation": current.incarnation_id,
                        "gap_seconds": (
                            round(current.gap_from_prev, 6)
                            if current.gap_from_prev is not None
                            else round(current.start_ts - previous.end_ts, 6)
                        ),
                        "split_reason": current.continuation_reason,
                        "from_isn": previous.isn_c2s,
                        "to_isn": current.isn_c2s,
                        "same_five_tuple": True,
                        "classification": "reused_five_tuple_new_tcp_incarnation",
                    },
                )
            )

    # ------------------------------------------------------------------ #
    # Duplicate collection: identical wire packets at two points          #
    # ------------------------------------------------------------------ #
    duplicate_edges = _detect_duplicate_edges(point_packets, policy, rel_dup, relations)
    _add_duplicate_sessions(
        duplicate_edges, pkt_to_flow, flows, sessions, session_inc_ids, session_tmp,
        decisions, decision_counter,
    )

    # ------------------------------------------------------------------ #
    # Mapping-constrained cross-point correlation                         #
    # ------------------------------------------------------------------ #
    index = MappingIndex(mapping_events)
    ordered_refs = sorted(
        inc_refs.values(),
        key=lambda ref: (ref.incarnation.start_ts, ref.incarnation.point_id,
                         ref.incarnation.incarnation_id),
    )

    def add_decision(**kwargs: Any) -> CorrelationDecision:
        decision = CorrelationDecision(decision_id=decision_counter.next(), **kwargs)
        decisions.append(decision)
        if decision.incarnation_a:
            decided_inc_ids.add(decision.incarnation_a)
        if decision.incarnation_b:
            decided_inc_ids.add(decision.incarnation_b)
        return decision

    for ref in ordered_refs:
        inc = ref.incarnation
        if inc.incarnation_id in session_inc_ids or inc.incarnation_id in decided_inc_ids:
            continue
        client = inc.initiator
        server = inc.responder

        complete_candidates = index.candidates_for_endpoint(client.ip, client.port)
        covering = [
            (event, role)
            for event, role in complete_candidates
            if event.covers_interval(inc.start_ts, inc.end_ts)
        ]

        if complete_candidates and not covering:
            event_ids = sorted({event.event_id for event, _ in complete_candidates})
            add_decision(
                verdict=Verdict.REJECTED.value,
                reason="mapping_window_mismatch",
                point_a=inc.point_id,
                incarnation_a=inc.incarnation_id,
                endpoint_a=str(client),
                point_b=None,
                incarnation_b=None,
                endpoint_b=None,
                mapping_event_ids=event_ids,
                window={
                    "incarnation_start": round(inc.start_ts, 6),
                    "incarnation_end": round(inc.end_ts, 6),
                    "mapping_windows": [
                        {
                            "event_id": event.event_id,
                            "valid_from": event.valid_from,
                            "valid_to": event.valid_to,
                        }
                        for event, _ in complete_candidates
                    ],
                },
            )
            continue

        resolution = index.resolve_translation(client, inc.start_ts, inc.end_ts)
        if resolution is not None:
            event, translated, _role = resolution
            counterpart, window_info, alignment = _find_counterpart(
                ref, ordered_refs, session_inc_ids, policy, translated, server
            )
            if counterpart is not None and window_info["constraints_ok"]:
                _add_proven_mapping_session(
                    ref, counterpart, event, translated, alignment,
                    sessions, session_inc_ids, add_decision, session_tmp,
                )
            elif counterpart is not None:
                add_decision(
                    verdict=Verdict.REJECTED.value,
                    reason="session_window_violation",
                    point_a=inc.point_id,
                    incarnation_a=inc.incarnation_id,
                    endpoint_a=str(client),
                    point_b=counterpart.incarnation.point_id,
                    incarnation_b=counterpart.incarnation.incarnation_id,
                    endpoint_b=str(translated),
                    mapping_event_ids=[event.event_id],
                    similarity={"alignment_score": alignment.get("alignment_score")},
                    window=window_info,
                )
            else:
                _add_unproven_missing_leg(
                    ref, event, translated, server, point_ids,
                    sessions, session_inc_ids, add_decision, session_tmp,
                )
            continue

        incomplete_events = index.incomplete_for_ip(client.ip)
        if incomplete_events:
            _add_unproven_incomplete_mapping(
                ref, incomplete_events, ordered_refs, session_inc_ids, policy,
                sessions, add_decision, session_tmp,
            )

    # ------------------------------------------------------------------ #
    # Similarity scan for the negative control (sequence look-alikes)     #
    # ------------------------------------------------------------------ #
    free_refs = [
        ref for ref in ordered_refs
        if ref.incarnation.incarnation_id not in session_inc_ids
        and ref.incarnation.incarnation_id not in decided_inc_ids
    ]
    seen_pairs: set[Tuple[str, str]] = set()
    for position, ref_a in enumerate(free_refs):
        for ref_b in free_refs[position + 1:]:
            inc_a, inc_b = ref_a.incarnation, ref_b.incarnation
            if inc_a.point_id == inc_b.point_id:
                continue
            pair_key = tuple(sorted((inc_a.incarnation_id, inc_b.incarnation_id)))
            if pair_key in seen_pairs:
                continue
            similarity = sequence_similarity(ref_a.packets, ref_b.packets)
            same_server = inc_a.responder == inc_b.responder
            looks_related = (
                same_server
                or similarity["similarity"] >= policy.min_similarity_for_review
                or (
                    similarity["isn_equal"]
                    and similarity["exact_sequence_payload_matches"] >= 1
                )
            )
            if not looks_related:
                continue
            seen_pairs.add(pair_key)
            add_decision(
                verdict=Verdict.REJECTED.value,
                reason="no_mapping_proof",
                point_a=inc_a.point_id,
                incarnation_a=inc_a.incarnation_id,
                endpoint_a=str(inc_a.initiator),
                point_b=inc_b.point_id,
                incarnation_b=inc_b.incarnation_id,
                endpoint_b=str(inc_b.initiator),
                mapping_event_ids=[],
                similarity=similarity,
                window={
                    "interval_gap": round(
                        _interval_gap(inc_a.start_ts, inc_a.end_ts,
                                       inc_b.start_ts, inc_b.end_ts), 6),
                    "policy": policy.to_dict(),
                },
            )

    # ------------------------------------------------------------------ #
    # Standalone sessions for every incarnation not placed above          #
    # ------------------------------------------------------------------ #
    for ref in ordered_refs:
        inc = ref.incarnation
        if inc.incarnation_id in session_inc_ids:
            continue
        session = EvidenceSession(
            evidence_id=session_tmp.next(),
            status=Verdict.STANDALONE.value,
            basis=MergeBasis.NONE.value,
            title=f"Single-point session {inc.initiator} -> {inc.responder} @ {inc.point_id}",
            legs=[
                EvidenceLeg(
                    point_id=inc.point_id,
                    flow_id=ref.flow.flow_id,
                    incarnation_ids=[inc.incarnation_id],
                    observed_endpoint=str(inc.initiator),
                    peer_endpoint=str(inc.responder),
                    packet_count=len(ref.packets),
                    time_start=inc.start_ts,
                    time_end=inc.end_ts,
                )
            ],
            reasons=["no cross-point mapping proof or packet-identity duplicate"],
            packet_record_ids=[pkt.record_id for pkt in ref.packets],
            time_start=inc.start_ts,
            time_end=inc.end_ts,
        )
        sessions.append(session)
        session_inc_ids.add(inc.incarnation_id)

    _attach_relation_ids(sessions, relations)
    _finalize_session_ids(sessions, decisions)

    points_meta = [
        {
            "point_id": pid,
            "packet_count": len(point_packets[pid]),
            "datalink": next(
                (pkt.datalink for pkt in point_packets[pid]), None
            ),
            "source": source_paths.get(pid),
        }
        for pid in point_ids
    ]

    return AnalysisReport(
        tool="session_merge.evidence_service",
        version="1.0.0",
        policy=policy,
        points=points_meta,
        mapping_events=list(mapping_events),
        packets=[pkt for pid in point_ids for pkt in point_packets[pid]],
        flows=[flow.to_dict() for flow in sorted(flows, key=lambda f: (f.start_ts, f.flow_id))],
        sessions=sessions,
        decisions=decisions,
        relations=relations,
        generated_at=generated_at or _now_iso(),
        source_paths=dict(source_paths),
    )


def _detect_duplicate_edges(
    point_packets: Dict[str, List[PointPacket]],
    policy: WindowPolicy,
    id_gen: _IdGenerator,
    relations: List[RelationRecord],
) -> List[Tuple[PointPacket, PointPacket, RelationRecord]]:
    """Match identical wire packets collected at different points."""
    edges: List[Tuple[PointPacket, PointPacket, RelationRecord]] = []
    point_ids = list(point_packets.keys())
    for i in range(len(point_ids)):
        for j in range(i + 1, len(point_ids)):
            point_a, point_b = point_ids[i], point_ids[j]
            index_b: Dict[Tuple[Any, ...], List[PointPacket]] = {}
            for pkt_b in point_packets[point_b]:
                index_b.setdefault(_dup_signature(pkt_b), []).append(pkt_b)
            candidates: List[Tuple[float, PointPacket, PointPacket]] = []
            for pkt_a in point_packets[point_a]:
                for pkt_b in index_b.get(_dup_signature(pkt_a), []):
                    delta = abs(pkt_a.ts - pkt_b.ts)
                    if delta <= policy.capture_skew:
                        candidates.append((delta, pkt_a, pkt_b))
            candidates.sort(key=lambda item: item[0])
            used_a: set[str] = set()
            used_b: set[str] = set()
            for delta, pkt_a, pkt_b in candidates:
                if pkt_a.record_id in used_a or pkt_b.record_id in used_b:
                    continue
                used_a.add(pkt_a.record_id)
                used_b.add(pkt_b.record_id)
                group = f"dup-group-{id_gen.counter + 1:04d}"
                pkt_a.duplicate_group = group
                pkt_b.duplicate_group = group
                relation = RelationRecord(
                    kind=RelationKind.DUPLICATE_CAPTURE.value,
                    relation_id=id_gen.next(),
                    detail={
                        "packet_a_id": pkt_a.record_id,
                        "point_a": point_a,
                        "packet_b_id": pkt_b.record_id,
                        "point_b": point_b,
                        "delta_ts": round(delta, 6),
                        "duplicate_group": group,
                        "five_tuple": f"{pkt_a.src_ip}:{pkt_a.src_port} <-> {pkt_a.dst_ip}:{pkt_a.dst_port}",
                        "seq": pkt_a.seq,
                        "payload_sha256": pkt_a.payload_sha256,
                        "classification": "identical_packet_collected_at_two_points",
                    },
                )
                relations.append(relation)
                edges.append((pkt_a, pkt_b, relation))
    return edges


def _add_duplicate_sessions(
    edges: List[Tuple[PointPacket, PointPacket, RelationRecord]],
    pkt_to_flow: Dict[str, ObservedFlow],
    flows: List[ObservedFlow],
    sessions: List[EvidenceSession],
    session_inc_ids: set[str],
    id_gen: _IdGenerator,
    decisions: List[CorrelationDecision],
    decision_gen: _IdGenerator,
) -> None:
    if not edges:
        return
    flow_by_id: Dict[str, ObservedFlow] = {flow.flow_id: flow for flow in flows}
    components: Dict[frozenset, List[Tuple[PointPacket, PointPacket, RelationRecord]]] = {}
    for pkt_a, pkt_b, relation in edges:
        flow_a = pkt_to_flow[pkt_a.record_id]
        flow_b = pkt_to_flow[pkt_b.record_id]
        key = frozenset({flow_a.flow_id, flow_b.flow_id})
        components.setdefault(key, []).append((pkt_a, pkt_b, relation))

    for flow_ids, component_edges in components.items():
        legs: List[EvidenceLeg] = []
        packet_ids: List[str] = []
        relation_ids: List[str] = []
        time_starts: List[float] = []
        time_ends: List[float] = []
        for flow_id in sorted(flow_ids):
            flow = flow_by_id[flow_id]
            inc_ids = [inc.incarnation_id for inc in flow.incarnations]
            session_inc_ids.update(inc_ids)
            legs.append(
                EvidenceLeg(
                    point_id=flow.point_id,
                    flow_id=flow.flow_id,
                    incarnation_ids=inc_ids,
                    observed_endpoint=str(flow.initiator),
                    peer_endpoint=str(flow.responder),
                    packet_count=len(flow.packets),
                    time_start=flow.start_ts,
                    time_end=flow.end_ts,
                )
            )
            packet_ids.extend(pkt.record_id for pkt in flow.packets)
            time_starts.append(flow.start_ts)
            time_ends.append(flow.end_ts)
        relation_ids.extend(rel.relation_id for _, _, rel in component_edges)
        pair_count = len(component_edges)
        sessions.append(
            EvidenceSession(
                evidence_id=id_gen.next(),
                status=Verdict.PROVEN.value,
                basis=MergeBasis.PACKET_IDENTITY.value,
                title="Duplicate collection merged by identical packet identity",
                legs=legs,
                reasons=[
                    f"{pair_count} packet(s) byte-identical across points within capture skew",
                    "same observed five-tuple on both legs (no address translation)",
                ],
                alignment={"duplicate_packet_pairs": pair_count, "identical": True},
                relation_ids=relation_ids,
                packet_record_ids=sorted(set(packet_ids)),
                time_start=min(time_starts),
                time_end=max(time_ends),
            )
        )
        first_leg = legs[0]
        second_leg = legs[1] if len(legs) > 1 else None
        decisions.append(
            CorrelationDecision(
                decision_id=decision_gen.next(),
                verdict=Verdict.PROVEN.value,
                reason="duplicate_packet_identity",
                point_a=first_leg.point_id,
                incarnation_a=first_leg.incarnation_ids[0],
                endpoint_a=first_leg.observed_endpoint,
                point_b=second_leg.point_id if second_leg else None,
                incarnation_b=second_leg.incarnation_ids[0] if second_leg else None,
                endpoint_b=second_leg.observed_endpoint if second_leg else None,
                mapping_event_ids=[],
                similarity={"duplicate_packet_pairs": pair_count, "identical": True},
                window={"basis": "exact_packet_signature_within_capture_skew"},
                evidence_id=sessions[-1].evidence_id,
            )
        )


def _find_counterpart(
    ref: _IncRef,
    ordered_refs: Sequence[_IncRef],
    session_inc_ids: set[str],
    policy: WindowPolicy,
    translated: Endpoint,
    server: Endpoint,
) -> Tuple[Optional[_IncRef], Dict[str, Any], Dict[str, Any]]:
    inc = ref.incarnation
    best_ok: Optional[_IncRef] = None
    best_ok_alignment: Dict[str, Any] = {}
    best_ok_score = -1.0
    best_ok_gap = float("inf")
    best_bad: Optional[_IncRef] = None
    best_bad_alignment: Dict[str, Any] = {}
    best_bad_gap = float("inf")
    violations: List[str] = []
    for candidate in ordered_refs:
        cand_inc = candidate.incarnation
        if cand_inc.point_id == inc.point_id:
            continue
        if cand_inc.incarnation_id in session_inc_ids:
            continue
        if cand_inc.initiator != translated or cand_inc.responder != server:
            continue
        gap = _interval_gap(inc.start_ts, inc.end_ts,
                             cand_inc.start_ts, cand_inc.end_ts)
        span = max(inc.end_ts, cand_inc.end_ts) - min(inc.start_ts, cand_inc.start_ts)
        alignment = align_segments(ref.packets, candidate.packets)
        constraints_ok = gap <= policy.leg_time_gap and span <= policy.session_max_span
        if not constraints_ok:
            violations.append(
                {
                    "incarnation_b": cand_inc.incarnation_id,
                    "interval_gap": round(gap, 6),
                    "combined_span": round(span, 6),
                    "leg_time_gap_limit": policy.leg_time_gap,
                    "session_max_span_limit": policy.session_max_span,
                }
            )
            if gap < best_bad_gap:
                best_bad = candidate
                best_bad_alignment = alignment
                best_bad_gap = gap
            continue
        score = float(alignment["alignment_score"])
        if score > best_ok_score or (score == best_ok_score and gap < best_ok_gap):
            best_ok = candidate
            best_ok_alignment = alignment
            best_ok_score = score
            best_ok_gap = gap

    if best_ok is not None:
        chosen = best_ok
        chosen_alignment = best_ok_alignment
        chosen_gap = best_ok_gap
        constraints_ok = True
    elif best_bad is not None:
        chosen = best_bad
        chosen_alignment = best_bad_alignment
        chosen_gap = best_bad_gap
        constraints_ok = False
    else:
        chosen = None
        chosen_alignment = {}
        chosen_gap = float("inf")
        constraints_ok = False
    window_info = {
        "interval_gap": round(chosen_gap, 6) if chosen is not None else None,
        "constraints_ok": constraints_ok,
        "violations": violations,
        "policy": policy.to_dict(),
    }
    return chosen, window_info, chosen_alignment


def _add_proven_mapping_session(
    ref_a: _IncRef,
    ref_b: _IncRef,
    event: MappingEvent,
    translated: Endpoint,
    alignment: Dict[str, Any],
    sessions: List[EvidenceSession],
    session_inc_ids: set[str],
    add_decision,
    id_gen: _IdGenerator,
) -> None:
    inc_a, inc_b = ref_a.incarnation, ref_b.incarnation
    session_id = id_gen.next()
    leg_a = EvidenceLeg(
        point_id=inc_a.point_id,
        flow_id=ref_a.flow.flow_id,
        incarnation_ids=[inc_a.incarnation_id],
        observed_endpoint=str(inc_a.initiator),
        peer_endpoint=str(inc_a.responder),
        packet_count=len(ref_a.packets),
        time_start=inc_a.start_ts,
        time_end=inc_a.end_ts,
        mapping_event_id=event.event_id,
        mapped_endpoint=str(translated),
    )
    leg_b = EvidenceLeg(
        point_id=inc_b.point_id,
        flow_id=ref_b.flow.flow_id,
        incarnation_ids=[inc_b.incarnation_id],
        observed_endpoint=str(inc_b.initiator),
        peer_endpoint=str(inc_b.responder),
        packet_count=len(ref_b.packets),
        time_start=inc_b.start_ts,
        time_end=inc_b.end_ts,
        mapping_event_id=event.event_id,
        mapped_endpoint=str(translated),
    )
    session = EvidenceSession(
        evidence_id=session_id,
        status=Verdict.PROVEN.value,
        basis=MergeBasis.MAPPING_EVENT.value,
        title=(
            f"Mapping-proven session {inc_a.initiator} -> {inc_a.responder} "
            f"({inc_a.point_id} + {inc_b.point_id})"
        ),
        legs=[leg_a, leg_b],
        mapping_event_ids=[event.event_id],
        reasons=[
            f"explicit mapping event {event.event_id} ({event.kind}) proves "
            f"{inc_a.initiator} -> {translated}",
            f"mapping window [{event.valid_from}, {event.valid_to}] covers both legs",
            "session window constraints (leg gap / max span) satisfied",
            f"TCP sequence alignment score {alignment.get('alignment_score')} is corroboration",
        ],
        alignment=alignment,
        packet_record_ids=[pkt.record_id for pkt in ref_a.packets + ref_b.packets],
        time_start=min(inc_a.start_ts, inc_b.start_ts),
        time_end=max(inc_a.end_ts, inc_b.end_ts),
    )
    sessions.append(session)
    session_inc_ids.update({inc_a.incarnation_id, inc_b.incarnation_id})
    add_decision(
        verdict=Verdict.PROVEN.value,
        reason="mapping_proof_with_window_constraints",
        point_a=inc_a.point_id,
        incarnation_a=inc_a.incarnation_id,
        endpoint_a=str(inc_a.initiator),
        point_b=inc_b.point_id,
        incarnation_b=inc_b.incarnation_id,
        endpoint_b=str(inc_b.initiator),
        mapping_event_ids=[event.event_id],
        similarity={"alignment": alignment},
        window={
            "interval_gap": round(
                _interval_gap(inc_a.start_ts, inc_a.end_ts,
                               inc_b.start_ts, inc_b.end_ts), 6),
            "combined_span": round(
                max(inc_a.end_ts, inc_b.end_ts) - min(inc_a.start_ts, inc_b.start_ts), 6),
        },
        evidence_id=session_id,
    )


def _add_unproven_missing_leg(
    ref: _IncRef,
    event: MappingEvent,
    translated: Endpoint,
    server: Endpoint,
    point_ids: List[str],
    sessions: List[EvidenceSession],
    session_inc_ids: set[str],
    add_decision,
    id_gen: _IdGenerator,
) -> None:
    inc = ref.incarnation
    session_id = id_gen.next()
    session = EvidenceSession(
        evidence_id=session_id,
        status=Verdict.UNPROVEN.value,
        basis=MergeBasis.MAPPING_EVENT.value,
        title=f"Unproven mapping candidate {inc.initiator} -> {server} (missing peer capture)",
        legs=[
            EvidenceLeg(
                point_id=inc.point_id,
                flow_id=ref.flow.flow_id,
                incarnation_ids=[inc.incarnation_id],
                observed_endpoint=str(inc.initiator),
                peer_endpoint=str(inc.responder),
                packet_count=len(ref.packets),
                time_start=inc.start_ts,
                time_end=inc.end_ts,
                mapping_event_id=event.event_id,
                mapped_endpoint=str(translated),
            )
        ],
        mapping_event_ids=[event.event_id],
        reasons=[
            f"mapping event {event.event_id} proves {inc.initiator} -> {translated}",
            f"no captured incarnation at the other point for {translated} -> {server}",
            "endpoint/capture missing: merge left as UNPROVEN, not asserted",
        ],
        packet_record_ids=[pkt.record_id for pkt in ref.packets],
        time_start=inc.start_ts,
        time_end=inc.end_ts,
        notes=[f"expected peer endpoint {translated} on points {[p for p in point_ids if p != inc.point_id]}"],
    )
    sessions.append(session)
    session_inc_ids.add(inc.incarnation_id)
    add_decision(
        verdict=Verdict.UNPROVEN.value,
        reason="missing_endpoint_capture",
        point_a=inc.point_id,
        incarnation_a=inc.incarnation_id,
        endpoint_a=str(inc.initiator),
        point_b=None,
        incarnation_b=None,
        endpoint_b=str(translated),
        mapping_event_ids=[event.event_id],
        window={"expected_peer": f"{translated} -> {server}", "other_points": [p for p in point_ids if p != inc.point_id]},
        evidence_id=session_id,
    )


def _add_unproven_incomplete_mapping(
    ref: _IncRef,
    events: List[MappingEvent],
    ordered_refs: Sequence[_IncRef],
    session_inc_ids: set[str],
    policy: WindowPolicy,
    sessions: List[EvidenceSession],
    add_decision,
    id_gen: _IdGenerator,
) -> None:
    inc = ref.incarnation
    event_ids = [event.event_id for event in events]
    lookalike: Optional[_IncRef] = None
    lookalike_sim: Dict[str, Any] = {}
    best_score = -1.0
    for candidate in ordered_refs:
        cand = candidate.incarnation
        if cand.point_id == inc.point_id or cand.incarnation_id in session_inc_ids:
            continue
        sim = sequence_similarity(ref.packets, candidate.packets)
        if sim["similarity"] > best_score:
            best_score = float(sim["similarity"])
            lookalike = candidate
            lookalike_sim = sim
    session_id = id_gen.next()
    legs = [
        EvidenceLeg(
            point_id=inc.point_id,
            flow_id=ref.flow.flow_id,
            incarnation_ids=[inc.incarnation_id],
            observed_endpoint=str(inc.initiator),
            peer_endpoint=str(inc.responder),
            packet_count=len(ref.packets),
            time_start=inc.start_ts,
            time_end=inc.end_ts,
        )
    ]
    packet_ids = list(ref_packet_ids(ref))
    decision_kwargs: Dict[str, Any] = dict(
        verdict=Verdict.UNPROVEN.value,
        reason="mapping_endpoint_incomplete",
        point_a=inc.point_id,
        incarnation_a=inc.incarnation_id,
        endpoint_a=str(inc.initiator),
        mapping_event_ids=event_ids,
        similarity=lookalike_sim,
        evidence_id=session_id,
    )
    if lookalike is not None and best_score >= policy.min_similarity_for_review:
        legs.append(
            EvidenceLeg(
                point_id=lookalike.incarnation.point_id,
                flow_id=lookalike.flow.flow_id,
                incarnation_ids=[lookalike.incarnation.incarnation_id],
                observed_endpoint=str(lookalike.incarnation.initiator),
                peer_endpoint=str(lookalike.incarnation.responder),
                packet_count=len(lookalike.packets),
                time_start=lookalike.incarnation.start_ts,
                time_end=lookalike.incarnation.end_ts,
            )
        )
        packet_ids.extend(ref_packet_ids(lookalike))
        session_inc_ids.add(lookalike.incarnation.incarnation_id)
        decision_kwargs.update(
            point_b=lookalike.incarnation.point_id,
            incarnation_b=lookalike.incarnation.incarnation_id,
            endpoint_b=str(lookalike.incarnation.initiator),
        )
    session = EvidenceSession(
        evidence_id=session_id,
        status=Verdict.UNPROVEN.value,
        basis=MergeBasis.MAPPING_EVENT.value,
        title="Unproven merge: mapping event lacks complete endpoint ports",
        legs=legs,
        mapping_event_ids=event_ids,
        reasons=[
            "explicit mapping event exists but omits at least one endpoint port",
            "five-tuple-level translation cannot be proven from an IP-only mapping",
            "matching sequence behaviour is corroboration, not mapping proof",
        ],
        alignment={"similarity": lookalike_sim},
        packet_record_ids=packet_ids,
        time_start=inc.start_ts,
        time_end=inc.end_ts,
    )
    sessions.append(session)
    session_inc_ids.add(inc.incarnation_id)
    add_decision(**decision_kwargs)


def ref_packet_ids(ref: _IncRef) -> List[str]:
    return [pkt.record_id for pkt in ref.packets]


def _attach_relation_ids(sessions: List[EvidenceSession], relations: List[RelationRecord]) -> None:
    for session in sessions:
        known: set[str] = set(session.packet_record_ids)
        for leg in session.legs:
            known.update(leg.incarnation_ids)
        attached: List[str] = []
        for relation in relations:
            values: List[str] = []
            for value in relation.detail.values():
                if isinstance(value, str):
                    values.append(value)
                elif isinstance(value, list):
                    values.extend(item for item in value if isinstance(item, str))
            if any(value in known for value in values):
                attached.append(relation.relation_id)
        session.relation_ids = attached


def _finalize_session_ids(sessions: List[EvidenceSession], decisions: List[CorrelationDecision]) -> None:
    ordered = sorted(
        sessions,
        key=lambda session: (
            session.time_start is None,
            session.time_start if session.time_start is not None else 0.0,
            session.evidence_id,
        ),
    )
    sessions[:] = ordered
    remap: Dict[str, str] = {}
    for index, session in enumerate(ordered, start=1):
        new_id = f"ev-{index:03d}"
        remap[session.evidence_id] = new_id
        session.evidence_id = new_id
    for decision in decisions:
        if decision.evidence_id in remap:
            decision.evidence_id = remap[decision.evidence_id]
