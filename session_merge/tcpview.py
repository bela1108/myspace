"""TCP view: five-tuple flows, connection incarnations and segment roles.

This module turns parsed :class:`PointPacket` records into observed flows and
their TCP incarnations.  It implements the per-point distinctions that the
evidence service needs before any cross-point decision:

* retransmitted segments (overlapping sequence intervals);
* new incarnations on a reused five-tuple (new SYN/ISN or an idle gap that
  exceeds the session window policy) -- the ``same five-tuple continuation``
  pattern;
* direction relative to the SYN sender.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import dpkt.tcp

from .models import Endpoint, PointPacket, WindowPolicy

MOD32 = 1 << 32


@dataclass
class Incarnation:
    """One TCP connection incarnation inside an observed five-tuple flow."""

    incarnation_id: str
    flow_id: str
    point_id: str
    index: int
    initiator: Endpoint
    responder: Endpoint
    start_ts: float
    end_ts: float
    isn_c2s: Optional[int]
    isn_s2c: Optional[int]
    packet_ids: List[str] = field(default_factory=list)
    retransmit_ids: List[str] = field(default_factory=list)
    continuation_reason: Optional[str] = None
    gap_from_prev: Optional[float] = None
    syn_packet_id: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "incarnation_id": self.incarnation_id,
            "flow_id": self.flow_id,
            "point_id": self.point_id,
            "index": self.index,
            "initiator": str(self.initiator),
            "responder": str(self.responder),
            "start_ts": round(self.start_ts, 6),
            "end_ts": round(self.end_ts, 6),
            "duration": round(self.end_ts - self.start_ts, 6),
            "isn_c2s": self.isn_c2s,
            "isn_s2c": self.isn_s2c,
            "packet_count": len(self.packet_ids),
            "retransmit_count": len(self.retransmit_ids),
            "continuation_reason": self.continuation_reason,
            "gap_from_prev": (
                round(self.gap_from_prev, 6) if self.gap_from_prev is not None else None
            ),
            "syn_packet_id": self.syn_packet_id,
            "packet_ids": self.packet_ids,
        }


@dataclass
class ObservedFlow:
    """All packets observed at one point for one canonical five-tuple."""

    flow_id: str
    point_id: str
    endpoint_a: Endpoint
    endpoint_b: Endpoint
    initiator: Endpoint
    responder: Endpoint
    packets: List[PointPacket]
    incarnations: List[Incarnation]
    start_ts: float
    end_ts: float

    @property
    def key_string(self) -> str:
        return f"TCP {self.endpoint_a} <-> {self.endpoint_b}"

    def to_dict(self) -> Dict[str, object]:
        return {
            "flow_id": self.flow_id,
            "point_id": self.point_id,
            "five_tuple": ["TCP", self.endpoint_a.to_dict(), self.endpoint_b.to_dict()],
            "observed_key": self.key_string,
            "initiator": str(self.initiator),
            "responder": str(self.responder),
            "start_ts": round(self.start_ts, 6),
            "end_ts": round(self.end_ts, 6),
            "packet_count": len(self.packets),
            "incarnation_count": len(self.incarnations),
            "incarnations": [item.to_dict() for item in self.incarnations],
        }


def canonical_endpoints(pkt: PointPacket) -> Tuple[Endpoint, Endpoint]:
    src = Endpoint(pkt.src_ip, pkt.src_port)
    dst = Endpoint(pkt.dst_ip, pkt.dst_port)
    if (src.ip, src.port) <= (dst.ip, dst.port):
        return src, dst
    return dst, src


def flow_identifier(point_id: str, endpoint_a: Endpoint, endpoint_b: Endpoint) -> str:
    return f"flow-{point_id}-{endpoint_a.ip}-{endpoint_a.port}-{endpoint_b.ip}-{endpoint_b.port}"


def _interval_pieces(offset_start: int, length: int) -> List[Tuple[int, int]]:
    """Split a sequence interval (offset space modulo 2^32) into linear pieces."""
    if length <= 0:
        return []
    end = offset_start + length
    if end <= MOD32:
        return [(offset_start, end)]
    return [(offset_start, MOD32), (0, end - MOD32)]


def _overlaps_covered(
    pieces: List[Tuple[int, int]], covered: List[Tuple[int, int]]
) -> bool:
    for lo, hi in pieces:
        for c_lo, c_hi in covered:
            if lo < c_hi and c_lo < hi:
                return True
    return False


def _merge_interval(covered: List[Tuple[int, int]], piece: Tuple[int, int]) -> None:
    covered.append(piece)
    covered.sort()
    merged: List[Tuple[int, int]] = []
    for lo, hi in covered:
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    covered[:] = merged


def _classify_flags(pkt: PointPacket) -> str:
    flags = pkt.flags
    is_syn = bool(flags & dpkt.tcp.TH_SYN)
    is_ack = bool(flags & dpkt.tcp.TH_ACK)
    is_fin = bool(flags & dpkt.tcp.TH_FIN)
    is_rst = bool(flags & dpkt.tcp.TH_RST)
    if is_rst:
        return "rst"
    if is_syn and is_ack:
        return "syn_ack"
    if is_syn:
        return "syn"
    if is_fin:
        return "fin"
    if is_ack:
        return "ack"
    return "other"


def sessionize_point(
    point_id: str,
    packets: List[PointPacket],
    policy: WindowPolicy,
) -> List[ObservedFlow]:
    """Group one point's packets into flows and label every segment."""
    groups: Dict[Tuple[Endpoint, Endpoint], List[PointPacket]] = {}
    for pkt in packets:
        key = canonical_endpoints(pkt)
        groups.setdefault(key, []).append(pkt)

    flows: List[ObservedFlow] = []
    for (endpoint_a, endpoint_b), group in groups.items():
        ordered = sorted(group, key=lambda item: (item.ts, item.index))
        initiator = _learn_initiator(ordered, endpoint_a, endpoint_b)
        responder = endpoint_b if initiator == endpoint_a else endpoint_a
        flow_id = flow_identifier(point_id, endpoint_a, endpoint_b)

        for pkt in ordered:
            pkt.direction = "c2s" if Endpoint(pkt.src_ip, pkt.src_port) == initiator else "s2c"

        incarnations = _split_incarnations(flow_id, point_id, initiator, responder,
                                            ordered, policy)
        flows.append(
            ObservedFlow(
                flow_id=flow_id,
                point_id=point_id,
                endpoint_a=endpoint_a,
                endpoint_b=endpoint_b,
                initiator=initiator,
                responder=responder,
                packets=ordered,
                incarnations=incarnations,
                start_ts=ordered[0].ts,
                end_ts=ordered[-1].ts,
            )
        )
    flows.sort(key=lambda flow: (flow.start_ts, flow.flow_id))
    return flows


def _learn_initiator(
    ordered: List[PointPacket], endpoint_a: Endpoint, endpoint_b: Endpoint
) -> Endpoint:
    for pkt in ordered:
        if (pkt.flags & dpkt.tcp.TH_SYN) and not (pkt.flags & dpkt.tcp.TH_ACK):
            return Endpoint(pkt.src_ip, pkt.src_port)
    first = ordered[0]
    return Endpoint(first.src_ip, first.src_port)


def _split_incarnations(
    flow_id: str,
    point_id: str,
    initiator: Endpoint,
    responder: Endpoint,
    ordered: List[PointPacket],
    policy: WindowPolicy,
) -> List[Incarnation]:
    incarnations: List[Incarnation] = []

    current_ids: List[str] = []
    current_packets: List[PointPacket] = []
    inc_start: Optional[float] = None
    last_ts: Optional[float] = None
    prev_inc_end: Optional[float] = None
    gap_from_prev: Optional[float] = None
    continuation_reason: Optional[str] = None
    syn_packet_id: Optional[str] = None
    isn: Dict[str, Optional[int]] = {"c2s": None, "s2c": None}
    covered: Dict[str, List[Tuple[int, int]]] = {"c2s": [], "s2c": []}
    seq_origin: Dict[Tuple[str, int], str] = {}
    retransmit_ids: List[str] = []

    def open_incarnation(reason: Optional[str], gap: Optional[float]) -> None:
        nonlocal current_ids, current_packets, inc_start, last_ts
        nonlocal gap_from_prev, continuation_reason, syn_packet_id
        nonlocal isn, covered, seq_origin, retransmit_ids
        current_ids = []
        current_packets = []
        inc_start = None
        last_ts = None
        gap_from_prev = gap
        continuation_reason = reason
        syn_packet_id = None
        isn = {"c2s": None, "s2c": None}
        covered = {"c2s": [], "s2c": []}
        seq_origin = {}
        retransmit_ids = []

    def close_incarnation() -> None:
        nonlocal prev_inc_end
        if not current_packets:
            return
        inc_id = f"{flow_id}#inc{len(incarnations) + 1}"
        for pkt in current_packets:
            pkt.incarnation_id = inc_id
        incarnation = Incarnation(
            incarnation_id=inc_id,
            flow_id=flow_id,
            point_id=point_id,
            index=len(incarnations),
            initiator=initiator,
            responder=responder,
            start_ts=current_packets[0].ts,
            end_ts=current_packets[-1].ts,
            isn_c2s=isn["c2s"],
            isn_s2c=isn["s2c"],
            packet_ids=list(current_ids),
            retransmit_ids=list(retransmit_ids),
            continuation_reason=continuation_reason if len(incarnations) > 0 else None,
            gap_from_prev=gap_from_prev if len(incarnations) > 0 else None,
            syn_packet_id=syn_packet_id,
        )
        incarnations.append(incarnation)
        prev_inc_end = current_packets[-1].ts

    for pkt in ordered:
        syn_only = bool(pkt.flags & dpkt.tcp.TH_SYN) and not bool(
            pkt.flags & dpkt.tcp.TH_ACK
        )
        gap = (pkt.ts - last_ts) if last_ts is not None else 0.0

        start_reason: Optional[str] = None
        start_gap: Optional[float] = None
        if current_packets:
            if syn_only:
                start_reason = "new_syn"
                start_gap = (pkt.ts - prev_inc_end) if prev_inc_end is not None else gap
            elif gap > policy.incarnation_idle_gap:
                start_reason = "idle_gap"
                start_gap = gap

        if start_reason is not None:
            close_incarnation()
            open_incarnation(start_reason, start_gap)

        if inc_start is None:
            inc_start = pkt.ts

        current_packets.append(pkt)
        current_ids.append(pkt.record_id)
        last_ts = pkt.ts

        role = _classify_flags(pkt)
        direction = pkt.direction

        if role == "syn":
            pkt.segment_role = "syn"
            syn_packet_id = pkt.record_id
            if direction == "c2s":
                isn["c2s"] = pkt.seq
        elif role == "syn_ack":
            pkt.segment_role = "syn_ack"
            if direction == "s2c":
                isn["s2c"] = pkt.seq
        elif role == "rst":
            pkt.segment_role = "rst"
        elif role == "fin":
            pkt.segment_role = "fin"
        elif pkt.payload:
            is_retransmit = _classify_data_segment(pkt, direction, isn, covered, seq_origin)
            if is_retransmit:
                pkt.segment_role = "retransmit"
                retransmit_ids.append(pkt.record_id)
            else:
                pkt.segment_role = "data"
        else:
            pkt.segment_role = role if role in ("ack", "other") else "ack"

    close_incarnation()
    return incarnations


def _classify_data_segment(
    pkt: PointPacket,
    direction: str,
    isn: Dict[str, Optional[int]],
    covered: Dict[str, List[Tuple[int, int]]],
    seq_origin: Dict[Tuple[str, int], str],
) -> bool:
    """Return True when this payload segment re-covers already-seen sequence."""
    length = pkt.payload_len
    base_isn = isn.get(direction)
    if base_isn is not None:
        offset_start = (pkt.seq - (base_isn + 1)) % MOD32
        pieces = _interval_pieces(offset_start, length)
    else:
        pieces = [(pkt.seq, pkt.seq + length)]

    is_dup = _overlaps_covered(pieces, covered[direction])
    if is_dup:
        origin = seq_origin.get((direction, pkt.seq))
        if origin is None:
            for (dir_key, seq_key), record_id in seq_origin.items():
                if dir_key == direction and seq_key <= pkt.seq < seq_key + length + 1:
                    origin = record_id
                    break
        pkt.retransmit_of = origin
        return True

    for piece in pieces:
        _merge_interval(covered[direction], piece)
    seq_origin[(direction, pkt.seq)] = pkt.record_id
    return False


def packet_index(packets: List[PointPacket]) -> Dict[str, PointPacket]:
    return {pkt.record_id: pkt for pkt in packets}


def align_segments(
    leg_packets_a: List[PointPacket],
    leg_packets_b: List[PointPacket],
) -> Dict[str, object]:
    """Corroborate two legs by matching TCP segments on sequence/payload.

    Mapping events are the proof; this alignment only measures whether the
    translated legs carry the same TCP sequence space and payload bytes.
    """
    def signature(pkt: PointPacket) -> Tuple[str, int, int, str]:
        return (pkt.direction, pkt.seq, pkt.payload_len, pkt.payload_sha256)

    def control_signature(pkt: PointPacket) -> Tuple[str, str, int]:
        return (pkt.direction, pkt.segment_role, pkt.seq)

    data_a = [p for p in leg_packets_a if p.payload]
    data_b = [p for p in leg_packets_b if p.payload]
    unmatched_b = list(data_b)
    matched_data = 0
    conflicts: List[Dict[str, str]] = []
    for pkt_a in data_a:
        for idx, pkt_b in enumerate(unmatched_b):
            if signature(pkt_a) == signature(pkt_b):
                matched_data += 1
                unmatched_b.pop(idx)
                break
        else:
            same_seq = [p for p in data_b if p.direction == pkt_a.direction and p.seq == pkt_a.seq]
            if same_seq:
                conflicts.append(
                    {
                        "record_a": pkt_a.record_id,
                        "record_b": same_seq[0].record_id,
                        "reason": "same_sequence_different_payload",
                    }
                )

    ctrl_a = [p for p in leg_packets_a if not p.payload and p.segment_role in
              ("syn", "syn_ack", "fin", "rst")]
    ctrl_b = [p for p in leg_packets_b if not p.payload and p.segment_role in
              ("syn", "syn_ack", "fin", "rst")]
    matched_ctrl = 0
    used_b: List[PointPacket] = []
    for pkt_a in ctrl_a:
        for pkt_b in ctrl_b:
            if pkt_b in used_b:
                continue
            if control_signature(pkt_a) == control_signature(pkt_b):
                matched_ctrl += 1
                used_b.append(pkt_b)
                break

    total = max(len(data_a) + len(ctrl_a), len(data_b) + len(ctrl_b), 1)
    matched = matched_data + matched_ctrl
    return {
        "matched_segments": matched,
        "segments_leg_a": len(data_a) + len(ctrl_a),
        "segments_leg_b": len(data_b) + len(ctrl_b),
        "matched_data": matched_data,
        "matched_control": matched_ctrl,
        "unmatched_data_leg_a": len(data_a) - matched_data,
        "unmatched_data_leg_b": len(unmatched_b),
        "sequence_conflicts": conflicts,
        "alignment_score": round(matched / total, 4),
        "sequence_space_consistent": not conflicts,
    }


def sequence_similarity(
    packets_a: List[PointPacket], packets_b: List[PointPacket]
) -> Dict[str, object]:
    """Score raw sequence/payload similarity between two incarnations.

    This is deliberately *not* used as merge proof: the negative control
    relies on two unrelated sessions having near-identical sequences.
    """
    data_a = [p for p in packets_a if p.payload]
    data_b = [p for p in packets_b if p.payload]
    sig_b = {(p.direction, p.seq, p.payload_sha256) for p in data_b}
    exact = sum(1 for p in data_a if (p.direction, p.seq, p.payload_sha256) in sig_b)
    isn_a = next((p.seq for p in packets_a if p.segment_role == "syn"), None)
    isn_b = next((p.seq for p in packets_b if p.segment_role == "syn"), None)
    denominator = max(len(data_a), len(data_b), 1)
    return {
        "isn_a": isn_a,
        "isn_b": isn_b,
        "isn_equal": isn_a is not None and isn_a == isn_b,
        "data_segments_a": len(data_a),
        "data_segments_b": len(data_b),
        "exact_sequence_payload_matches": exact,
        "similarity": round(exact / denominator, 4),
        "note": "sequence similarity is corroboration only; it cannot prove a mapping",
    }
