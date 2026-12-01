"""Unit tests for per-point TCP sessionization and relation classification."""

from session_merge.correlator import analyze_report
from session_merge.models import MappingEvent, Endpoint, WindowPolicy, PointPacket
from session_merge.tcpview import sessionize_point
import dpkt.tcp


def make_packet(
    record_id,
    ts,
    src_ip="10.0.0.1",
    src_port=1111,
    dst_ip="203.0.113.1",
    dst_port=80,
    flags=dpkt.tcp.TH_ACK,
    seq=0,
    ack=0,
    payload=b"",
    point_id="p1",
    index=0,
):
    return PointPacket(
        record_id=record_id,
        point_id=point_id,
        index=index,
        ts=ts,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        flags=flags,
        seq=seq,
        ack=ack,
        payload=payload,
        frame_len=40 + len(payload),
    )


def test_retransmission_is_tagged_and_linked_to_original():
    packets = [
        make_packet("p1:0", 0.0, flags=dpkt.tcp.TH_SYN, seq=1000, index=0),
        make_packet("p1:1", 0.001, src_ip="203.0.113.1", src_port=80,
                    dst_ip="10.0.0.1", dst_port=1111,
                    flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK, seq=2000, ack=1001, index=1),
        make_packet("p1:2", 0.002, flags=dpkt.tcp.TH_ACK, seq=1001, ack=2001, index=2),
        make_packet("p1:3", 0.010, flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK,
                    seq=1001, ack=2001, payload=b"hello", index=3),
        make_packet("p1:4", 0.050, flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK,
                    seq=1001, ack=2001, payload=b"hello", index=4),
        make_packet("p1:5", 0.060, flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK,
                    seq=1006, ack=2001, payload=b"world", index=5),
    ]
    flows = sessionize_point("p1", packets, WindowPolicy())
    assert len(flows) == 1
    inc = flows[0].incarnations[0]
    assert inc.retransmit_ids == ["p1:4"]
    by_id = {p.record_id: p for p in packets}
    assert by_id["p1:4"].segment_role == "retransmit"
    assert by_id["p1:4"].retransmit_of == "p1:3"
    assert by_id["p1:3"].segment_role == "data"
    assert by_id["p1:5"].segment_role == "data"


def test_same_five_tuple_new_syn_starts_continuation_incarnation():
    packets = [
        make_packet("p1:0", 0.0, flags=dpkt.tcp.TH_SYN, seq=1000, index=0),
        make_packet("p1:1", 0.1, flags=dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK,
                    seq=1001, index=1),
        make_packet("p1:2", 10.0, flags=dpkt.tcp.TH_SYN, seq=7000, index=2),
        make_packet("p1:3", 10.1, flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK,
                    seq=7001, payload=b"second", index=3),
    ]
    flows = sessionize_point("p1", packets, WindowPolicy(incarnation_idle_gap=5.0))
    assert len(flows) == 1
    assert len(flows[0].incarnations) == 2
    second = flows[0].incarnations[1]
    assert second.continuation_reason == "new_syn"
    assert second.isn_c2s == 7000
    assert second.gap_from_prev is not None and second.gap_from_prev > 9
    assert packets[3].incarnation_id == second.incarnation_id


def test_idle_gap_splits_incarnation_without_syn():
    packets = [
        make_packet("p1:0", 0.0, flags=dpkt.tcp.TH_SYN, seq=1000, index=0),
        make_packet("p1:1", 0.1, flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK,
                    seq=1001, payload=b"one", index=1),
        make_packet("p1:2", 30.0, flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK,
                    seq=1004, payload=b"two", index=2),
    ]
    flows = sessionize_point("p1", packets, WindowPolicy(incarnation_idle_gap=5.0))
    assert len(flows[0].incarnations) == 2
    assert flows[0].incarnations[1].continuation_reason == "idle_gap"


def test_duplicate_packets_across_points_merge_by_identity():
    common = dict(
        src_ip="172.16.0.10", src_port=51000,
        dst_ip="172.16.0.20", dst_port=80,
    )
    point_a = [
        make_packet("a:0", 100.0, flags=dpkt.tcp.TH_SYN, seq=5000, point_id="pa", index=0, **common),
        make_packet("a:1", 100.01, flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK,
                    seq=5001, payload=b"dup-payload", point_id="pa", index=1, **common),
    ]
    point_b = [
        make_packet("b:0", 100.0004, flags=dpkt.tcp.TH_SYN, seq=5000, point_id="pb", index=0, **common),
        make_packet("b:1", 100.0104, flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK,
                    seq=5001, payload=b"dup-payload", point_id="pb", index=1, **common),
    ]
    report = analyze_report({"pa": point_a, "pb": point_b}, [], WindowPolicy())
    dup_sessions = [s for s in report.sessions if s.basis == "packet_identity"]
    assert len(dup_sessions) == 1
    assert dup_sessions[0].status == "proven"
    assert dup_sessions[0].alignment["duplicate_packet_pairs"] == 2
    assert len([r for r in report.relations if r.kind == "duplicate_capture"]) == 2


def test_identical_sequences_without_mapping_are_rejected():
    # Two different address pairs with byte-identical TCP sequences.
    lan = [
        make_packet("l:0", 0.0, src_ip="10.0.0.1", src_port=4000,
                    dst_ip="203.0.113.9", dst_port=80,
                    flags=dpkt.tcp.TH_SYN, seq=9000, index=0),
        make_packet("l:1", 0.01, src_ip="10.0.0.1", src_port=4000,
                    dst_ip="203.0.113.9", dst_port=80,
                    flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, seq=9001,
                    payload=b"same-bytes", index=1),
    ]
    wan = [
        make_packet("w:0", 0.0005, src_ip="198.51.100.1", src_port=4000,
                    dst_ip="203.0.113.9", dst_port=80,
                    flags=dpkt.tcp.TH_SYN, seq=9000, point_id="pw", index=0),
        make_packet("w:1", 0.0105, src_ip="198.51.100.1", src_port=4000,
                    dst_ip="203.0.113.9", dst_port=80,
                    flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, seq=9001,
                    payload=b"same-bytes", point_id="pw", index=1),
    ]
    report = analyze_report({"pl": lan, "pw": wan}, [], WindowPolicy())
    rejected = [d for d in report.decisions if d.reason == "no_mapping_proof"]
    assert len(rejected) == 1
    assert rejected[0].similarity["similarity"] == 1.0
    assert len([s for s in report.sessions if s.status == "standalone"]) == 2
    assert not [s for s in report.sessions if s.status == "proven"]


def test_expired_mapping_window_rejects_merge():
    packets = [
        make_packet("l:0", 100.0, src_ip="10.0.0.1", src_port=1111,
                    dst_ip="203.0.113.1", dst_port=80,
                    flags=dpkt.tcp.TH_SYN, seq=1000, index=0),
        make_packet("l:1", 100.01, src_ip="10.0.0.1", src_port=1111,
                    dst_ip="203.0.113.1", dst_port=80,
                    flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, seq=1001,
                    payload=b"late", index=1),
    ]
    expired = MappingEvent(
        event_id="map-expired", gateway_id="gw", kind="change",
        timestamp=0.0, valid_from=0.0, valid_to=50.0,
        inside=Endpoint("10.0.0.1", 1111),
        outside=Endpoint("198.51.100.1", 2222),
    )
    report = analyze_report({"pl": packets}, [expired], WindowPolicy())
    assert any(d.reason == "mapping_window_mismatch" for d in report.decisions)
    assert not [s for s in report.sessions if s.status == "proven"]
    assert report.sessions[0].status == "standalone"


def test_session_span_window_constraint_blocks_far_apart_legs():
    lan = [
        make_packet("l:0", 0.0, src_ip="10.0.0.1", src_port=1111,
                    dst_ip="203.0.113.1", dst_port=80,
                    flags=dpkt.tcp.TH_SYN, seq=1000, index=0),
        make_packet("l:1", 0.05, src_ip="10.0.0.1", src_port=1111,
                    dst_ip="203.0.113.1", dst_port=80,
                    flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, seq=1001,
                    payload=b"a", index=1),
    ]
    wan = [
        make_packet("w:0", 100.0, src_ip="198.51.100.1", src_port=2222,
                    dst_ip="203.0.113.1", dst_port=80,
                    flags=dpkt.tcp.TH_SYN, seq=1000, point_id="pw", index=0),
        make_packet("w:1", 100.05, src_ip="198.51.100.1", src_port=2222,
                    dst_ip="203.0.113.1", dst_port=80,
                    flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, seq=1001,
                    payload=b"a", point_id="pw", index=1),
    ]
    mapping = MappingEvent(
        event_id="map-far", gateway_id="gw", kind="create",
        timestamp=0.0, valid_from=0.0, valid_to=1000.0,
        inside=Endpoint("10.0.0.1", 1111),
        outside=Endpoint("198.51.100.1", 2222),
    )
    policy = WindowPolicy(leg_time_gap=2.0, session_max_span=600.0)
    report = analyze_report({"pl": lan, "pw": wan}, [mapping], policy)
    assert any(d.reason == "session_window_violation" for d in report.decisions)
    assert not [s for s in report.sessions if s.status == "proven"]
    # Both legs still appear as standalone evidence sessions.
    assert len([s for s in report.sessions if s.status == "standalone"]) == 2
