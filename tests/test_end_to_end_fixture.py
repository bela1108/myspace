"""End-to-end tests on the generated dual-point synthetic pcap.

These tests encode the task's acceptance criteria:

* legitimate dual-point sessions merge only via explicit mapping events;
* retransmissions, duplicate collection and same-five-tuple continuation are
  distinguished and ledgered;
* missing endpoints stay unproven;
* the sequence-similar negative pair without mapping proof is never merged.
"""

import json

import pytest

from session_merge.models import WindowPolicy
from session_merge.service import analyze_files

LAN = "cp-lan"
WAN = "cp-wan"


@pytest.fixture
def report(fixture_dir):
    return analyze_files(
        [(LAN, fixture_dir["lan_pcap_path"]),
         (WAN, fixture_dir["wan_pcap_path"])],
        fixture_dir["mappings_path"],
    )


def test_fixture_pcap_counts_match_manifest(fixture_dir):
    from session_merge.pcap_io import read_pcap

    lan = read_pcap(fixture_dir["lan_pcap_path"], LAN)
    wan = read_pcap(fixture_dir["wan_pcap_path"], WAN)
    assert len(lan) == fixture_dir["counts"][LAN] == 67
    assert len(wan) == fixture_dir["counts"][WAN] == 58
    assert all(pkt.payload is not None for pkt in lan + wan)


def test_report_serialises_to_json(report):
    payload = json.dumps(report.to_dict(), ensure_ascii=False)
    decoded = json.loads(payload)
    assert decoded["tool"] == "session_merge.evidence_service"
    assert decoded["summary"]["packets_per_point"] == {LAN: 67, WAN: 58}


def test_overall_verdict_counts(report):
    summary = report.summary()
    assert summary["evidence_sessions"] == {
        "proven": 4,       # main + continuation-old + continuation-new + duplicate
        "unproven": 2,     # missing leg + incomplete mapping
        "standalone": 2,   # the negative-control pair
    }
    assert summary["correlation_decisions"] == {
        "proven": 4,       # 3 mapping merges + 1 duplicate identity merge
        "unproven": 2,
        "rejected": 1,
    }
    assert summary["relations"]["retransmission"] == 2
    assert summary["relations"]["duplicate_capture"] == 9
    assert summary["relations"]["same_five_tuple_continuation"] == 1


def test_main_session_merged_via_explicit_new_mapping(report):
    main = next(
        session for session in report.sessions
        if "map-main-new" in session.mapping_event_ids
    )
    assert main.status == "proven"
    assert main.basis == "mapping_event"
    assert {leg.point_id for leg in main.legs} == {LAN, WAN}
    endpoints = {leg.observed_endpoint for leg in main.legs}
    assert "10.0.0.20:50000" in endpoints
    assert "198.51.100.20:49152" in endpoints
    assert all(leg.mapping_event_id == "map-main-new" for leg in main.legs)
    assert main.alignment["alignment_score"] == 1.0
    assert main.alignment["sequence_space_consistent"] is True
    assert main.alignment["sequence_conflicts"] == []
    # The retransmission inside the main conversation is attached as evidence.
    assert {rid for rid in main.relation_ids if rid.startswith("rel-retx")} == {
        "rel-retx-0001", "rel-retx-0002"
    }


def test_gateway_upgrade_mapping_chain_drives_continuation_split(report):
    old = next(
        s for s in report.sessions if "map-cont-old" in s.mapping_event_ids
    )
    new = next(
        s for s in report.sessions if "map-cont-new" in s.mapping_event_ids
    )
    assert old.status == new.status == "proven"
    old_endpoints = {leg.observed_endpoint for leg in old.legs}
    new_endpoints = {leg.observed_endpoint for leg in new.legs}
    assert "10.0.0.30:41000" in old_endpoints
    assert "198.51.100.30:55000" in old_endpoints
    assert "198.51.100.30:41000" in new_endpoints

    continuation = [
        r for r in report.relations
        if r.kind == "same_five_tuple_continuation"
    ]
    assert len(continuation) == 1
    detail = continuation[0].detail
    assert detail["same_five_tuple"] is True
    assert detail["split_reason"] == "new_syn"
    assert detail["from_isn"] == 300100
    assert detail["to_isn"] == 700100
    assert detail["gap_seconds"] > 60

    # The two incarnations must never be placed in the same evidence session.
    linked_incarnations = {detail["from_incarnation"], detail["to_incarnation"]}
    for session in report.sessions:
        leg_incarnations = {
            inc for leg in session.legs for inc in leg.incarnation_ids
        }
        assert not linked_incarnations.issubset(leg_incarnations)


def test_retransmissions_are_classified_with_origin(report):
    retx = [r for r in report.relations if r.kind == "retransmission"]
    assert len(retx) == 2
    by_point = {relation.detail["point_id"]: relation for relation in retx}
    assert set(by_point) == {LAN, WAN}
    for relation in retx:
        detail = relation.detail
        assert detail["classification"] == "retransmitted_sequence_interval"
        assert detail["retransmit_of"]
        assert detail["payload_len"] > 0
        original = next(
            pkt for pkt in report.packets
            if pkt.record_id == detail["retransmit_of"]
        )
        retransmitted = next(
            pkt for pkt in report.packets if pkt.record_id == detail["record_id"]
        )
        assert original.seq == retransmitted.seq
        assert original.payload_sha256 == retransmitted.payload_sha256
        assert retransmitted.segment_role == "retransmit"


def test_duplicate_collection_is_deduped_as_identity_merge(report):
    duplicates = [r for r in report.relations if r.kind == "duplicate_capture"]
    assert len(duplicates) == 9
    for relation in duplicates:
        detail = relation.detail
        assert detail["classification"] == "identical_packet_collected_at_two_points"
        assert "172.16.0.10:51000" in detail["five_tuple"]
        assert "172.16.0.20:80" in detail["five_tuple"]
        assert abs(detail["delta_ts"]) <= WindowPolicy().capture_skew

    dup_session = next(s for s in report.sessions if s.basis == "packet_identity")
    assert dup_session.status == "proven"
    assert dup_session.alignment["duplicate_packet_pairs"] == 9
    assert len(dup_session.legs) == 2
    assert all(leg.observed_endpoint == "172.16.0.10:51000" for leg in dup_session.legs)
    assert {leg.point_id for leg in dup_session.legs} == {LAN, WAN}

    dup_decision = next(
        d for d in report.decisions if d.reason == "duplicate_packet_identity"
    )
    assert dup_decision.verdict == "proven"
    assert dup_decision.evidence_id == dup_session.evidence_id


def test_missing_capture_endpoint_is_unproven(report):
    session = next(
        s for s in report.sessions if "map-unproven-52000" in s.mapping_event_ids
    )
    assert session.status == "unproven"
    assert len(session.legs) == 1
    assert session.legs[0].point_id == LAN
    assert session.legs[0].observed_endpoint == "10.0.0.50:52000"
    decision = next(
        d for d in report.decisions if d.reason == "missing_endpoint_capture"
    )
    assert decision.verdict == "unproven"
    assert decision.endpoint_b == "198.51.100.50:52000"


def test_incomplete_mapping_endpoint_is_unproven(report):
    session = next(
        s for s in report.sessions
        if "map-incomplete-60000" in s.mapping_event_ids
    )
    assert session.status == "unproven"
    assert len(session.legs) == 2
    decision = next(
        d for d in report.decisions if d.reason == "mapping_endpoint_incomplete"
    )
    assert decision.verdict == "unproven"
    assert decision.mapping_event_ids == ["map-incomplete-60000"]


def test_sequence_similar_negative_pair_is_never_merged(report):
    rejected = [d for d in report.decisions if d.reason == "no_mapping_proof"]
    assert len(rejected) == 1
    decision = rejected[0]
    assert decision.verdict == "rejected"
    assert decision.point_a == LAN and decision.point_b == WAN
    assert decision.endpoint_a == "10.0.0.40:44000"
    assert decision.endpoint_b == "198.51.100.40:44000"
    # The sequences are deliberately identical -- similarity is high but
    # there is no mapping proof.
    assert decision.similarity["similarity"] == 1.0
    assert decision.similarity["isn_equal"] is True
    assert decision.similarity["exact_sequence_payload_matches"] == 3
    assert decision.mapping_event_ids == []
    assert decision.evidence_id is None

    standalone = [s for s in report.sessions if s.status == "standalone"]
    assert len(standalone) == 2
    endpoints = {leg.observed_endpoint for s in standalone for leg in s.legs}
    assert endpoints == {"10.0.0.40:44000", "198.51.100.40:44000"}

    # No evidence session may contain both legs of the negative pair.
    for session in report.sessions:
        observed = " ".join(leg.observed_endpoint for leg in session.legs)
        assert not (
            "10.0.0.40:44000" in observed and "198.51.100.40:44000" in observed
        )

    # The adjacent-port decoy mapping must never be used for port 44000.
    for session in report.sessions:
        assert "map-decoy-adjacent-port" not in session.mapping_event_ids
    for item in report.decisions:
        assert "map-decoy-adjacent-port" not in item.mapping_event_ids


def test_every_packet_is_sessionized(report):
    assert len(report.packets) == 125
    for packet in report.packets:
        assert packet.incarnation_id
        assert packet.segment_role in {
            "syn", "syn_ack", "ack", "data", "retransmit", "fin", "rst"
        }
    flow_keys = {flow["flow_id"] for flow in report.flows}
    # 6 inner flows at cp-lan; 6 outer flows at cp-wan (the two continuation
    # incarnations use different outer ports -> two distinct outer keys).
    assert len(flow_keys) == 12
