"""Guard rails for the pcap/artifacts shipped in ``fixtures/dual_point``.

These tests make sure the committed synthetic pcaps and mapping events
remain analysable and that the required negative control is respected even
when the service is run directly against the checked-in files.
"""

from pathlib import Path

import pytest

from session_merge.service import analyze_files

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures" / "dual_point"

pytestmark = pytest.mark.skipif(
    not (FIXTURE / "cp_lan.pcap").exists(),
    reason="shipped dual-point fixture has not been generated",
)


def test_shipped_fixture_guardrails():
    report = analyze_files(
        [("cp-lan", FIXTURE / "cp_lan.pcap"),
         ("cp-wan", FIXTURE / "cp_wan.pcap")],
        FIXTURE / "mapping_events.jsonl",
    )
    rejected = [d for d in report.decisions if d.reason == "no_mapping_proof"]
    assert len(rejected) == 1
    assert rejected[0].similarity["similarity"] == 1.0
    proven_mapping = [s for s in report.sessions if s.basis == "mapping_event"
                      and s.status == "proven"]
    assert {m for s in proven_mapping for m in s.mapping_event_ids} == {
        "map-main-new", "map-cont-old", "map-cont-new"
    }
    assert sum(r.kind == "duplicate_capture" for r in report.relations) == 9
    assert sum(r.kind == "retransmission" for r in report.relations) == 2
