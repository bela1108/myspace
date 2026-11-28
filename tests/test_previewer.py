"""Regression tests for the previewer entry gate and ledger replay."""

import pytest

from rfc3986 import previewer
from rfc3986.previewer import (
    ALLOWED,
    DENIED,
    PROVENANCE_UNPROVEN,
    PROVENANCE_VERIFIED,
    REVIEW,
    LedgerRecord,
)

# Four addresses whose origin is explicitly provable: every one carries a
# non-empty authority that parses into a concrete host.
COMPLIANT_URIS = [
    "https://www.example.com/docs/report.pdf",
    "http://example.org:8080/preview",
    "https://user:pass@intranet.example.com:443/path?q=1#frag",
    "ssh://git@github.com/openstack/glance.git",
]

# A legacy record whose address cannot prove its origin: a path-only local
# reference has no authority at all.
UNPROVEN_URI = "/local/path/doc.pdf"

# The historical ledger (old decisions) and the expected local conclusions
# under the tightened rule. The last record is the one lacking provenance.
LEDGER = [
    LedgerRecord("r1", COMPLIANT_URIS[0], True),
    LedgerRecord("r2", COMPLIANT_URIS[1], True),
    LedgerRecord("r3", COMPLIANT_URIS[2], True),
    LedgerRecord("r4", COMPLIANT_URIS[3], True),
    # Old ledger admitted the local path; the tightened rule cannot.
    LedgerRecord("r5", UNPROVEN_URI, True),
]


@pytest.mark.parametrize("address", COMPLIANT_URIS)
def test_compliant_addresses_prove_their_origin(address):
    assert previewer.provenance_status(address) == PROVENANCE_VERIFIED


@pytest.mark.parametrize(
    "address",
    [
        "/local/path/doc.pdf",
        "about:blank",
        "file:///tmp/doc.pdf",
        "https://256.256.256.256/x",
    ],
)
def test_addresses_without_provable_origin_are_marked(address):
    assert previewer.provenance_status(address) == PROVENANCE_UNPROVEN


def test_replay_preserves_facts_and_historical_decisions():
    decisions = previewer.replay_ledger(LEDGER)

    assert len(decisions) == len(LEDGER)

    # Parsed facts and the recorded (old) decision are retained verbatim.
    by_id = {decision.record_id: decision for decision in decisions}
    assert by_id["r1"].authority == "www.example.com"
    assert by_id["r1"].host == "www.example.com"
    assert by_id["r2"].port == 8080
    assert by_id["r3"].authority == ("user:pass@intranet.example.com:443")
    assert by_id["r4"].scheme == "ssh"
    for decision in decisions:
        record = next(r for r in LEDGER if r.record_id == decision.record_id)
        assert decision.historical_decision is record.historical_decision
        assert decision.uri == record.uri


def test_local_decision_allows_only_proven_addresses():
    decisions = {
        decision.record_id: decision for decision in previewer.replay_ledger(LEDGER)
    }

    for record_id in ("r1", "r2", "r3", "r4"):
        decision = decisions[record_id]
        assert decision.local_decision is True
        assert decision.provenance == PROVENANCE_VERIFIED
        assert decision.review_marker is None
        assert decision.conflicts_with_history is False

    unproven = decisions["r5"]
    assert unproven.local_decision is False
    assert unproven.authority is None
    assert unproven.host is None
    assert unproven.provenance == PROVENANCE_UNPROVEN
    assert unproven.review_marker == REVIEW
    # The old permit and the new local refusal are both present.
    assert unproven.historical_decision is True
    assert unproven.conflicts_with_history is True


def test_old_and_new_verdicts_are_replayed_together():
    decision = previewer.replay_record(LEDGER[-1])

    historical = ALLOWED if decision.historical_decision else DENIED
    local = ALLOWED if decision.local_decision else DENIED
    assert historical == ALLOWED
    assert local == DENIED
    assert decision.historical_decision != decision.local_decision


def test_denied_historical_record_without_provenance_does_not_conflict():
    record = LedgerRecord("r6", UNPROVEN_URI, False)
    decision = previewer.replay_record(record)

    assert decision.historical_decision is False
    assert decision.local_decision is False
    assert decision.review_marker == REVIEW
    assert decision.conflicts_with_history is False


def test_bytes_address_is_replayed_with_str_facts():
    record = LedgerRecord("r7", COMPLIANT_URIS[0].encode("utf-8"), True)
    decision = previewer.replay_record(record)

    assert decision.local_decision is True
    assert decision.authority == "www.example.com"
    assert decision.provenance == PROVENANCE_VERIFIED
