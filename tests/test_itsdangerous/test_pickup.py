from __future__ import annotations

import hashlib
from datetime import datetime
from datetime import timedelta
from datetime import timezone

import pytest
from freezegun import freeze_time

from itsdangerous.exc import BadPayload
from itsdangerous.pickup import STATUS_CANCELLED
from itsdangerous.pickup import STATUS_REDEEMED
from itsdangerous.pickup import PickupCode
from itsdangerous.pickup import PickupCodec
from itsdangerous.pickup import PickupLedger
from itsdangerous.pickup import PickupLedgerError
from itsdangerous.pickup import PickupService


@pytest.fixture()
def ts():
    return datetime(2026, 12, 7, 8, 0, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def freeze(ts):
    with freeze_time(ts) as ft:
        yield ft


@pytest.fixture()
def service():
    return PickupService(PickupCodec("secret-key", salt=b"pickup-test"))


def test_cancelled_email_verifies_but_only_new_code_releases(service, ts):
    old = service.issue("SHIP-1", pickup_id="old-pickup", short_code="OLD111")
    assert old.code.generation == 1
    assert old.code.issued_at == ts

    cancelled = service.cancel("SHIP-1")
    assert cancelled.applied
    assert cancelled.reason == "cancelled"

    new = service.reissue("SHIP-1", pickup_id="new-pickup", short_code="NEW222")
    assert new.code.generation == 2

    old_check = service.verify(old.token)
    new_check = service.verify(new.token)
    assert old_check.signature_valid and old_check.age_valid
    assert new_check.signature_valid and new_check.age_valid

    old_decision = service.redeem(old.token, event_id="old-email")
    assert old_decision.signature_valid
    assert old_decision.age_valid
    assert not old_decision.ledger_accepted
    assert old_decision.reason == "cancelled"

    new_decision = service.redeem(new.token, event_id="new-email")
    assert new_decision.signature_valid
    assert new_decision.ledger_accepted
    assert new_decision.reason == "redeemed"

    other = service.issue("SHIP-2", pickup_id="other-pickup", short_code="SAFE33")
    other_decision = service.redeem(other.token, event_id="other-email")
    assert other_decision.ledger_accepted

    snapshot = service.snapshot("SHIP-1")
    assert snapshot is not None
    assert snapshot.current_pickup_id is None
    statuses = {entry.code.pickup_id: entry.status for entry in snapshot.entries}
    assert statuses["old-pickup"] == STATUS_CANCELLED
    assert statuses["new-pickup"] == STATUS_REDEEMED
    assert [event.kind for event in snapshot.events] == [
        "issue",
        "cancel",
        "issue",
        "redeem",
    ]


def test_duplicate_delivery_is_idempotent_but_second_claim_is_rejected(service):
    issued = service.issue("SHIP-1", pickup_id="pickup-1", short_code="CODE01")
    first = service.redeem(issued.token, event_id="email-1")
    assert first.ledger_accepted
    assert not first.duplicate

    replay = service.redeem(issued.token, event_id="email-1")
    assert replay.signature_valid
    assert replay.ledger_accepted
    assert replay.duplicate
    assert replay.reason == "duplicate-event"

    second = service.redeem(issued.token, event_id="email-2")
    assert second.signature_valid
    assert not second.ledger_accepted
    assert second.reason == "already-redeemed"

    snapshot = service.snapshot("SHIP-1")
    assert snapshot is not None
    assert len(snapshot.events) == 2


def test_reissue_without_cancel_supersedes_previous_generation(service):
    first = service.issue("SHIP-1", pickup_id="pickup-1", short_code="CODE01")
    second = service.issue("SHIP-1", pickup_id="pickup-2", short_code="CODE02")
    assert second.code.generation == 2

    old_decision = service.redeem(first.token, event_id="first-email")
    assert old_decision.signature_valid
    assert not old_decision.ledger_accepted
    assert old_decision.reason == "superseded"

    new_decision = service.redeem(second.token, event_id="second-email")
    assert new_decision.ledger_accepted


def test_same_shipment_can_be_issued_again_after_redemption(service):
    first = service.issue("SHIP-1", pickup_id="pickup-1", short_code="CODE01")
    assert service.redeem(first.token, event_id="first-email").ledger_accepted

    second = service.issue("SHIP-1", pickup_id="pickup-2", short_code="CODE02")
    assert second.code.generation == 2

    replay = service.redeem(first.token, event_id="replay-email")
    assert replay.signature_valid
    assert not replay.ledger_accepted
    assert replay.reason == "already-redeemed"

    assert service.redeem(second.token, event_id="second-email").ledger_accepted


def test_old_signing_algorithm_still_verifies():
    service = PickupService(
        PickupCodec(
            "secret-key",
            salt=b"pickup-test",
            signer_kwargs={"digest_method": hashlib.sha256},
            fallback_signers=[{"digest_method": hashlib.sha1}],
        )
    )
    issued = service.issue("SHIP-3", pickup_id="pickup-legacy", short_code="LEGACY")

    legacy_codec = PickupCodec(
        "secret-key",
        salt=b"pickup-test",
        signer_kwargs={"digest_method": hashlib.sha1},
    )
    legacy_token = legacy_codec.dumps(issued.code)

    check = service.verify(legacy_token)
    assert check.signature_valid
    assert check.age_valid

    decision = service.redeem(legacy_token, event_id="legacy-email")
    assert decision.ledger_accepted


def test_duplicate_issue_and_cancel_events_are_idempotent():
    ledger = PickupLedger()
    first = ledger.issue(
        "SHIP-1", pickup_id="pickup-1", short_code="CODE01", event_id="issue-1"
    )
    again = ledger.issue(
        "SHIP-1", pickup_id="pickup-1", short_code="CODE01", event_id="issue-1"
    )
    assert first.applied
    assert not first.duplicate
    assert again.duplicate
    assert not again.applied

    snapshot = ledger.snapshot("SHIP-1")
    assert snapshot is not None
    assert snapshot.generation == 1
    assert len(ledger.events("SHIP-1")) == 1

    cancel = ledger.cancel("SHIP-1", event_id="cancel-1")
    cancel_again = ledger.cancel("SHIP-1", event_id="cancel-1")
    assert cancel.applied
    assert cancel_again.duplicate
    assert len(ledger.events("SHIP-1")) == 2
    assert ledger.snapshot("SHIP-1").current_pickup_id is None


def test_replayed_old_events_do_not_cancel_the_new_generation(service):
    service.issue(
        "SHIP-1", pickup_id="pickup-1", short_code="CODE01", event_id="issue-1"
    )
    service.cancel("SHIP-1", event_id="cancel-1")
    new = service.reissue(
        "SHIP-1", pickup_id="pickup-2", short_code="CODE02", event_id="reissue-1"
    )

    replayed_cancel = service.cancel("SHIP-1", event_id="cancel-1")
    assert replayed_cancel.duplicate

    replayed_issue = service.issue(
        "SHIP-1", pickup_id="pickup-1", short_code="CODE01", event_id="issue-1"
    )
    assert replayed_issue.duplicate

    snapshot = service.snapshot("SHIP-1")
    assert snapshot is not None
    assert snapshot.current_pickup_id == "pickup-2"
    assert snapshot.generation == 2
    assert service.redeem(new.token, event_id="new-email").ledger_accepted


def test_event_id_reuse_with_different_payload_is_rejected():
    ledger = PickupLedger()
    ledger.issue("SHIP-1", pickup_id="pickup-1", short_code="CODE01", event_id="e-1")

    with pytest.raises(PickupLedgerError):
        ledger.issue(
            "SHIP-1", pickup_id="pickup-2", short_code="CODE02", event_id="e-1"
        )


def test_expired_token_keeps_signature_fact_but_cannot_release(freeze):
    service = PickupService(PickupCodec("secret-key", salt=b"pickup-test"), max_age=60)
    issued = service.issue("SHIP-1", pickup_id="pickup-1", short_code="CODE01")
    freeze.tick(timedelta(seconds=61))

    check = service.verify(issued.token)
    assert check.signature_valid
    assert not check.age_valid
    assert check.reason == "expired"
    assert check.code is not None
    assert check.code.pickup_id == "pickup-1"

    decision = service.redeem(issued.token, event_id="expired-email")
    assert decision.signature_valid
    assert not decision.age_valid
    assert not decision.ledger_accepted
    assert decision.reason == "expired"

    snapshot = service.snapshot("SHIP-1")
    assert snapshot is not None
    assert snapshot.current_pickup_id == "pickup-1"
    assert len(snapshot.events) == 1

    fresh = service.issue("SHIP-1", pickup_id="pickup-2", short_code="CODE02")
    assert service.redeem(fresh.token, event_id="fresh-email").ledger_accepted


def test_tampered_token_is_rejected_without_touching_the_ledger(service):
    issued = service.issue("SHIP-1", pickup_id="pickup-1", short_code="CODE01")
    tampered = issued.token[:-1] + ("A" if issued.token[-1] != "A" else "B")

    decision = service.redeem(tampered, event_id="tampered-email")
    assert not decision.signature_valid
    assert not decision.age_valid
    assert not decision.ledger_accepted
    assert decision.reason == "bad-signature"

    snapshot = service.snapshot("SHIP-1")
    assert snapshot is not None
    assert snapshot.current_pickup_id == "pickup-1"
    assert len(snapshot.events) == 1

    assert service.redeem(issued.token, event_id="good-email").ledger_accepted


def test_pickup_payload_validation():
    with pytest.raises(BadPayload):
        PickupCode.from_payload([])

    with pytest.raises(BadPayload):
        PickupCode.from_payload(
            {
                "shipment_id": "SHIP-1",
                "pickup_id": "pickup-1",
                "generation": 1,
                "short_code": "CODE01",
                "issued_at": "not-an-int",
            }
        )


def test_public_exports():
    import itsdangerous

    assert itsdangerous.PickupCodec is PickupCodec
    assert itsdangerous.PickupLedger is PickupLedger
    assert itsdangerous.PickupService is PickupService
