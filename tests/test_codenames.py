"""Focused tests for quarterly, purpose-scoped codename selection."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging

from pythonjsonlogger import defaults
from pythonjsonlogger.codenames import (
    CodenameFilter,
    CodenameJsonFormatter,
    CodenameSelector,
    InternalAuditBridge,
    KeyRing,
    PrivateIdentifier,
    Quarter,
    parse_codename,
)


def at(year: int, month: int, day: int, hour: int = 0, minute: int = 0, second: int = 0):
    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)


def make_selector(*, audit: bool = True, bridge: InternalAuditBridge | None = None):
    keyring = KeyRing()
    q1 = keyring.add_material(b"q1-secret", purpose="alerts", period=Quarter(2026, 1), key_id="q1")
    keyring.rotate(
        "alerts",
        at=Quarter(2026, 2).start,
        secret=b"q2-secret",
        key_id="q2",
    )
    selector = CodenameSelector(
        keyring,
        purpose="alerts",
        audit=audit,
        bridge=bridge,
    )
    return keyring, q1, selector


def test_selection_uses_event_date_and_purpose():
    keyring, _, selector = make_selector()
    q1_event = at(2026, 1, 15, 12)
    q2_event = at(2026, 4, 1, 0, 0, 1)

    first = selector.select("incident-actor-1", event_at=q1_event)
    first_again = selector.select("incident-actor-1", event_at=q1_event)
    second = selector.select("incident-actor-1", event_at=q2_event)
    other_purpose = CodenameSelector(keyring, purpose="billing").select(
        "incident-actor-1", event_at=q1_event
    )

    assert first.attributable is True
    assert first.code == first_again.code
    assert first.period == Quarter(2026, 1)
    assert second.period == Quarter(2026, 2)
    assert first.code != second.code
    assert first.code != other_purpose.code
    assert parse_codename(first.code)[2] == Quarter(2026, 1)


def test_rotation_does_not_make_old_code_usable_as_new_code():
    keyring, q1, selector = make_selector()
    old_code = selector.select("actor-1", event_at=at(2026, 3, 31, 23, 59, 59)).code

    decision_as_old = selector.external_decision(old_code, event_at=at(2026, 3, 31, 23, 59, 59))
    decision_as_new = selector.external_decision(old_code, event_at=Quarter(2026, 2).start)
    new_code = selector.select("actor-1", event_at=Quarter(2026, 2).start).code

    assert decision_as_old.accepted is True
    assert decision_as_new.accepted is False
    assert decision_as_new.reason == "period_mismatch"
    assert old_code != new_code
    assert q1.valid_until == Quarter(2026, 2).start
    assert keyring.get("q1").status == "retired"


def test_late_pre_boundary_event_keeps_old_codename_after_rotation():
    _, _, selector = make_selector()
    before = at(2026, 3, 31, 23, 59, 59)
    old_code = selector.select("actor-2", event_at=before).code

    # Processing happens after the quarterly boundary, but the event date does not.
    after_rotation = selector.select("actor-2", event_at=before, now=at(2026, 4, 2, 9))

    assert after_rotation.code == old_code
    assert after_rotation.key_id == "q1"
    assert after_rotation.period == Quarter(2026, 1)


def test_same_person_in_different_quarters_is_not_correlated():
    keyring = KeyRing()
    keyring.add_material(b"same-material", purpose="people", period=Quarter(2026, 1), key_id="s1")
    keyring.rotate("people", at=Quarter(2026, 2).start, secret=b"same-material", key_id="s2")
    selector = CodenameSelector(keyring, purpose="people")

    q1 = selector.select("person-7", event_at=at(2026, 2, 1))
    q2 = selector.select("person-7", event_at=at(2026, 5, 1))

    assert q1.code != q2.code
    assert q1.key_id != q2.key_id
    assert selector.external_accepts(q1.code, event_at=at(2026, 5, 1)) is False


def test_lost_key_produces_deterministic_searchable_but_unattributable_entry():
    bridge = InternalAuditBridge(max_entries=8)
    keyring, q1, selector = make_selector(bridge=bridge)
    event = at(2026, 3, 20, 10)
    attributable = selector.select("person-secret", event_at=event)
    old_entry = selector.lookup(attributable.code)
    assert old_entry is not None
    assert old_entry.subject == "person-secret"

    selector.revoke_key(q1.key_id)
    lost = selector.select("person-secret", event_at=event)
    lost_again = selector.select("person-secret", event_at=event)
    lost_entry = selector.lookup(lost.code)

    assert lost.attributable is False
    assert lost.status == "unattributable"
    assert lost.code.startswith("anon1.")
    assert lost.code == lost_again.code
    assert "person-secret" not in repr(lost)
    assert "person-secret" not in str(lost)
    assert "person-secret" not in json.dumps(lost.as_dict())
    assert lost_entry is not None
    assert lost_entry.subject is None
    assert lost_entry.attributable is False
    assert selector.lookup(attributable.code).subject is None


def test_audit_bridge_is_bounded_and_expires():
    clock = [100.0]
    bridge = InternalAuditBridge(max_entries=2, ttl=30, clock=lambda: clock[0])
    keyring, _, selector = make_selector(bridge=bridge)

    outcomes = [
        selector.select("subject-" + str(index), event_at=at(2026, 1, 10)) for index in range(3)
    ]
    assert len(bridge) == 2
    assert bridge.lookup(outcomes[0].code) is None
    assert bridge.lookup(outcomes[-1].code) is not None

    clock[0] += 31
    assert bridge.lookup(outcomes[-1].code) is None


def test_filter_and_formatter_honor_late_event_date_and_remove_private_subject():
    _, _, selector = make_selector()
    expected = selector.select("event-subject", event_at=at(2026, 3, 31, 23, 59)).code

    formatter = CodenameJsonFormatter(selector=selector, subject_field="event_private_id")
    record = logging.makeLogRecord(
        {
            "msg": "late alert",
            "created": at(2026, 4, 3, 12).timestamp(),
            "event_at": at(2026, 3, 31, 23, 59),
            "event_private_id": PrivateIdentifier("event-subject"),
        }
    )

    payload = json.loads(formatter.format(record))
    assert payload["codename"] == expected
    assert "event-subject" not in json.dumps(payload)
    assert "event_private_id" not in payload
    assert payload["codename_attributable"] is True


def test_filter_snapshot_wins_over_later_key_rotation():
    keyring, _, selector = make_selector()
    record = logging.makeLogRecord(
        {
            "msg": "alert",
            "created": at(2026, 3, 31, 23, 59).timestamp(),
            "event_private_id": PrivateIdentifier("snapshot-subject"),
        }
    )
    filter_ = CodenameFilter(selector=selector)
    filter_.filter(record)
    snapshot_code = record.codename

    keyring.rotate("alerts", at=Quarter(2026, 2).start, secret=b"unrelated", key_id="q3")
    formatter = CodenameJsonFormatter(selector=selector)
    payload = json.loads(formatter.format(record))

    assert payload["codename"] == snapshot_code


def test_private_values_never_reach_format_fallback():
    marked = PrivateIdentifier("event-private-secret")
    assert defaults.unknown_default(marked) == "[private-identifier]"

    class UnmarkedHolder:
        event_private_id = "event-private-secret"

    assert defaults.unknown_default(UnmarkedHolder()) == "[private-identifier]"

    formatter = CodenameJsonFormatter()
    record = logging.makeLogRecord(
        {
            "msg": "fallback",
            "created": at(2026, 1, 1).timestamp(),
            "event_private_id": PrivateIdentifier("event-private-secret"),
            "blob": marked,
        }
    )
    payload = json.loads(formatter.format(record))
    rendered = json.dumps(payload)

    assert "event-private-secret" not in rendered
    assert payload["blob"] == "[private-identifier]"


def test_unattributable_code_is_rejected_for_external_presentation():
    _, _, selector = make_selector()
    unknown = selector.select("person", event_at=at(2026, 9, 1))
    assert unknown.attributable is False
    decision = selector.external_decision(unknown.code, event_at=at(2026, 9, 1))
    assert decision.accepted is False
    assert decision.reason == "unattributable"


def test_default_subject_aliases_are_removed_from_output():
    _, _, selector = make_selector()
    formatter = CodenameJsonFormatter(selector=selector)
    record = logging.makeLogRecord(
        {
            "msg": "alias",
            "created": at(2026, 1, 12).timestamp(),
            "private_id": "alias-secret",
        }
    )
    payload = json.loads(formatter.format(record))
    assert "alias-secret" not in json.dumps(payload)
    assert "private_id" not in payload
    assert payload["codename_status"] == "attributable"


def test_direct_keyring_revocation_removes_existing_attribution():
    bridge = InternalAuditBridge(max_entries=8)
    keyring, q1, selector = make_selector(bridge=bridge)
    event = at(2026, 2, 20)
    outcome = selector.select("direct-revoke-subject", event_at=event)
    assert selector.lookup(outcome.code).subject == "direct-revoke-subject"

    keyring.revoke(q1.key_id)
    entry = selector.lookup(outcome.code)
    assert entry is not None
    assert entry.subject is None
    assert entry.attributable is False
