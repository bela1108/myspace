from datetime import datetime
from datetime import timedelta
from datetime import timezone

import pytest
from itsdangerous import AuditStatus
from itsdangerous import EntitlementExpired
from itsdangerous import EntitlementPolicyRejected
from itsdangerous import EntitlementSerializer
from itsdangerous import ManualClock
from itsdangerous import PolicyBounds
from itsdangerous import RejectionCategory
from itsdangerous import TimedSerializer
from itsdangerous import ValidityPolicy

DAY = 86400
SUNSET = "2026-02-01T00:00:00+00:00"

V1 = ValidityPolicy(version=1, valid_for=30 * DAY, sunset_at=SUNSET)
V2 = ValidityPolicy(version=2, valid_for=60 * DAY, sunset_at=SUNSET)


def _at(day_offset: int) -> str:
    """A local business timestamp relative to the sunset date."""
    sunset = datetime.fromisoformat(SUNSET)
    return (sunset + timedelta(days=day_offset)).astimezone(timezone.utc).isoformat()


def test_three_tickets_hit_valid_natural_expiry_and_sunset() -> None:
    clock = ManualClock(_at(-10))
    serializer = EntitlementSerializer("secret-key", policy=V1, clock=clock)

    clock.set(_at(-10))
    valid_ticket = serializer.dumps({"download": "report-a"})

    clock.set(_at(-40))
    natural_ticket = serializer.dumps({"download": "report-b"})

    clock.set(_at(-10))
    sunset_ticket = serializer.dumps({"download": "report-c"})

    # Still inside the 30 day window, before the full sunset.
    clock.set(_at(-9))
    assert serializer.loads(valid_ticket) == {"download": "report-a"}
    valid_audit = serializer.audit(valid_ticket)
    assert valid_audit.status is AuditStatus.VALID
    assert valid_audit.natural_expired is False
    assert valid_audit.sunset_reached is False

    # 31 days after issuance, still before the sunset: natural expiry.
    natural_audit = serializer.audit(natural_ticket)
    assert natural_audit.status is AuditStatus.NATURAL_EXPIRED
    assert natural_audit.natural_expired is True
    assert natural_audit.sunset_reached is False

    with pytest.raises(EntitlementExpired) as natural_exc:
        serializer.loads(natural_ticket)

    assert natural_exc.value.category is RejectionCategory.EXPIRED

    # Eleven days after issuance but one day after the full sunset: the
    # validity window is still open, the whole feature is offline.
    clock.set(_at(1))
    sunset_audit = serializer.audit(sunset_ticket)
    assert sunset_audit.status is AuditStatus.SUNSET
    assert sunset_audit.natural_expired is False
    assert sunset_audit.sunset_reached is True

    with pytest.raises(EntitlementExpired) as sunset_exc:
        serializer.loads(sunset_ticket)

    # The two audit states differ, but the caller only sees one category
    # and the same message for both time-based outcomes.
    assert sunset_exc.value.category is RejectionCategory.EXPIRED
    assert str(sunset_exc.value) == str(natural_exc.value) == "Entitlement expired"
    assert sunset_audit.status is not natural_audit.status


def test_policy_switch_does_not_resurrect_an_old_ticket() -> None:
    clock = ManualClock(_at(-40))
    old_serializer = EntitlementSerializer("secret-key", policy=V1, clock=clock)
    old_ticket = old_serializer.dumps({"download": "old"})

    clock.set(_at(-9))
    assert old_serializer.audit(old_ticket).status is AuditStatus.NATURAL_EXPIRED

    # The live policy is now more generous: 60 days instead of 30.
    new_serializer = EntitlementSerializer(
        "secret-key", policy=V2, policies=[V1, V2], clock=clock
    )
    old_audit = new_serializer.audit(old_ticket)
    assert old_audit.status is AuditStatus.NATURAL_EXPIRED
    assert old_audit.policy_version == 1
    assert old_audit.pinned_valid_for == 30 * DAY
    assert old_audit.valid_for == 30 * DAY

    # A ticket actually issued under the new policy can use the longer window.
    clock.set(_at(-60))
    new_ticket = new_serializer.dumps({"download": "new"})
    clock.set(_at(-9))
    assert new_serializer.loads(new_ticket) == {"download": "new"}
    new_audit = new_serializer.audit(new_ticket)
    assert new_audit.status is AuditStatus.VALID
    assert new_audit.policy_version == 2
    assert new_audit.valid_for == 60 * DAY


def test_current_bounds_can_retire_an_otherwise_valid_version() -> None:
    clock = ManualClock(_at(-10))
    serializer = EntitlementSerializer("secret-key", policy=V1, clock=clock)
    ticket = serializer.dumps({"download": "report"})

    clock.set(_at(-9))
    assert serializer.audit(ticket).status is AuditStatus.VALID

    bounded = EntitlementSerializer(
        "secret-key",
        policy=V2,
        policies=[V1, V2],
        bounds=PolicyBounds(min_version=2),
        clock=clock,
    )
    audit = bounded.audit(ticket)
    assert audit.status is AuditStatus.POLICY_REJECTED

    with pytest.raises(EntitlementPolicyRejected) as exc_info:
        bounded.loads(ticket)

    assert exc_info.value.category is RejectionCategory.POLICY


def test_registered_policy_drift_is_rejected_not_reinterpreted() -> None:
    clock = ManualClock(_at(-40))
    issuer = EntitlementSerializer("secret-key", policy=V1, clock=clock)
    ticket = issuer.dumps({"download": "old"})

    # Same version number, different limits: never silently apply the new
    # limits to a ticket that was signed with the old limits.
    drifted = EntitlementSerializer(
        "secret-key",
        policy=V2,
        policies=[ValidityPolicy(version=1, valid_for=60 * DAY, sunset_at=SUNSET)],
        clock=clock,
    )
    audit = drifted.audit(ticket)
    assert audit.status is AuditStatus.POLICY_REJECTED
    assert "registered" in audit.reason


def test_legacy_plain_tokens_upgrade_only_at_loads_entry_point() -> None:
    clock = ManualClock(_at(-40))
    legacy = TimedSerializer("secret-key", signer_kwargs={"clock": clock})
    legacy_ticket = legacy.dumps({"download": "legacy"})

    serializer = EntitlementSerializer("secret-key", policy=V1, clock=clock)
    audit = serializer.audit(legacy_ticket)
    assert audit.status is AuditStatus.VALID
    assert audit.legacy is True
    assert audit.upgraded is True
    assert audit.policy_version == 1
    assert serializer.loads(legacy_ticket) == {"download": "legacy"}

    # Opting out of the upgrade keeps the historical token unusable here.
    with pytest.raises(EntitlementPolicyRejected) as exc_info:
        serializer.loads(legacy_ticket, upgrade_legacy=False)

    assert exc_info.value.category is RejectionCategory.POLICY

    # The plain timed serializer still handles its own historical token.
    assert legacy.loads(legacy_ticket, max_age=None) == {"download": "legacy"}

    # Let the legacy token outlive the current validity window, before sunset.
    clock.set(_at(-9))
    expired = serializer.audit(legacy_ticket)
    assert expired.status is AuditStatus.NATURAL_EXPIRED
    assert expired.legacy is True


def test_natural_expiry_and_sunset_use_independent_clocks() -> None:
    age_clock = ManualClock(_at(-10))
    sunset_clock = ManualClock(_at(-10))
    serializer = EntitlementSerializer(
        "secret-key", policy=V1, clock=age_clock, sunset_clock=sunset_clock
    )
    ticket = serializer.dumps({"download": "report"})

    # The validity clock is still young, but the sunset clock says the
    # archive is fully offline.
    age_clock.set(_at(-9))
    sunset_clock.set(_at(1))
    assert serializer.audit(ticket).status is AuditStatus.SUNSET

    # Reverse it: the archive is not yet at sunset, but the validity
    # window has run out.
    age_clock.set(_at(21))
    sunset_clock.set(_at(-9))
    audit = serializer.audit(ticket)
    assert audit.status is AuditStatus.NATURAL_EXPIRED
    assert audit.sunset_reached is False


def test_manual_clock_advance_and_return_timestamp() -> None:
    clock = ManualClock(_at(-10))
    serializer = EntitlementSerializer("secret-key", policy=V1, clock=clock)
    ticket = serializer.dumps({"download": "report"})
    clock.advance(DAY)

    payload, issued_at = serializer.loads(ticket, return_timestamp=True)
    assert payload == {"download": "report"}
    assert issued_at == datetime.fromisoformat(_at(-10)).astimezone(timezone.utc)
