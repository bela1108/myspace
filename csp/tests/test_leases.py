from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from csp.leases import (
    GLOBAL_ONLY,
    LEASE_APPLIED,
    LEASE_EXPIRED,
    LEASE_NOT_STARTED,
    LEASE_SUPERSEDED,
    LEASE_TENANT_MISMATCH,
    NO_LEASES,
    TENANT_UNMARKED,
    Lease,
    StaticLeaseProvider,
    as_utc,
    evaluate_leases,
    utc_now,
)

T0 = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)


def make_lease(**overrides: object) -> Lease:
    defaults = {
        "lease_id": "TA-0001",
        "tenant": "tenant-a",
        "directive": "style-src",
        "sources": ("cdn.example.com",),
        "valid_from": T0 - timedelta(days=1),
        "valid_until": T0 + timedelta(days=1),
        "granted_against_generation": 7,
    }
    defaults.update(overrides)
    return Lease(**defaults)  # type: ignore[arg-type]


def test_lease_validates_required_fields() -> None:
    with pytest.raises(ValueError, match="lease_id"):
        make_lease(lease_id="")
    with pytest.raises(ValueError, match="tenant"):
        make_lease(tenant="")
    with pytest.raises(ValueError, match="directive"):
        make_lease(directive="")
    with pytest.raises(ValueError, match="sources"):
        make_lease(sources=())
    with pytest.raises(ValueError, match="valid_until"):
        make_lease(valid_until=T0 - timedelta(days=2))


def test_lease_is_frozen_and_normalizes_sources() -> None:
    lease = make_lease(sources=["cdn.example.com", "fonts.example.com"])
    assert lease.source_tuple == ("cdn.example.com", "fonts.example.com")
    with pytest.raises(Exception):
        lease.tenant = "tenant-b"  # type: ignore[misc]


def test_evaluate_applies_matching_lease() -> None:
    lease = make_lease()
    result = evaluate_leases([lease], tenant="tenant-a", at=T0)

    assert result.reason == LEASE_APPLIED
    assert result.update == {"style-src": ("cdn.example.com",)}
    decision = result.decisions[0]
    assert decision.applied is True
    assert decision.reason == LEASE_APPLIED
    assert decision.lease_id == "TA-0001"
    assert decision.granted_against_generation == 7


def test_evaluate_unmarked_tenant_skips_all_leases() -> None:
    result = evaluate_leases([make_lease()], tenant=None, at=T0)

    assert result.reason == TENANT_UNMARKED
    assert result.update == {}
    assert result.decisions == ()


def test_evaluate_without_leases() -> None:
    result = evaluate_leases([], tenant="tenant-a", at=T0)

    assert result.reason == NO_LEASES
    assert result.update == {}


def test_evaluate_tenant_mismatch_is_recorded_but_not_applied() -> None:
    result = evaluate_leases([make_lease(tenant="tenant-b")], tenant="tenant-a", at=T0)

    assert result.reason == GLOBAL_ONLY
    assert result.update == {}
    decision = result.decisions[0]
    assert decision.applied is False
    assert decision.reason == LEASE_TENANT_MISMATCH


def test_evaluate_expired_lease_is_rejected_even_while_response_generates() -> None:
    # The lease expires exactly at T0. A response generated at T0 must use
    # the global policy because validity ends at (and excludes) valid_until.
    expired = make_lease(lease_id="TA-EXPIRED", valid_until=T0)
    result = evaluate_leases([expired], tenant="tenant-a", at=T0)

    assert result.reason == GLOBAL_ONLY
    assert result.update == {}
    assert result.decisions[0].reason == LEASE_EXPIRED
    assert result.decisions[0].applied is False


def test_evaluate_not_yet_valid_lease_is_rejected() -> None:
    future = make_lease(lease_id="TA-FUTURE", valid_from=T0 + timedelta(minutes=1))
    result = evaluate_leases([future], tenant="tenant-a", at=T0)

    assert result.update == {}
    assert result.decisions[0].reason == LEASE_NOT_STARTED


def test_evaluate_boundary_just_before_expiry_still_applies() -> None:
    lease = make_lease(valid_until=T0)
    result = evaluate_leases([lease], tenant="tenant-a", at=T0 - timedelta(seconds=1))

    assert result.reason == LEASE_APPLIED
    assert result.update == {"style-src": ("cdn.example.com",)}


def test_evaluate_first_valid_lease_per_directive_wins() -> None:
    first = make_lease(lease_id="TA-1", sources=("first.example.com",))
    second = make_lease(lease_id="TA-2", sources=("second.example.com",))
    other_directive = make_lease(lease_id="TA-3", directive="img-src", sources=("img.example.com",))

    result = evaluate_leases([first, second, other_directive], tenant="tenant-a", at=T0)

    assert result.update == {
        "style-src": ("first.example.com",),
        "img-src": ("img.example.com",),
    }
    reasons = {decision.lease_id: decision.reason for decision in result.decisions}
    assert reasons == {
        "TA-1": LEASE_APPLIED,
        "TA-2": LEASE_SUPERSEDED,
        "TA-3": LEASE_APPLIED,
    }


def test_evaluate_uses_single_timestamp_for_every_decision() -> None:
    # Both leases expire at T0. Even if evaluation iterated slowly past the
    # boundary, the externally supplied timestamp keeps the verdict stable.
    leases = [
        make_lease(lease_id="TA-1", directive="style-src", valid_until=T0),
        make_lease(lease_id="TA-2", directive="img-src", valid_until=T0),
    ]
    result = evaluate_leases(leases, tenant="tenant-a", at=T0)

    assert all(decision.reason == LEASE_EXPIRED for decision in result.decisions)


def test_naive_datetimes_are_interpreted_as_utc() -> None:
    naive_lease = make_lease(
        valid_from=datetime(2026, 12, 2, 12, 0, 0),
        valid_until=datetime(2026, 12, 4, 12, 0, 0),
    )
    result = evaluate_leases([naive_lease], tenant="tenant-a", at=T0)

    assert result.reason == LEASE_APPLIED
    assert as_utc(naive_lease.valid_from).tzinfo == timezone.utc


def test_clock_rollback_does_not_change_emitted_record() -> None:
    lease = make_lease(valid_until=T0)
    emitted = evaluate_leases([lease], tenant="tenant-a", at=T0)

    # The test machine's clock moves backwards after the response was emitted.
    earlier = T0 - timedelta(hours=1)
    replayed = evaluate_leases([lease], tenant="tenant-a", at=earlier)

    assert emitted.decisions[0].reason == LEASE_EXPIRED
    assert replayed.decisions[0].reason == LEASE_APPLIED
    # The already-emitted record stays immutable.
    assert emitted.decisions[0].reason == LEASE_EXPIRED


def test_static_lease_provider_filters_by_tenant() -> None:
    provider = StaticLeaseProvider(
        [
            make_lease(lease_id="TA-A", tenant="tenant-a"),
            make_lease(lease_id="TA-B", tenant="tenant-b"),
        ]
    )

    leases = provider.get_leases(request=object(), tenant="tenant-a", at=T0)  # type: ignore[arg-type]

    assert [lease.lease_id for lease in leases] == ["TA-A"]


def test_utc_now_is_timezone_aware() -> None:
    now = utc_now()
    assert now.tzinfo is not None
    assert now.utcoffset() == timedelta(0)
