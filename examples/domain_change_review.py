#!/usr/bin/env python3
#
# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

"""Local reproduction for domain change drafts and review protection.

The demo builds two versioned zones:

1. An ordinary relative A-record addition is reviewed by its business group
   and published immediately.
2. A same-owner A-record change is pre-reviewed against a fixed version.
   Another transaction then adds a delegation at that same owner and changes
   the zone serial.  The old review is stale, the commit returns an external
   diff and a new delegation review, and publication proceeds only after the
   independent delegation group approves the re-review.

Run from a checkout with::

    python examples/domain_change_review.py
"""

from __future__ import annotations

import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

import dns.changecontrol as changecontrol
import dns.name
import dns.rdataset
import dns.versioned

ORIGIN = "example."
POLICY = changecontrol.PermissionPolicy(
    {
        "example.": "dns-zone-team",
        "app.example.": "app-team",
        "www.example.": "web-team",
    },
    delegation_group="delegation-review",
    operations_group="dns-operations-review",
)


def build_zone() -> dns.versioned.Zone:
    """Build the initial version used by both reproduction scenarios."""
    zone = dns.versioned.Zone(ORIGIN)
    with zone.writer() as txn:
        txn.replace(
            dns.name.empty,
            dns.rdataset.from_text(
                "IN",
                "SOA",
                300,
                "ns1.example. hostmaster.example. 2026120301 7200 3600 1209600 300",
            ),
        )
        txn.replace(
            dns.name.empty,
            dns.rdataset.from_text("IN", "NS", 300, "ns1.example."),
        )
        txn.add(
            "ns1.example.",
            dns.rdataset.from_text("IN", "A", 300, "192.0.2.1"),
        )
        txn.add(
            "app.example.",
            dns.rdataset.from_text("IN", "A", 300, "192.0.2.20"),
        )
        txn.add(
            "www.example.",
            dns.rdataset.from_text("IN", "A", 300, "192.0.2.10"),
        )
    return zone


def addresses(zone: dns.versioned.Zone, owner: str) -> list[str]:
    rdataset = zone.get_rdataset(owner, dns.rdatatype.A)
    if rdataset is None:
        return []
    return sorted(rdata.to_text(origin=ORIGIN, relativize=False) for rdata in rdataset)


def reproduce_ordinary_address() -> None:
    print("== Scenario 1: ordinary address is published ==")
    zone = build_zone()
    service = changecontrol.ChangeControlService(zone, POLICY)
    draft = changecontrol.ChangeDraft(changecontrol.Principal("app-bot", {"app-team"}))
    draft.add_rdata("app", "A", 300, "192.0.2.30")

    report = service.pre_review(draft)
    print(
        f"base version: id={report.base_ref.version_id} serial={report.base_ref.serial}"
    )
    print(report.diff.to_text(ORIGIN))
    assert not report.evaluation.requirements

    result = service.commit(draft, report)
    assert result.committed
    print("published A records:", addresses(zone, "app.example."))
    assert addresses(zone, "app.example.") == ["192.0.2.20", "192.0.2.30"]
    print()


def reproduce_delegation_rereview() -> None:
    print("== Scenario 2: new delegation at the same owner requires re-review ==")
    zone = build_zone()
    service = changecontrol.ChangeControlService(zone, POLICY)

    draft = changecontrol.ChangeDraft(changecontrol.Principal("web-bot", {"web-team"}))
    draft.delete_rdata("www", "A", "192.0.2.10")
    draft.add_rdata("www", "A", 300, "192.0.2.11")
    old_review = service.pre_review(draft)
    print(
        "pre-review base: "
        f"id={old_review.base_ref.version_id} serial={old_review.base_ref.serial}"
    )
    print("draft diff against the fixed base version:")
    print(old_review.diff.to_text(ORIGIN))
    assert not old_review.evaluation.requirements

    # A second zone version is published by the DNS delegation team.
    with zone.writer() as txn:
        txn.replace(
            "www.example.",
            dns.rdataset.from_text("IN", "NS", 300, "ns1.www.example."),
        )
        txn.add(
            "ns1.www.example.",
            dns.rdataset.from_text("IN", "A", 300, "192.0.2.100"),
        )
        txn.update_serial(2, relative=False)

    current_ref = service.read_current_snapshot()[0]
    print(f"current version: id={current_ref.version_id} serial={current_ref.serial}")
    assert old_review.base_ref != current_ref

    try:
        service.commit(draft, old_review)
    except changecontrol.StaleChangeBase as stale:
        print("commit detected a version change; external diff:")
        print(stale.diff.to_text(ORIGIN))
        groups = [
            requirement.group for requirement in stale.review.evaluation.requirements
        ]
        print("re-review required groups:", groups)
        assert groups == ["delegation-review"]

        try:
            service.commit(draft, stale.review)
        except changecontrol.ReviewRequired as exc:
            print("commit blocked before independent approval:", exc)

        service.approve(
            stale.review,
            changecontrol.Principal("delegation-admin", {"delegation-review"}),
            comment="new inherited delegation reviewed",
        )
        result = service.commit(draft, stale.review)
        assert result.committed
    else:  # pragma: no cover - the demo must hit the stale path
        raise AssertionError("expected StaleChangeBase")

    print("final www A records:", addresses(zone, "www.example."))
    www_ns = zone.get_rdataset("www.example.", dns.rdatatype.NS)
    assert www_ns is not None
    print("final www NS records:", [rdata.to_text(ORIGIN, False) for rdata in www_ns])
    assert addresses(zone, "www.example.") == ["192.0.2.11"]
    assert zone.get_soa().serial == 2

    serial_before_rollback = zone.get_soa().serial
    with zone.writer() as txn:
        rollback_draft = changecontrol.ChangeDraft(
            changecontrol.Principal("web-bot", {"web-team"})
        )
        rollback_draft.add_rdata("www.example.", "A", 300, "192.0.2.99")
        rollback_draft.apply(txn, zone)
        txn.rollback()

    assert zone.get_soa().serial == serial_before_rollback == 2
    assert addresses(zone, "www.example.") == ["192.0.2.11"]
    print("rollback left serial at", zone.get_soa().serial)
    print()


def main() -> int:
    reproduce_ordinary_address()
    reproduce_delegation_rereview()
    print("Domain change review reproduction completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
