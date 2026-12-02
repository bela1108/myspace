# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import pytest

import dns.btreezone
import dns.changecontrol as changecontrol
import dns.name
import dns.rdataset
import dns.rdatatype
import dns.versioned
import dns.zone

ORIGIN = dns.name.from_text("example.")

POLICY = changecontrol.PermissionPolicy(
    {
        "example.": "dns-zone-team",
        "app.example.": "app-team",
        "www.example.": "web-team",
        "merge.example.": "merge-team",
        "gone.example.": "gone-team",
        "deleg.example.": "deleg-team",
    },
    delegation_group="delegation-review",
    operations_group="dns-operations-review",
)


def make_zone(zone_factory=dns.versioned.Zone, relativize: bool = True):
    zone = zone_factory("example.", relativize=relativize)
    apex = dns.name.empty if relativize else ORIGIN
    with zone.writer() as txn:
        txn.replace(
            apex,
            dns.rdataset.from_text(
                "IN",
                "SOA",
                300,
                "ns1.example. hostmaster.example. 2026120301 7200 3600 1209600 300",
            ),
        )
        txn.replace(
            apex,
            dns.rdataset.from_text("IN", "NS", 300, "ns1.example."),
        )
        txn.add(
            "ns1.example.",
            dns.rdataset.from_text("IN", "A", 300, "192.0.2.1"),
        )
        txn.add(
            "www.example.",
            dns.rdataset.from_text("IN", "A", 300, "192.0.2.10"),
        )
        txn.add(
            "app.example.",
            dns.rdataset.from_text("IN", "A", 300, "192.0.2.20"),
        )
        txn.add(
            "merge.example.",
            dns.rdataset.from_text("IN", "A", 300, "192.0.2.1"),
        )
        txn.add(
            "gone.example.",
            dns.rdataset.from_text("IN", "A", 300, "192.0.2.4"),
        )
        txn.add(
            "gone.example.",
            dns.rdataset.from_text("IN", "TXT", 300, '"gone"'),
        )
    return zone


def addresses(zone, owner: str) -> list[str]:
    rdataset = zone.get_rdataset(owner, dns.rdatatype.A)
    if rdataset is None:
        return []
    return sorted(rdata.to_text() for rdata in rdataset)


@pytest.mark.parametrize(
    "zone_factory",
    [dns.zone.Zone, dns.versioned.Zone, dns.btreezone.Zone],
)
@pytest.mark.parametrize("relativize", [True, False])
def test_ordinary_relative_address_publishes(zone_factory, relativize):
    zone = make_zone(zone_factory, relativize)
    service = changecontrol.ChangeControlService(zone, POLICY)
    draft = changecontrol.ChangeDraft(changecontrol.Principal("app-bot", {"app-team"}))
    draft.add_rdata("app", "A", 300, "192.0.2.30")

    report = service.pre_review(draft)
    assert report.evaluation.authorized is True
    assert report.evaluation.requirements == ()
    assert report.diff.owners == (dns.name.from_text("app.example."),)

    result = service.commit(draft, report)
    assert result.committed is True
    assert addresses(zone, "app.example.") == ["192.0.2.20", "192.0.2.30"]


def test_rdata_merge_and_partial_delete():
    zone = make_zone()
    service = changecontrol.ChangeControlService(zone, POLICY)

    merge_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("merge-bot", {"merge-team"})
    )
    merge_draft.add_rdata("merge", "A", 300, "192.0.2.1", "192.0.2.2")
    report = service.pre_review(merge_draft)
    change = report.diff.changes[0]
    assert change.kind is changecontrol.ChangeKind.MODIFIED
    assert [rdata.to_text() for rdata in change.added_rdata] == ["192.0.2.2"]
    service.commit(merge_draft, report)
    assert addresses(zone, "merge.example.") == ["192.0.2.1", "192.0.2.2"]

    delete_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("merge-bot", {"merge-team"})
    )
    delete_draft.delete_rdata("merge", "A", "192.0.2.1")
    delete_report = service.pre_review(delete_draft)
    service.commit(delete_draft, delete_report)
    assert addresses(zone, "merge.example.") == ["192.0.2.2"]


def test_whole_node_delete_reports_every_rdataset():
    zone = make_zone()
    service = changecontrol.ChangeControlService(zone, POLICY)
    draft = changecontrol.ChangeDraft(
        changecontrol.Principal("gone-bot", {"gone-team"})
    )
    draft.delete_node("gone")

    report = service.pre_review(draft)
    assert {change.rdtype for change in report.diff.changes} == {
        dns.rdatatype.A,
        dns.rdatatype.TXT,
    }
    assert all(
        change.kind is changecontrol.ChangeKind.REMOVED
        for change in report.diff.changes
    )

    service.commit(draft, report)
    assert zone.get_node("gone.example.") is None
    assert zone.get_rdataset("gone.example.", dns.rdatatype.A) is None
    assert zone.get_rdataset("gone.example.", dns.rdatatype.TXT) is None


def test_owner_permission_is_evaluated_from_actual_owner():
    zone = make_zone()
    service = changecontrol.ChangeControlService(zone, POLICY)
    draft = changecontrol.ChangeDraft(
        changecontrol.Principal("other-team-bot", {"other-team"})
    )
    draft.add_rdata("www", "A", 300, "192.0.2.99")

    with pytest.raises(changecontrol.PermissionDenied):
        service.pre_review(draft)
    assert addresses(zone, "www.example.") == ["192.0.2.10"]


def test_delegation_type_requires_independent_review():
    zone = make_zone()
    service = changecontrol.ChangeControlService(zone, POLICY)
    draft = changecontrol.ChangeDraft(
        changecontrol.Principal("deleg-bot", {"deleg-team"})
    )
    draft.add_rdata("deleg", "NS", 300, "ns1.deleg.example.")

    report = service.pre_review(draft)
    assert report.evaluation.authorized is True
    requirement = report.evaluation.requirements[0]
    assert requirement.group == "delegation-review"
    assert requirement.kind is changecontrol.RequirementKind.DELEGATION
    assert requirement.independent is True

    with pytest.raises(changecontrol.ReviewRequired):
        service.commit(draft, report)

    with pytest.raises(changecontrol.PermissionDenied):
        service.approve(
            report,
            changecontrol.Principal("web-reviewer", {"web-team"}),
        )

    service.approve(
        report,
        changecontrol.Principal("delegation-reviewer", {"delegation-review"}),
        comment="delegation approved",
    )
    assert report.is_approved is True
    service.commit(draft, report)

    ns_rdataset = zone.get_rdataset("deleg.example.", dns.rdatatype.NS)
    assert ns_rdataset is not None
    assert [
        rdata.to_text(origin=ORIGIN, relativize=False) for rdata in ns_rdataset
    ] == ["ns1.deleg.example."]


def test_operations_record_requires_operations_review():
    zone = make_zone()
    service = changecontrol.ChangeControlService(zone, POLICY)
    draft = changecontrol.ChangeDraft(
        changecontrol.Principal("zone-ops-bot", {"dns-zone-team"})
    )
    draft.replace_rdata(
        "@",
        "SOA",
        300,
        "ns1.example. hostmaster.example. 3 7200 3600 1209600 300",
    )

    report = service.pre_review(draft)
    requirement = report.evaluation.requirements[0]
    assert requirement.group == "dns-operations-review"
    assert requirement.kind is changecontrol.RequirementKind.OPERATIONS

    with pytest.raises(changecontrol.ReviewRequired):
        service.commit(draft, report)

    service.approve(
        report,
        changecontrol.Principal("dns-operations-admin", {"dns-operations-review"}),
    )
    service.commit(draft, report)
    assert zone.get_soa().serial == 3


def test_inherited_delegation_applies_below_delegation_cut():
    zone = make_zone()
    with zone.writer() as txn:
        txn.replace(
            "sub.example.",
            dns.rdataset.from_text("IN", "NS", 300, "ns1.sub.example."),
        )
        txn.add(
            "host.sub.example.",
            dns.rdataset.from_text("IN", "A", 300, "192.0.2.50"),
        )
        txn.add(
            "host2.sub.example.",
            dns.rdataset.from_text("IN", "A", 300, "192.0.2.60"),
        )

    policy = changecontrol.PermissionPolicy(
        {
            "example.": "dns-zone-team",
            "sub.example.": "sub-team",
        }
    )
    service = changecontrol.ChangeControlService(zone, policy)
    draft = changecontrol.ChangeDraft(changecontrol.Principal("sub-bot", {"sub-team"}))
    draft.add_rdata("host.sub", "A", 300, "192.0.2.51")
    draft.add_rdata("host2.sub", "A", 300, "192.0.2.61")

    report = service.pre_review(draft)
    impact = report.evaluation.impacts[0]
    delegation = dns.name.from_text("sub.example.")
    assert impact.old_delegation == delegation
    assert impact.new_delegation == delegation
    assert len(report.evaluation.impacts) == 2
    assert [requirement.group for requirement in report.evaluation.requirements] == [
        "dns-delegation-review"
    ]
    requirement = report.evaluation.requirements[0]
    assert len(requirement.owners) == 2
    assert requirement.kind is changecontrol.RequirementKind.DELEGATION


@pytest.mark.parametrize(
    "zone_factory",
    [dns.zone.Zone, dns.versioned.Zone, dns.btreezone.Zone],
)
@pytest.mark.parametrize("relativize", [True, False])
def test_new_delegation_on_same_name_forces_rereview_and_rollback_serial(
    zone_factory, relativize
):
    zone = make_zone(zone_factory, relativize)
    soa_owner = dns.name.empty if relativize else ORIGIN
    service = changecontrol.ChangeControlService(zone, POLICY)

    ordinary = changecontrol.ChangeDraft(
        changecontrol.Principal("app-bot", {"app-team"})
    )
    ordinary.add_rdata("app", "A", 300, "192.0.2.30")
    ordinary_report = service.pre_review(ordinary)
    ordinary_result = service.commit(ordinary, ordinary_report)
    assert ordinary_result.committed is True
    assert addresses(zone, "app.example.") == ["192.0.2.20", "192.0.2.30"]

    www_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("web-bot", {"web-team"})
    )
    www_draft.delete_rdata("www", "A", "192.0.2.10")
    www_draft.add_rdata("www", "A", 300, "192.0.2.11")
    old_report = service.pre_review(www_draft)
    assert old_report.evaluation.requirements == ()

    with zone.writer() as txn:
        txn.replace(
            "www.example.",
            dns.rdataset.from_text("IN", "NS", 300, "ns1.www.example."),
        )
        txn.add(
            "ns1.www.example.",
            dns.rdataset.from_text("IN", "A", 300, "192.0.2.100"),
        )
        txn.update_serial(2, relative=False, name=soa_owner)

    assert zone.get_soa().serial == 2

    with pytest.raises(changecontrol.StaleChangeBase) as exc_info:
        service.commit(www_draft, old_report)

    stale = exc_info.value
    diff_text = stale.diff.to_text(str(ORIGIN))
    assert "www.example. 300 IN NS ns1.www.example." in diff_text
    assert "ns1.www.example. 300 IN A 192.0.2.100" in diff_text
    assert {
        requirement.group for requirement in stale.review.evaluation.requirements
    } == {"delegation-review"}

    assert addresses(zone, "www.example.") == ["192.0.2.10"]
    assert zone.get_soa().serial == 2

    with pytest.raises(changecontrol.ReviewRequired):
        service.commit(www_draft, stale.review)
    assert addresses(zone, "www.example.") == ["192.0.2.10"]

    with pytest.raises(changecontrol.PermissionDenied):
        service.approve(
            stale.review,
            changecontrol.Principal("web-reviewer", {"web-team"}),
        )

    service.approve(
        stale.review,
        changecontrol.Principal("delegation-admin", {"delegation-review"}),
        comment="new delegation reviewed after version change",
    )
    result = service.commit(www_draft, stale.review)
    assert result.committed is True

    assert addresses(zone, "www.example.") == ["192.0.2.11"]
    www_ns = zone.get_rdataset("www.example.", dns.rdatatype.NS)
    assert www_ns is not None
    assert [rdata.to_text(origin=ORIGIN, relativize=False) for rdata in www_ns] == [
        "ns1.www.example."
    ]
    assert zone.get_soa().serial == 2

    serial_before_rollback = zone.get_soa().serial
    with zone.writer() as txn:
        rollback_draft = changecontrol.ChangeDraft(
            changecontrol.Principal("web-bot", {"web-team"})
        )
        rollback_draft.add_rdata("www.example.", "A", 300, "192.0.2.99")
        rollback_draft.apply(txn, zone)
        pending = txn.get("www.example.", dns.rdatatype.A)
        assert pending is not None
        assert [rdata.to_text() for rdata in pending] == [
            "192.0.2.11",
            "192.0.2.99",
        ]
        txn.rollback()

    assert zone.get_soa().serial == serial_before_rollback == 2
    assert addresses(zone, "www.example.") == ["192.0.2.11"]
