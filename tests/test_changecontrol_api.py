# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import pytest

import dns.name
import dns.rdata
import dns.zone
import dns.changecontrol as changecontrol
import dns.rdataset
import dns.rdatatype

from tests.test_changecontrol import ORIGIN, POLICY, addresses, make_zone


def test_draft_rdataset_helpers_ttl_diff_and_rdataset_delete():
    zone = make_zone()
    service = changecontrol.ChangeControlService(zone, POLICY)

    add_rdataset_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("ns-bot", {"dns-zone-team"})
    )
    add_rdataset_draft.add_rdataset(
        "ns1.example.",
        dns.rdataset.from_text("IN", "A", 300, "192.0.2.2"),
    )
    report = service.pre_review(add_rdataset_draft)
    service.commit(add_rdataset_draft, report)
    assert addresses(zone, "ns1.example.") == ["192.0.2.1", "192.0.2.2"]

    replace_rdataset_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("app-bot", {"app-team"})
    )
    replace_rdataset_draft.replace_rdataset(
        "app.example.",
        dns.rdataset.from_text("IN", "A", 60, "192.0.2.20"),
    )
    ttl_report = service.pre_review(replace_rdataset_draft)
    change = ttl_report.diff.changes[0]
    assert change.kind is changecontrol.ChangeKind.TTL_CHANGED
    assert ttl_report.diff.rdtypes == (dns.rdatatype.A,)
    assert bool(ttl_report.diff) is True
    diff_text = str(ttl_report.diff)
    assert "- app.example. 300 IN A 192.0.2.20" in diff_text
    assert "+ app.example. 60 IN A 192.0.2.20" in diff_text
    service.commit(replace_rdataset_draft, ttl_report)
    assert zone.get_rdataset("app.example.", dns.rdatatype.A).ttl == 60

    delete_rdataset_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("gone-bot", {"gone-team"})
    )
    delete_rdataset_draft.delete_rdataset("gone.example.", "TXT")
    delete_report = service.pre_review(delete_rdataset_draft)
    assert any(
        item.rdtype is dns.rdatatype.TXT
        and item.kind is changecontrol.ChangeKind.REMOVED
        for item in delete_report.diff.changes
    )
    assert "- gone.example. 300 IN TXT" in delete_report.diff.to_text(ORIGIN)
    service.commit(delete_rdataset_draft, delete_report)
    assert zone.get_rdataset("gone.example.", dns.rdatatype.TXT) is None
    assert zone.get_rdataset("gone.example.", dns.rdatatype.A) is not None


def test_review_lifecycle_idempotent_approval_and_policy_edges():
    zone = make_zone()
    service = changecontrol.ChangeControlService(zone, POLICY)

    assert isinstance(
        changecontrol.Principal.coerce("reviewer"), changecontrol.Principal
    )
    principal = changecontrol.Principal("reviewer", {"web-team"})
    assert changecontrol.Principal.coerce(principal) is principal
    with pytest.raises(TypeError):
        changecontrol.Principal.coerce(123)

    with pytest.raises(TypeError):
        changecontrol.ChangeControlService(object())
    with pytest.raises(TypeError):
        service.pre_review(object())

    empty_draft = changecontrol.ChangeDraft("empty-bot")
    with pytest.raises(changecontrol.InvalidChangeDraft):
        service.pre_review(empty_draft)

    outside_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("outside-bot", {"other-team"})
    )
    outside_draft.add_rdata("other.example.net.", "A", 300, "192.0.2.9")
    with pytest.raises(changecontrol.InvalidChangeDraft):
        service.pre_review(outside_draft)

    with pytest.raises(TypeError):
        service.commit("not-a-draft")

    first_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("app-bot", {"app-team"})
    )
    first_draft.add_rdata("app", "A", 300, "192.0.2.31")
    first_report = service.pre_review(first_draft)
    second_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("app-bot", {"app-team"})
    )
    second_draft.add_rdata("app", "A", 300, "192.0.2.32")
    with pytest.raises(changecontrol.InvalidChangeDraft):
        service.commit(second_draft, first_report)

    convenience_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("app-bot", {"app-team"})
    )
    convenience_draft.add_rdata("app", "A", 300, "192.0.2.40")
    result = service.commit(convenience_draft)
    assert result.committed is True
    rereview = service.re_review(convenience_draft, first_report)
    assert rereview.previous_report_id == first_draft.draft_id

    rejected_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("deleg-bot", {"deleg-team"})
    )
    rejected_draft.add_rdata("deleg", "NS", 300, "ns1.deleg.example.")
    rejected_report = service.pre_review(rejected_draft)
    rejection = service.reject(
        rejected_report,
        changecontrol.Principal("delegation-reviewer", {"delegation-review"}),
        reason="need more delegation documentation",
    )
    assert rejection.decision is changecontrol.ReviewStatus.REJECTED
    assert rejected_report.is_approved is False
    with pytest.raises(changecontrol.ReviewRequired):
        service.approve(
            rejected_report,
            changecontrol.Principal("delegation-reviewer", {"delegation-review"}),
        )
    with pytest.raises(changecontrol.ReviewRequired):
        service.commit(rejected_draft, rejected_report)

    approved_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("deleg-bot", {"deleg-team"})
    )
    approved_draft.add_rdata("deleg", "NS", 300, "ns2.deleg.example.")
    approved_report = service.pre_review(approved_draft)
    reviewer = changecontrol.Principal("delegation-admin", {"delegation-review"})
    approvals = service.approve(approved_report, reviewer)
    assert len(approvals) == 1
    assert service.approve(approved_report, reviewer) == ()
    assert approved_report.is_approved is True

    collision_policy = changecontrol.PermissionPolicy(
        {"deleg.example.": "deleg-team"},
        delegation_group="deleg-team",
    )
    collision_service = changecontrol.ChangeControlService(zone, collision_policy)
    collision_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("deleg-bot", {"deleg-team"})
    )
    collision_draft.add_rdata("deleg", "NS", 300, "ns1.deleg.example.")
    collision_report = collision_service.pre_review(collision_draft)
    with pytest.raises(changecontrol.PermissionDenied):
        collision_service.approve(
            collision_report,
            changecontrol.Principal("same-group-reviewer", {"deleg-team"}),
        )

    default_service = changecontrol.ChangeControlService(zone)
    default_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("unowned-bot", {"any-team"})
    )
    default_draft.add_rdata("app", "A", 300, "192.0.2.99")
    with pytest.raises(changecontrol.PermissionDenied):
        default_service.pre_review(default_draft)

    sequence_policy = changecontrol.PermissionPolicy([("example.", "team")])
    assert sequence_policy.owner_group(ORIGIN, ORIGIN) == "team"


def test_draft_operation_validation_errors():
    zone = make_zone()
    service = changecontrol.ChangeControlService(zone, POLICY)

    wrong_record_type = changecontrol.ChangeDraft(
        changecontrol.Principal("web-bot", {"web-team"})
    )
    wrong_record_type.operations.append(
        changecontrol.ChangeOperation(
            changecontrol.OperationKind.ADD,
            "www",
            rdtype="A",
            records=(192,),
        )
    )
    with pytest.raises(TypeError):
        service.pre_review(wrong_record_type)

    empty_records = changecontrol.ChangeDraft(
        changecontrol.Principal("web-bot", {"web-team"})
    )
    empty_records.operations.append(
        changecontrol.ChangeOperation(
            changecontrol.OperationKind.ADD, "www", rdtype="A"
        )
    )
    with pytest.raises(changecontrol.InvalidChangeDraft):
        service.pre_review(empty_records)

    missing_type = changecontrol.ChangeDraft(
        changecontrol.Principal("web-bot", {"web-team"})
    )
    missing_type.operations.append(
        changecontrol.ChangeOperation(changecontrol.OperationKind.ADD, "www")
    )
    with pytest.raises(changecontrol.InvalidChangeDraft):
        service.pre_review(missing_type)

    missing_delete_type = changecontrol.ChangeDraft(
        changecontrol.Principal("web-bot", {"web-team"})
    )
    missing_delete_type.operations.append(
        changecontrol.ChangeOperation(
            changecontrol.OperationKind.DELETE_RDATASET,
            "www",
            rdtype=None,
        )
    )
    with pytest.raises(changecontrol.InvalidChangeDraft):
        service.pre_review(missing_delete_type)


def test_name_and_rdata_inputs_and_reviewer_commit():
    zone = make_zone()
    service = changecontrol.ChangeControlService(zone, POLICY)

    name_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("ns-bot", {"dns-zone-team"})
    )
    name_owner = dns.name.from_text("name-owner", None)
    rdata = dns.rdata.from_text("IN", "A", "192.0.2.42")
    name_draft.add_rdata(name_owner, "A", 300, rdata)
    report = service.pre_review(name_draft)
    service.commit(name_draft, report)
    assert addresses(zone, "name-owner.example.") == ["192.0.2.42"]

    bad_owner_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("web-bot", {"web-team"})
    )
    bad_owner_draft.operations.append(
        changecontrol.ChangeOperation(
            changecontrol.OperationKind.ADD,
            123,
            rdtype="A",
            records=("192.0.2.9",),
        )
    )
    with pytest.raises(TypeError):
        service.pre_review(bad_owner_draft)

    empty_origin_zone = dns.zone.Zone(None)
    with pytest.raises(changecontrol.ChangeControlError):
        changecontrol._resolve_owner(empty_origin_zone, "app")

    ds_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("zone-ops-bot", {"dns-zone-team"})
    )
    ds_draft.add_rdata(
        "ds",
        "DS",
        300,
        "12345 8 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )
    ds_report = service.pre_review(ds_draft)
    assert any(
        requirement.kind is changecontrol.RequirementKind.DELEGATION
        and requirement.group == "delegation-review"
        for requirement in ds_report.evaluation.requirements
    )

    reviewer_draft = changecontrol.ChangeDraft(
        changecontrol.Principal("deleg-bot", {"deleg-team"})
    )
    reviewer_draft.add_rdata("deleg", "NS", 300, "ns3.deleg.example.")
    result = service.commit(
        reviewer_draft,
        reviewer=changecontrol.Principal("delegation-admin", {"delegation-review"}),
    )
    assert result.committed is True
    ns_rdataset = zone.get_rdataset("deleg.example.", dns.rdatatype.NS)
    assert ns_rdataset is not None
    assert [
        rdata.to_text(origin=ORIGIN, relativize=False) for rdata in ns_rdataset
    ] == ["ns3.deleg.example."]
