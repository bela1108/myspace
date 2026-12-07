import json
import runpy
from pathlib import Path

import pytest

import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.update
import dns.zone
from dns import change_signoff as cs

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "xiaoqu.example."


def make_zone() -> dns.zone.Zone:
    zone = dns.zone.Zone(ORIGIN, dns.rdataclass.IN, relativize=True)
    with zone.writer() as txn:
        soa = dns.rdata.from_text(
            "IN",
            "SOA",
            "ns1.xiaoqu.example. admin.xiaoqu.example. 2026120801 7200 3600 1209600 300",
        )
        txn.add(dns.name.empty, 300, soa)
        txn.add(
            "ns1",
            3600,
            dns.rdata.from_text(
                "IN", "NS", "ns1.xiaoqu.example.", dns.name.from_text(ORIGIN)
            ),
        )
        txn.add("ns1", 300, dns.rdata.from_text("IN", "A", "10.20.0.1"))
    return zone


def chunman_update(
    ip: str = "10.10.1.1", *, include_ns: bool = True
) -> dns.update.UpdateMessage:
    update = dns.update.Update(ORIGIN)
    update.replace("gw.chunman", 300, "A", ip)
    if include_ns:
        update.add("ns.chunman", 3600, "NS", "ns1.chunman.xiaoqu.example.")
    return update


def heping_update() -> dns.update.UpdateMessage:
    update = dns.update.Update(ORIGIN)
    update.replace("gw.heping", 300, "A", "10.10.2.1")
    update.add("power.heping", 300, "TXT", "现场供电已核对")
    return update


def make_directory() -> cs.IdentityDirectory:
    directory = cs.IdentityDirectory()
    directory.register_person(
        "P-CHEN",
        display_name="陈岚",
        aliases=("陈岚(技术班)", "chen.lan@schedule"),
        source="排班系统",
    )
    directory.register_person(
        "P-LI",
        display_name="李岭",
        aliases=("李岭(现场班)", "li.ling@field"),
        source="排班系统",
    )
    directory.register_person(
        "P-WANG",
        display_name="王磊",
        aliases=("王磊-技术账号", "王磊-现场账号", "wanglei@schedule"),
        source="排班别名表",
    )
    return directory


@pytest.fixture
def zone() -> dns.zone.Zone:
    return make_zone()


@pytest.fixture
def directory() -> cs.IdentityDirectory:
    return make_directory()


@pytest.fixture
def chunman_draft(zone: dns.zone.Zone) -> cs.ChangeDraft:
    return cs.ChangeDraft("chunman-draft", chunman_update(), zone, "春满小区变更")


@pytest.fixture
def heping_draft(zone: dns.zone.Zone) -> cs.ChangeDraft:
    return cs.ChangeDraft("heping-draft", heping_update(), zone, "和平小区变更")


@pytest.fixture
def chunman_signoffs(
    chunman_draft: cs.ChangeDraft, directory: cs.IdentityDirectory
) -> tuple[cs.Signoff, cs.Signoff]:
    technical = cs.record_signoff(
        chunman_draft,
        cs.SignoffRole.TECHNICAL_REVIEW,
        "陈岚(技术班)",
        directory,
        signoff_id="chunman-technical",
        signed_at="2026-12-08T09:00:00+08:00",
    )
    field = cs.record_signoff(
        chunman_draft,
        cs.SignoffRole.FIELD_APPROVAL,
        "李岭(现场班)",
        directory,
        signoff_id="chunman-field",
        signed_at="2026-12-08T09:10:00+08:00",
    )
    return technical, field


@pytest.fixture
def heping_signoffs(
    heping_draft: cs.ChangeDraft, directory: cs.IdentityDirectory
) -> tuple[cs.Signoff, cs.Signoff]:
    technical = cs.record_signoff(
        heping_draft,
        cs.SignoffRole.TECHNICAL_REVIEW,
        "王磊-技术账号",
        directory,
        signoff_id="heping-technical",
        signed_at="2026-12-08T09:20:00+08:00",
    )
    field = cs.record_signoff(
        heping_draft,
        cs.SignoffRole.FIELD_APPROVAL,
        "王磊-现场账号",
        directory,
        signoff_id="heping-field",
        signed_at="2026-12-08T09:30:00+08:00",
    )
    return technical, field


def test_fingerprint_binds_exact_content_and_ignores_message_id() -> None:
    first = chunman_update()
    first.id = 1234
    second = chunman_update()
    second.id = 9999
    revised = chunman_update("10.10.1.11")

    assert cs.canonical_update_fingerprint(first) == cs.canonical_update_fingerprint(
        second
    )
    assert cs.canonical_update_fingerprint(first) != cs.canonical_update_fingerprint(
        revised
    )

    draft = cs.ChangeDraft("draft", first)
    assert len(draft.fingerprint) == 64
    assert {item.operation for item in draft.scope} == {
        "delete_rrset",
        "add_rrset",
    }


def test_alias_directory_requires_explicit_evidence(
    directory: cs.IdentityDirectory,
) -> None:
    same_person = directory.resolve("王磊-技术账号")
    other_alias = directory.resolve("王磊-现场账号")
    assert same_person.person_id == other_alias.person_id == "P-WANG"
    assert same_person.verified and other_alias.verified

    unknown = directory.resolve("另一个排班名称")
    assert not unknown.verified
    assert unknown.person_id.startswith("unverified:")
    assert directory.resolve("另一个排班名称").person_id == unknown.person_id
    assert directory.resolve("完全不同的名字").person_id != unknown.person_id

    with pytest.raises(cs.IdentityConflict):
        directory.register_alias("陈岚(技术班)", "P-OTHER")


def test_preview_uses_transaction_without_mutating_zone(
    zone: dns.zone.Zone, chunman_draft: cs.ChangeDraft
) -> None:
    before = cs.zone_fingerprint(zone)
    plan = cs.preview_update(zone, chunman_draft.update)

    assert plan.before_fingerprint == before
    assert plan.after_fingerprint != before
    assert zone.get_rdataset("gw.chunman", dns.rdatatype.A) is None

    preview_a = plan.result_zone.get_rdataset("gw.chunman", dns.rdatatype.A)
    assert preview_a is not None
    assert preview_a[0].address == "10.10.1.1"
    preview_ns = plan.result_zone.get_rdataset("ns.chunman", dns.rdatatype.NS)
    assert preview_ns is not None
    assert preview_ns[0].target.derelativize(zone.origin).to_text() == (
        "ns1.chunman.xiaoqu.example."
    )


def test_apply_update_and_delete_markers_through_zone_transaction(
    zone: dns.zone.Zone, chunman_draft: cs.ChangeDraft
) -> None:
    cs.apply_update(zone, chunman_draft.update)
    assert zone.get_rdataset("gw.chunman", dns.rdatatype.A)[0].address == "10.10.1.1"

    delete_type = dns.update.Update(ORIGIN)
    delete_type.delete("ns1", "A")
    cs.apply_update(zone, delete_type)
    assert zone.get_rdataset("ns1", dns.rdatatype.A) is None

    delete_rdata = dns.update.Update(ORIGIN)
    delete_rdata.delete("ns1", "NS", "ns1.xiaoqu.example.")
    cs.apply_update(zone, delete_rdata)
    assert zone.get_rdataset("ns1", dns.rdatatype.NS) is None


def test_two_independent_people_approve_chunman(
    chunman_draft: cs.ChangeDraft, chunman_signoffs: tuple[cs.Signoff, cs.Signoff]
) -> None:
    report = cs.evaluate_draft(chunman_draft, chunman_signoffs)

    assert report.status is cs.ApprovalStatus.APPROVED
    assert report.approved
    assert report.satisfied_roles == (
        cs.SignoffRole.TECHNICAL_REVIEW,
        cs.SignoffRole.FIELD_APPROVAL,
    )
    assert report.independent_person_ids == ("P-CHEN", "P-LI")
    assert report.conflicts == ()
    assert report.reason_codes == ()


def test_alias_duplicate_draft_remains_pending(
    heping_draft: cs.ChangeDraft, heping_signoffs: tuple[cs.Signoff, cs.Signoff]
) -> None:
    report = cs.evaluate_draft(heping_draft, heping_signoffs)

    assert report.status is cs.ApprovalStatus.PENDING
    assert not report.approved
    assert report.satisfied_roles == ()
    assert report.independent_person_ids == ()
    assert len(report.conflicts) == 1
    conflict = report.conflicts[0]
    assert conflict.person_id == "P-WANG"
    assert conflict.kind == "duty_separation_violation"
    assert conflict.roles == (
        cs.SignoffRole.FIELD_APPROVAL,
        cs.SignoffRole.TECHNICAL_REVIEW,
    )
    assert set(conflict.aliases) == {"王磊-技术账号", "王磊-现场账号"}
    assert "same_person_across_roles:P-WANG" in report.reason_codes
    assert "insufficient_independent_persons" in report.reason_codes


def test_merge_carries_only_genuine_chunman_approvals(
    zone: dns.zone.Zone,
    chunman_draft: cs.ChangeDraft,
    heping_draft: cs.ChangeDraft,
    chunman_signoffs: tuple[cs.Signoff, cs.Signoff],
    heping_signoffs: tuple[cs.Signoff, cs.Signoff],
) -> None:
    merged = cs.merge_and_reconcile(
        "xiaoqu-release-20261208",
        [(chunman_draft, chunman_signoffs), (heping_draft, heping_signoffs)],
        base_zone=zone,
    )

    assert merged.status is cs.ApprovalStatus.PENDING
    assert merged.pending_draft_ids == ("heping-draft",)
    assert {signoff.signoff_id for signoff in merged.carried_signoffs} == {
        "chunman-technical",
        "chunman-field",
    }
    by_draft = {component.draft_id: component for component in merged.components}
    assert by_draft["chunman-draft"].status is cs.ApprovalStatus.APPROVED
    assert {s.signoff_id for s in by_draft["chunman-draft"].carried_signoffs} == {
        "chunman-technical",
        "chunman-field",
    }
    assert by_draft["heping-draft"].carried_signoffs == ()
    assert {s.signoff_id for s in by_draft["heping-draft"].blocked_signoffs} == {
        "heping-technical",
        "heping-field",
    }

    plan = cs.preview_update(zone, merged.merged.update)
    assert plan.result_zone.get_rdataset("gw.chunman", dns.rdatatype.A)[0].address == (
        "10.10.1.1"
    )
    assert plan.result_zone.get_rdataset("gw.heping", dns.rdatatype.A)[0].address == (
        "10.10.2.1"
    )


def test_revision_marks_all_roles_covering_changed_scope(
    chunman_draft: cs.ChangeDraft, chunman_signoffs: tuple[cs.Signoff, cs.Signoff]
) -> None:
    revised = cs.ChangeDraft("chunman-draft-r2", chunman_update("10.10.1.11"))
    reconciliation = cs.reconcile_revision(chunman_draft, revised, chunman_signoffs)

    assert reconciliation.status is cs.ApprovalStatus.NEEDS_RESIGN
    assert set(reconciliation.resign_roles) == {
        cs.SignoffRole.TECHNICAL_REVIEW,
        cs.SignoffRole.FIELD_APPROVAL,
    }
    assert reconciliation.carried_signoffs == ()
    assert len(reconciliation.stale_signoffs) == 2
    changed_keys = {
        key
        for resignation in reconciliation.role_resignations
        for key in resignation.changed_scope_keys
    }
    assert any("gw.chunman." in key and "add_rrset" in key for key in changed_keys)
    assert not any("ns.chunman" in key for key in changed_keys)
    assert reconciliation.scope_diff.changed


def test_unchanged_subset_scope_can_carry_for_one_role(
    chunman_draft: cs.ChangeDraft, directory: cs.IdentityDirectory
) -> None:
    ns_coverage = tuple(
        coverage
        for coverage in cs.scope_coverage(chunman_draft)
        if "ns.chunman." in coverage.scope_key
    )
    ns_signoff = cs.record_signoff(
        chunman_draft,
        "ns-scope-review",
        "陈岚(技术班)",
        directory,
        signoff_id="chunman-ns-only",
        coverage=ns_coverage,
    )
    revised = cs.ChangeDraft("chunman-draft-r2", chunman_update("10.10.1.11"))
    reconciliation = cs.reconcile_revision(chunman_draft, revised, [ns_signoff])

    assert reconciliation.status is cs.ApprovalStatus.APPROVED
    assert [s.signoff_id for s in reconciliation.carried_signoffs] == [
        "chunman-ns-only"
    ]
    assert reconciliation.resign_roles == ()


def test_signoff_for_another_fingerprint_is_unbound(
    chunman_draft: cs.ChangeDraft, chunman_signoffs: tuple[cs.Signoff, cs.Signoff]
) -> None:
    revised_same_id = cs.ChangeDraft("chunman-draft", chunman_update("10.10.1.11"))
    report = cs.evaluate_draft(revised_same_id, chunman_signoffs)

    assert report.status is cs.ApprovalStatus.PENDING
    assert set(report.unbound_signoff_ids) == {"chunman-technical", "chunman-field"}
    assert "signoff_bound_to_another_change" in report.reason_codes


def test_signoff_ledger_json_roundtrip_and_duplicate_id(
    chunman_signoffs: tuple[cs.Signoff, cs.Signoff],
) -> None:
    ledger = cs.SignoffLedger(chunman_signoffs)
    restored = cs.SignoffLedger.from_json(ledger.to_json())
    assert restored.all() == ledger.all()
    assert json.loads(ledger.to_json())["signoffs"][0]["coverage"]

    with pytest.raises(cs.ChangeSignoffError):
        ledger.add(chunman_signoffs[0])


def test_example_script_demonstrates_two_neighborhoods(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        runpy.run_path(
            str(ROOT / "examples" / "change_signoff.py"), run_name="__main__"
        )
    assert exit_info.value.code == 0
    output = capsys.readouterr().out
    assert "春满小区" in output
    assert "和平小区" in output
    assert "chunman-technical" in output
    assert "heping-technical" in output
    assert "P-WANG" in output
