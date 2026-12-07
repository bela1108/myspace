#!/usr/bin/env python3
"""Demonstrate DNS change sign-off, alias uniqueness, merge, and re-signing.

The script uses only in-memory dnspython objects.  It builds two local
neighborhood drafts in one zone, records scheduling aliases, reconciles the
two drafts, and shows which approvals survive a revised gateway record.

Run from a source checkout with PYTHONPATH=. python examples/change_signoff.py.
"""

from __future__ import annotations

import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.update
import dns.zone
from dns import change_signoff as cs

ORIGIN = "xiaoqu.example."


def build_zone() -> dns.zone.Zone:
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


def build_directory() -> cs.IdentityDirectory:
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


def chunman_update(ip: str = "10.10.1.1") -> dns.update.UpdateMessage:
    update = dns.update.Update(ORIGIN)
    update.replace("gw.chunman", 300, "A", ip)
    update.add("ns.chunman", 3600, "NS", "ns1.chunman.xiaoqu.example.")
    return update


def heping_update() -> dns.update.UpdateMessage:
    update = dns.update.Update(ORIGIN)
    update.replace("gw.heping", 300, "A", "10.10.2.1")
    update.add("power.heping", 300, "TXT", "现场供电已核对")
    return update


def print_report(title: str, report: cs.ApprovalReport) -> None:
    print(f"[{title}] status={report.status.value}")
    print(f"  satisfied_roles={','.join(report.satisfied_roles) or '-'}")
    print(f"  independent_people={','.join(report.independent_person_ids) or '-'}")
    print(f"  reason_codes={','.join(report.reason_codes) or '-'}")
    for conflict in report.conflicts:
        aliases = "/".join(conflict.aliases)
        print(
            f"  conflict={conflict.kind} person={conflict.person_id} aliases={aliases}"
        )


def main() -> int:
    zone = build_zone()
    directory = build_directory()

    chunman = cs.ChangeDraft(
        "chunman-draft", chunman_update(), zone, "春满小区网关与 NS 变更"
    )
    heping = cs.ChangeDraft(
        "heping-draft", heping_update(), zone, "和平小区网关与供电记录"
    )

    chunman_technical = cs.record_signoff(
        chunman,
        cs.SignoffRole.TECHNICAL_REVIEW,
        "陈岚(技术班)",
        directory,
        signoff_id="chunman-technical",
        signed_at="2026-12-08T09:00:00+08:00",
        note="技术复核通过",
    )
    chunman_field = cs.record_signoff(
        chunman,
        cs.SignoffRole.FIELD_APPROVAL,
        "李岭(现场班)",
        directory,
        signoff_id="chunman-field",
        signed_at="2026-12-08T09:10:00+08:00",
        note="现场核准通过",
    )
    heping_technical = cs.record_signoff(
        heping,
        cs.SignoffRole.TECHNICAL_REVIEW,
        "王磊-技术账号",
        directory,
        signoff_id="heping-technical",
        signed_at="2026-12-08T09:20:00+08:00",
    )
    heping_field = cs.record_signoff(
        heping,
        cs.SignoffRole.FIELD_APPROVAL,
        "王磊-现场账号",
        directory,
        signoff_id="heping-field",
        signed_at="2026-12-08T09:30:00+08:00",
    )

    print("== 本地两个小区草案 ==")
    print_report(
        "春满小区", cs.evaluate_draft(chunman, [chunman_technical, chunman_field])
    )
    print_report(
        "和平小区", cs.evaluate_draft(heping, [heping_technical, heping_field])
    )

    merged = cs.merge_and_reconcile(
        "xiaoqu-release-20261208",
        [
            (chunman, [chunman_technical, chunman_field]),
            (heping, [heping_technical, heping_field]),
        ],
        base_zone=zone,
    )
    print()
    print("== 合并对账 ==")
    print(f"merged_status={merged.status.value}")
    print(f"carried_signoffs={','.join(s.signoff_id for s in merged.carried_signoffs)}")
    print(f"pending_drafts={','.join(merged.pending_draft_ids) or '-'}")
    print(f"roles_needing_new_signoff={','.join(merged.resign_roles) or '-'}")
    for component in merged.components:
        carried = ",".join(s.signoff_id for s in component.carried_signoffs) or "-"
        blocked = ",".join(s.signoff_id for s in component.blocked_signoffs) or "-"
        print(
            f"  component={component.draft_id} status={component.status.value} "
            f"carried={carried} blocked={blocked}"
        )

    cs.apply_update(zone, merged.merged.update)
    chunman_a = zone.get_rdataset("gw.chunman", dns.rdatatype.A)
    heping_a = zone.get_rdataset("gw.heping", dns.rdatatype.A)
    print()
    print("== 事务提交后的区域记录 ==")
    print(f"gw.chunman A={chunman_a[0].address if chunman_a else '-'}")
    print(f"gw.heping A={heping_a[0].address if heping_a else '-'}")

    revised = cs.ChangeDraft(
        "chunman-draft-r2", chunman_update("10.10.1.11"), zone, "春满网关地址修订"
    )
    revision = cs.reconcile_revision(
        chunman, revised, [chunman_technical, chunman_field]
    )
    print()
    print("== 修订导致的重签职责 ==")
    print(f"revision_status={revision.status.value}")
    print(f"resign_roles={','.join(revision.resign_roles)}")
    for resignation in revision.role_resignations:
        scope_count = len(resignation.changed_scope_keys)
        print(
            f"  role={resignation.role} signoffs={','.join(resignation.signoff_ids)} "
            f"changed_scope_items={scope_count}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
