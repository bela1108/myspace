"""Offline CNAME-chain zone-ownership audit.

Business wants to publish a customer name for external queries, but audit
must confirm the name's CNAME chain ultimately lands in a zone the customer
is approved to control.  This tool answers that question entirely offline:
it loads master files with dns.zone, walks the chain the way an
authoritative server would (RFC 1034 section 4.3.2), and records each hop
in synthesized dns.message objects.

The audit is zone-cut aware: a non-apex NS node in a parent zone is a
delegation, and names at or below it are not authoritative in the parent.
If the child zone was not provided, that is an incomplete boundary -- the
chain stops there and the boundary is reported, while unrelated records
remain publishable.

Verdicts:

* PUBLISH -- the chain is complete and its terminal record is actually
  reachable in an allowed (customer-approved) zone.
* INDEPENDENT -- the name owns no CNAME; it delegates no trust and may
  stay public regardless of the allowed-zone policy.
* REJECT_* -- cycle, CNAME/other-data conflict at the same owner, stale
  target removed during a phased cutover, terminal in an undelivered or
  disallowed zone.

Usage:

    python examples/cname_audit.py                 # audit the bundled demo
    python examples/cname_audit.py --self-check    # assert expected verdicts
    python examples/cname_audit.py --zone example.com=my.zone --name www.example.com.
"""

from __future__ import annotations

import argparse
import enum
import os
import sys
from dataclasses import dataclass, field

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.rrset
import dns.zone

IN = dns.rdataclass.IN

# Record types allowed to coexist with CNAME at the same owner (DNSSEC).
CNAME_COMPATIBLE = frozenset(
    {dns.rdatatype.CNAME, dns.rdatatype.RRSIG, dns.rdatatype.NSEC, dns.rdatatype.KEY}
)

# Types that never terminate a chain lookup.
NON_TERMINAL = frozenset(
    {
        dns.rdatatype.RRSIG,
        dns.rdatatype.NSEC,
        dns.rdatatype.KEY,
        dns.rdatatype.SOA,
        dns.rdatatype.NS,
    }
)


class Verdict(enum.Enum):
    PUBLISH = "可发布"
    INDEPENDENT = "独立记录，可继续公开"
    REJECT_CYCLE = "拒绝：链中存在循环"
    REJECT_CONFLICT = "拒绝：CNAME 与其他记录同名共存"
    REJECT_STALE = "拒绝：目标已删除，切换期旧记录悬空"
    REJECT_UNDELIVERED = "拒绝：末跳区域未交割/未加载"
    REJECT_UNTRUSTED = "拒绝：落点区域不在客户获准范围"
    REJECT_NXDOMAIN = "拒绝：名称不存在"


@dataclass
class ZoneView:
    """A loaded zone plus its delegation points (non-apex NS nodes)."""

    zone: dns.zone.Zone
    origin: dns.name.Name
    cuts: tuple[dns.name.Name, ...]

    @classmethod
    def build(cls, zone: dns.zone.Zone) -> "ZoneView":
        cuts = tuple(
            sorted(
                name
                for name, node in zone.nodes.items()
                if name != zone.origin
                and node.get_rdataset(IN, dns.rdatatype.NS) is not None
            )
        )
        return cls(zone=zone, origin=zone.origin, cuts=cuts)

    def covering_cut(self, name: dns.name.Name) -> dns.name.Name | None:
        """Return the delegation at or above *name*, if any."""
        for cut in self.cuts:
            if name == cut or name.is_subdomain(cut):
                return cut
        return None


class ZoneSet:
    """The loaded zones, searched by longest-suffix match."""

    def __init__(self, zones: list[dns.zone.Zone]):
        self.views = sorted(
            (ZoneView.build(z) for z in zones),
            key=lambda view: len(view.origin),
            reverse=True,
        )
        self.by_origin = {view.origin: view for view in self.views}

    def find(self, name: dns.name.Name) -> ZoneView | None:
        for view in self.views:
            if name.is_subdomain(view.origin):
                return view
        return None


@dataclass
class Hop:
    owner: dns.name.Name
    source_zone: dns.name.Name
    target: dns.name.Name


@dataclass
class ChainReport:
    qname: dns.name.Name
    verdict: Verdict
    hops: list[Hop] = field(default_factory=list)
    terminal_zone: dns.name.Name | None = None
    boundary: dns.name.Name | None = None
    detail: str = ""
    response: dns.message.Message | None = None


def _rrset(owner: dns.name.Name, rds: dns.rdataset.Rdataset) -> dns.rrset.RRset:
    rrset = dns.rrset.RRset(owner, rds.rdclass, rds.rdtype, rds.covers)
    for rd in rds:
        rrset.add(rd, rds.ttl)
    return rrset


class ChainAuditor:
    """Walk CNAME chains over a ZoneSet and judge zone ownership."""

    def __init__(self, zoneset: ZoneSet, allowed: set[dns.name.Name]):
        self.zoneset = zoneset
        self.allowed = frozenset(allowed)

    def audit(
        self, qname: dns.name.Name, qtype: dns.rdatatype.RdataType = dns.rdatatype.A
    ) -> ChainReport:
        query = dns.message.make_query(qname, qtype)
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        report = ChainReport(qname=qname, verdict=Verdict.PUBLISH, response=response)

        def finish(verdict: Verdict, detail: str, view: ZoneView | None) -> ChainReport:
            report.verdict = verdict
            report.detail = detail
            if view is not None:
                soa = view.zone.get_rdataset(view.origin, dns.rdatatype.SOA)
                if soa is not None:
                    response.authority.append(_rrset(view.origin, soa))
            return report

        current = qname
        seen: set[dns.name.Name] = set()
        first = True
        while True:
            if current in seen:
                return finish(
                    Verdict.REJECT_CYCLE,
                    f"{current} 在链中再次出现",
                    self.zoneset.find(current),
                )
            seen.add(current)

            view = self.zoneset.find(current)
            if view is None:
                report.boundary = current
                return finish(
                    Verdict.REJECT_UNDELIVERED,
                    f"{current} 不属于任何已加载区域",
                    None,
                )
            cut = view.covering_cut(current)
            if cut is not None:
                report.boundary = cut
                return finish(
                    Verdict.REJECT_UNDELIVERED,
                    f"{current} 位于交接点 {cut} 之下，子区域未加载",
                    view,
                )

            node = view.zone.get_node(current)
            if node is None:
                response.set_rcode(dns.rcode.NXDOMAIN)
                verdict = Verdict.REJECT_NXDOMAIN if first else Verdict.REJECT_STALE
                detail = (
                    f"{current} 在区域 {view.origin} 中不存在"
                    if first
                    else f"{current} 已在区域 {view.origin} 中删除（旧记录悬空）"
                )
                return finish(verdict, detail, view)

            cname = node.get_rdataset(IN, dns.rdatatype.CNAME)
            if cname is not None:
                conflicts = [rds for rds in node if rds.rdtype not in CNAME_COMPATIBLE]
                if conflicts:
                    kinds = ", ".join(
                        dns.rdatatype.to_text(rds.rdtype) for rds in conflicts
                    )
                    return finish(
                        Verdict.REJECT_CONFLICT,
                        f"{current} 的 CNAME 与 {kinds} 同名共存",
                        view,
                    )
                target = cname[0].target
                response.answer.append(_rrset(current, cname))
                report.hops.append(
                    Hop(owner=current, source_zone=view.origin, target=target)
                )
                current = target
                first = False
                continue

            terminals = [rds for rds in node if rds.rdtype not in NON_TERMINAL]
            if not terminals:
                response.set_rcode(dns.rcode.NXDOMAIN)
                verdict = Verdict.REJECT_NXDOMAIN if first else Verdict.REJECT_STALE
                return finish(verdict, f"{current} 无任何可终结记录", view)
            for rds in terminals:
                response.answer.append(_rrset(current, rds))

            if first:
                return finish(
                    Verdict.INDEPENDENT,
                    f"{current} 不含 CNAME，不涉及跨区信任",
                    None,
                )
            report.terminal_zone = view.origin
            if view.origin in self.allowed:
                return finish(
                    Verdict.PUBLISH,
                    f"落点 {current} 实际可达于获准区域 {view.origin}",
                    view,
                )
            return finish(
                Verdict.REJECT_UNTRUSTED,
                f"落点区域 {view.origin} 不在客户获准范围",
                view,
            )


@dataclass
class Boundary:
    zone: dns.name.Name
    cut: dns.name.Name
    child_loaded: bool


def boundaries(zoneset: ZoneSet) -> list[Boundary]:
    """List every delegation point and whether its child zone is loaded."""
    result = []
    for view in zoneset.views:
        for cut in view.cuts:
            result.append(
                Boundary(
                    zone=view.origin,
                    cut=cut,
                    child_loaded=cut in zoneset.by_origin,
                )
            )
    return result


def render(
    zoneset: ZoneSet, allowed: set[dns.name.Name], reports: list[ChainReport]
) -> str:
    lines = []
    lines.append("== 核验策略 ==")
    lines.append("客户获准区域: " + ", ".join(str(n) for n in sorted(allowed)))
    lines.append("已加载区域:   " + ", ".join(str(v.origin) for v in zoneset.views))
    lines.append("")
    lines.append("== 链式核验 ==")
    for report in reports:
        lines.append(f"[{report.verdict.value}] {report.qname}")
        for i, hop in enumerate(report.hops, 1):
            lines.append(
                f"    跳 {i}: {hop.owner} -> {hop.target} (来源区域 {hop.source_zone})"
            )
        lines.append(f"    {report.detail}")
    lines.append("")
    lines.append("== 区域边界 ==")
    for boundary in boundaries(zoneset):
        state = "子区域已加载" if boundary.child_loaded else "子区域缺失（不完整边界）"
        lines.append(f"    {boundary.zone} 交接点 {boundary.cut}: {state}")
    independent = [r for r in reports if r.verdict is Verdict.INDEPENDENT]
    if independent:
        lines.append("")
        lines.append("== 独立公开记录（与链无关，继续公开）==")
        for report in independent:
            lines.append(f"    {report.qname}")
    return chr(10).join(lines)


SELF_CHECK = {
    "www.example.com.": Verdict.PUBLISH,
    "promo.example.com.": Verdict.REJECT_UNDELIVERED,
    "mirror.example.com.": Verdict.REJECT_UNTRUSTED,
    "loop-a.example.com.": Verdict.REJECT_CYCLE,
    "conflict.example.com.": Verdict.REJECT_CONFLICT,
    "legacy.example.com.": Verdict.REJECT_STALE,
    "status.example.com.": Verdict.INDEPENDENT,
    "docs.customer.example.com.": Verdict.INDEPENDENT,
}


def main(argv: list[str] | None = None) -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--zone",
        action="append",
        metavar="ORIGIN=FILE",
        help="load a master file (repeatable); defaults to the bundled demo zones",
    )
    parser.add_argument(
        "--allow",
        action="append",
        metavar="ZONE",
        help="customer-approved terminal zone (repeatable)",
    )
    parser.add_argument(
        "--name",
        action="append",
        metavar="QNAME",
        help="name to audit (repeatable); defaults to every CNAME owner "
        "plus the bundled independent records",
    )
    parser.add_argument(
        "--show-messages",
        action="store_true",
        help="print the synthesized dns.message response for each audit",
    )
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="assert the bundled demo produces the expected verdicts",
    )
    args = parser.parse_args(argv)

    zone_specs = args.zone or [
        f"example.com={os.path.join(here, 'cname_audit', 'example.com.zone')}",
        f"customer.example.com="
        f"{os.path.join(here, 'cname_audit', 'customer.example.com.zone')}",
    ]
    zones = []
    for spec in zone_specs:
        origin, _, path = spec.partition("=")
        zones.append(dns.zone.from_file(path, origin=origin, relativize=False))
    zoneset = ZoneSet(zones)

    if not args.zone:
        # 模拟来自其他实现的“损坏”区域数据：dnspython 的区文件加载器和
        # 节点 API 都会阻止 CNAME 与其他记录共存，因此直接操作底层列表，
        # 注入 RFC 2181 禁止的同名冲突，供核验器识别。
        demo_origin = dns.name.from_text("example.com.")
        view = zoneset.by_origin[demo_origin]
        node = view.zone.get_node(dns.name.from_text("conflict.example.com."))
        stale_txt = dns.rdataset.from_text(
            IN, dns.rdatatype.TXT, 3600, '"stale marketing record"'
        )
        node.rdatasets.append(stale_txt)

    allowed = {
        dns.name.from_text(text) for text in (args.allow or ["customer.example.com."])
    }
    auditor = ChainAuditor(zoneset, allowed)

    if args.name:
        qnames = [dns.name.from_text(text) for text in args.name]
    else:
        qnames = sorted(
            {
                owner
                for view in zoneset.views
                for owner, node in view.zone.nodes.items()
                if view.covering_cut(owner) is None
                and node.get_rdataset(IN, dns.rdatatype.CNAME) is not None
            }
        )
        for extra in ("status.example.com.", "docs.customer.example.com."):
            name = dns.name.from_text(extra)
            view = zoneset.find(name)
            if view is not None and view.zone.get_node(name) is not None:
                qnames.append(name)

    reports = [auditor.audit(qname) for qname in qnames]
    print(render(zoneset, allowed, reports))

    if args.show_messages:
        for report in reports:
            print()
            print(f"== 合成响应消息: {report.qname} ==")
            print(report.response.to_text())

    if args.self_check:
        failures = []
        missing_names = {dns.name.from_text(n) for n in SELF_CHECK} - {
            r.qname for r in reports
        }
        if missing_names:
            failures.append(f"期望审核的名字缺失: {missing_names}")
        for report in reports:
            expected = SELF_CHECK.get(str(report.qname))
            if expected is not None and report.verdict is not expected:
                failures.append(
                    f"{report.qname}: 期望 {expected.name}, 实际 {report.verdict.name}"
                )
        missing = {b.cut for b in boundaries(zoneset) if not b.child_loaded}
        if missing != {dns.name.from_text("lab.customer.example.com.")}:
            failures.append(f"不完整边界不符预期: {missing}")
        if failures:
            print()
            print("自检失败:")
            for failure in failures:
                print(f"    {failure}")
            return 1
        print()
        print("自检通过：仅合法内归属链可发布，其余情形均被正确拦截或放行。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
