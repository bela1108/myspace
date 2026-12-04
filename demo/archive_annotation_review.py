"""End-to-end archive-approval demo for component-level URL annotations.

Two review chains start from different archive URLs and converge on the same
demo address:

* Chain A keeps the originally audited path verbatim; every annotation stays
  applicable and is retained.
* Chain B replaces the draft components through AnnotatedURIReference.copy_with
  and then resolves the result against the audited archive base with
  resolve_with.  Still-applicable annotations (the stable case segment) are
  retained; stale ones are explicitly revoked.  A reviewer's unauthorized
  revocation is denied while the source archivist's revocation is recorded.

Running this script writes review_report.md and review_report.json (plus a
Chinese-named copy of the Markdown report) next to the repository root.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional
from typing import Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"
if SRC_ROOT.is_dir() and str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from rfc3986.annotations import Actor
from rfc3986.annotations import Annotation
from rfc3986.annotations import AnnotationLedger
from rfc3986.annotations import AnnotationRevocationDenied
from rfc3986.annotations import AnnotationSource
from rfc3986.annotations import AnnotatedURIReference
from rfc3986.annotations import ChainStep
from rfc3986.annotations import Component
from rfc3986.annotations import ReviewChain
from rfc3986.annotations import ReviewReport
from rfc3986.uri import URIReference

DEMO_ADDRESS = (
    "https://archive.example/archives/2026-12/py140-019/demo"
    "?case=py140-019&review=approved#decision"
)
AUDITED_BASE = "https://archive.example"
DEMO_PATH = "/archives/2026-12/py140-019/demo"
DEMO_QUERY = "case=py140-019&review=approved"
DEMO_FRAGMENT = "decision"

DRAFT_ADDRESS = (
    "/archives/2026-12/py140-019/old-entry?draft=1#old-top"
)

SCENARIO_TIMESTAMP = "2026-12-05T00:30:00+08:00"

LIN_SOURCE = AnnotationSource(
    actor="lin.archivist",
    role="archivist",
    approval_id="ARC-2026-1205-019",
    origin="archive://dossiers/ds20261204-myspace-py140-019/approval",
    timestamp="2026-12-05T00:10:00+08:00",
)
ZHOU_SOURCE = AnnotationSource(
    actor="zhou.archivist",
    role="archivist",
    approval_id="ARC-2026-1120-077",
    origin="archive://dossiers/py140-019-draft/approval",
    timestamp="2026-11-20T09:00:00+08:00",
)

REVIEWER = Actor(name="qian.reviewer", role="reviewer")
SOURCE_ARCHIVIST = Actor(name="zhou.archivist", role="archivist")


def approved_annotations() -> Sequence[Annotation]:
    """The annotations attached to the originally audited demo URL."""
    return (
        Annotation(
            id="a-scheme--https",
            component=Component.SCHEME,
            note="已审核：演示地址只允许 https 传输方案",
            source=LIN_SOURCE,
            binding="https",
        ),
        Annotation(
            id="a-authority-archive",
            component=Component.AUTHORITY,
            note="已审核：authority 与审批回执上的档案主机一致",
            source=LIN_SOURCE,
            binding="archive.example",
        ),
        Annotation(
            id="a-host-archive",
            component=Component.HOST,
            note="已审核：归档主机 archive.example 在白名单内",
            source=LIN_SOURCE,
            binding="archive.example",
        ),
        Annotation(
            id="a-path-demo",
            component=Component.PATH,
            note="已审核：沿用原审核过的归档路径",
            source=LIN_SOURCE,
            binding=DEMO_PATH,
        ),
        Annotation(
            id="a-case-segment",
            component=Component.PATH,
            selector="3",
            note="已审核：路径第 4 段案件号 py140-019 与档案编号一致",
            source=LIN_SOURCE,
            binding="py140-019",
        ),
        Annotation(
            id="a-query-review",
            component=Component.QUERY,
            selector="review",
            note="已审核：review=approved 表示审批通过",
            source=LIN_SOURCE,
            binding="approved",
        ),
        Annotation(
            id="a-fragment-decision",
            component=Component.FRAGMENT,
            note="已审核：片段指向复核决定章节 decision",
            source=LIN_SOURCE,
            binding=DEMO_FRAGMENT,
        ),
    )


def draft_annotations() -> Sequence[Annotation]:
    """The annotations carried by the earlier draft chain."""
    return (
        Annotation(
            id="b-path-old-entry",
            component=Component.PATH,
            note="旧草稿整体路径 /old-entry，发布时将替换为正式 demo 路径",
            source=ZHOU_SOURCE,
            binding="/archives/2026-12/py140-019/old-entry",
        ),
        Annotation(
            id="b-case-segment-stable",
            component=Component.PATH,
            selector="3",
            note="稳定案件号片段 py140-019 不随草稿路径整体替换而失效",
            source=ZHOU_SOURCE,
            binding="py140-019",
        ),
        Annotation(
            id="b-query-draft-flag",
            component=Component.QUERY,
            selector="draft",
            note="旧草稿标记 draft=1，正式发布前撤去",
            source=ZHOU_SOURCE,
            binding="1",
        ),
        Annotation(
            id="b-fragment-old-top",
            component=Component.FRAGMENT,
            note="旧章节锚点 old-top，替换后不再适用",
            source=ZHOU_SOURCE,
            binding="old-top",
        ),
    )


def build_archive_review(generated_at: Optional[str] = None) -> ReviewReport:
    """Run both chains and assemble the review report."""
    annotations_a = approved_annotations()

    # Chain A: keep the originally audited path, identity copy_with.
    approved = AnnotatedURIReference.from_string(
        DEMO_ADDRESS, annotations=annotations_a
    )
    chain_a_final = approved.copy_with()
    chain_a = ReviewChain(
        chain_id="chain-a-original-audited-path",
        title="决定一：沿用原审核过的路径（Chain A）",
        decision="adopt_original_audited_path",
        start_url=DEMO_ADDRESS,
        final_url=chain_a_final.unsplit(),
        steps=(
            ChainStep(
                operation="copy_with",
                description=(
                    "对原审核地址执行不带替换的 copy_with，沿用原审核路径与"
                    "全部组件注释"
                ),
                before_url=DEMO_ADDRESS,
                after_url=chain_a_final.unsplit(),
                decisions=chain_a_final.decisions,
            ),
        ),
        initial_annotations=annotations_a,
    )

    # Chain B: permission-gated removals first, then component replacement
    # via copy_with and RFC 3986 resolution via resolve_with.
    ledger = AnnotationLedger(draft_annotations())

    try:
        ledger.revoke(
            "b-fragment-old-top",
            REVIEWER,
            "复核员尝试撤去旧锚点注释，但复核角色没有移除权限",
            timestamp=SCENARIO_TIMESTAMP,
        )
    except AnnotationRevocationDenied:
        pass

    ledger.revoke(
        "b-query-draft-flag",
        SOURCE_ARCHIVIST,
        "原审批人在发布前显式撤去草稿标记参数注释",
        timestamp=SCENARIO_TIMESTAMP,
        approval_id="ARC-2026-1205-019",
    )

    draft = AnnotatedURIReference.from_string(
        DRAFT_ADDRESS, annotations=ledger.active()
    )
    chain_b_step1 = draft.copy_with(
        path=DEMO_PATH,
        query=DEMO_QUERY,
        fragment=DEMO_FRAGMENT,
    )

    chain_b_final = chain_b_step1.resolve_with(AUDITED_BASE)

    ledger.record_system_revocations(chain_b_step1.revocations)

    chain_b = ReviewChain(
        chain_id="chain-b-replace-and-converge",
        title="决定二：替换组件后恰好收敛到同一演示地址（Chain B）",
        decision="replace_components_then_converge",
        start_url=DRAFT_ADDRESS,
        final_url=chain_b_final.unsplit(),
        steps=(
            ChainStep(
                operation="copy_with",
                description=(
                    "用 copy_with 将 path/query/fragment 替换为正式演示组件，"
                    "组件语义引擎逐项裁决注释适用性"
                ),
                before_url=DRAFT_ADDRESS,
                after_url=chain_b_step1.unsplit(),
                decisions=chain_b_step1.decisions,
            ),
            ChainStep(
                operation="resolve_with",
                description=(
                    "以审核过的档案基址解析绝对路径替换引用，补齐 "
                    "scheme/authority，并用 resolve 语义复核"
                ),
                before_url=chain_b_step1.unsplit(),
                after_url=chain_b_final.unsplit(),
                decisions=chain_b_final.decisions,
            ),
        ),
        initial_annotations=draft_annotations(),
    )

    stock_relative = URIReference.from_string(
        DEMO_PATH + "?" + DEMO_QUERY + "#" + DEMO_FRAGMENT
    )
    stock_resolved = stock_relative.resolve_with(
        URIReference.from_string(AUDITED_BASE)
    )

    convergence_confirmed = (
        chain_a_final.unsplit() == chain_b_final.unsplit() == DEMO_ADDRESS
        and stock_resolved.unsplit() == DEMO_ADDRESS
    )
    convergence_note = (
        "Chain A 终点、Chain B 终点与原生 rfc3986 resolve_with 结果均为 "
        f"{DEMO_ADDRESS}"
    )

    report = ReviewReport(
        title="档案审批注释复核报告（Archive Approval Annotation Review）",
        generated_at=generated_at or SCENARIO_TIMESTAMP,
        demo_address=DEMO_ADDRESS,
        chains=(chain_a, chain_b),
        permission_events=ledger.permission_events,
        revocations=ledger.revocations,
        convergence_confirmed=convergence_confirmed,
        convergence_note=convergence_note,
    )
    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the archive annotation two-chain demo."
    )
    parser.add_argument(
        "--output-dir",
        default=str(REPO_ROOT),
        help="Directory for review_report.md/json (default: repository root).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    report = build_archive_review()
    markdown_path, json_path = report.write(args.output_dir)
    chinese_path = Path(args.output_dir) / "复核报告.md"
    chinese_path.write_text(report.to_markdown(), encoding="utf-8")

    counts = report.counts()
    print(f"demo address: {report.demo_address}")
    print(
        "convergence: "
        f"{'confirmed' if report.convergence_confirmed else 'FAILED'}"
    )
    print(
        "decisions: "
        f"{counts['retained']} retained / {counts['revoked']} revoked; "
        f"permission events {counts['permission_allowed']} allowed + "
        f"{counts['permission_denied']} denied"
    )
    print(f"wrote {markdown_path}")
    print(f"wrote {json_path}")
    print(f"wrote {chinese_path}")
    return 0 if report.convergence_confirmed else 1


if __name__ == "__main__":
    raise SystemExit(main())
