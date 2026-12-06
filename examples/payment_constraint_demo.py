"""Runnable walkthrough of the payment cross-field constraint graph.

Run with the workspace virtualenv::

    .venv/bin/python examples/payment_constraint_demo.py

The script reproduces the task narrative end to end:

1. query the graph for the rules activated by the offline-cash category;
2. show that two low-privilege revisions differing only in internal_note
   receive the identical external result;
3. show that an authorized reviewer submitting the same materials gets a
   field-accurate rejection for the one genuinely violating order;
4. export the machine-readable graph catalog.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import payment_constraints as pc  # noqa: E402

PHONE = "13800138000"
GOOD_NOTE = f"现金交收-CASH8F3K2Q-{PHONE[-4:]}"
BAD_TAIL_NOTE = "现金交收-CASH8F3K2Q-1234"


def banner(title: str) -> None:
    print()
    print("=" * 72)
    print(title)
    print("=" * 72)


def public_material(note: str | None = None) -> dict:
    payload = {
        "order_id": "PAY-DEMO-001",
        "payment_method": pc.OFFLINE_CASH,
        "contact": {"name": "张伟", "phone": PHONE, "company": None},
    }
    if note is not None:
        payload["internal_note"] = note
    return payload


def main() -> int:
    graph = pc.build_payment_graph()

    banner("1. 可查约束图：选择 offline_cash（线下现金）后激活的关系")
    for rule in graph.rules_for_method(pc.OFFLINE_CASH):
        print(
            f"  {rule.rule_id:<28} [{rule.access.value:<9}] "
            f"responsible={rule.responsible_field:<18} {rule.label}"
        )
    print("  字段节点:", ", ".join(node.path for node in graph.nodes))

    operator = pc.Actor("operator-01", frozenset({pc.OPERATOR_ROLE}), "普通经办人")
    reviewer = pc.Actor("reviewer-01", frozenset({pc.REVIEWER_ROLE}), "审签员")

    banner("2. 低权限修订：两份普通修订单只在内部备注上有差异")
    repo_a = pc.PaymentRepository(public_material(GOOD_NOTE))
    repo_b = pc.PaymentRepository(public_material(BAD_TAIL_NOTE))
    public_a = pc.PublicRevisionService(repo_a).revise(
        operator, "PAY-DEMO-001", {"contact": {"phone": PHONE}}
    )
    public_b = pc.PublicRevisionService(repo_b).revise(
        operator, "PAY-DEMO-001", {"contact": {"phone": PHONE}}
    )
    surface_a = public_a.external_surface()
    surface_b = public_b.external_surface()
    print("  外部结果 A:", json.dumps(surface_a, ensure_ascii=False))
    print("  外部结果 B:", json.dumps(surface_b, ensure_ascii=False))
    assert surface_a == surface_b, "low-privilege external results must match"
    assert "internal_note" not in json.dumps(surface_a, ensure_ascii=False)
    print("  -> 两份外部结果完全一致，且均不含内部备注；低权限路径无法据分支反推备注值")

    banner("3. 获权审签岗提交同样材料：实际违约的一笔可定位到负责字段")
    review_service = pc.AuthorizedReviewService(pc.PaymentRepository())
    good = review_service.submit(reviewer, public_material(GOOD_NOTE))
    bad = review_service.submit(reviewer, public_material(BAD_TAIL_NOTE))
    print("  合规备注:", good.status, "->", good.order["internal_note"])
    print("  违约备注:", bad.status)
    print("  字段级错误:", json.dumps(bad.errors, ensure_ascii=False))
    for violation in bad.violations:
        rule = graph.rule(violation.rule_id)
        print(
            f"  命中规则 {violation.rule_id} -> 负责字段 {rule.responsible_field} "
            f"(节点访问级别 {graph.node(rule.responsible_field).access.value})"
        )
    assert good.accepted
    assert not bad.accepted
    assert set(bad.errors) == {"internal_note"}
    assert bad.violations[0].responsible_field == "internal_note"

    banner("4. 导出可查图目录（JSON / Markdown）")
    json_path = REPO_ROOT / "payment_constraint_graph.json"
    md_path = REPO_ROOT / "payment_constraint_graph.md"
    json_path.write_text(graph.to_json(), encoding="utf-8")
    md_path.write_text(graph.to_markdown(), encoding="utf-8")
    print(f"  wrote {json_path}")
    print(f"  wrote {md_path}")
    print()
    print("DEMO OK: all task guarantees verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
