#!/usr/bin/env python3
"""Acceptance runner for the research-archive budget rehearsal task.

Loads the decimal scenario bundle in budget_scenarios/ and rehearses the two
acceptance drafts under the configurable total contract:

* draft A (D-2026-12-A) is legal item-by-item AND satisfies the current
  period total cap and the carry-over cap;
* draft B (D-2026-12-B) is also legal item-by-item (every test precondition
  passes and every operation applies), but its aggregate result breaches both
  the period total cap and the carry-over cap.

The runner also drives the approval gate: committing A consumes exactly one
approval event, while committing B is rejected and consumes none.  It writes
budget_scenarios/acceptance_report.json and exits non-zero unless the exact
acceptance invariant holds (exactly one of the two drafts is accepted).

Run with:  .venv/bin/python acceptance_budget.py
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import budget_rehearsal as br

SCENARIO_DIR = Path(__file__).resolve().parent / "budget_scenarios"
REPORT_PATH = SCENARIO_DIR / "acceptance_report.json"


def load_bundle() -> tuple[dict[str, Any], br.TotalContract, br.Draft, br.Draft]:
    ledger = br.load_json_decimal(SCENARIO_DIR / "ledger.json")
    contract = br.TotalContract.from_dict(
        br.load_json_decimal(SCENARIO_DIR / "contract.json"))
    draft_a = br.Draft.from_file(SCENARIO_DIR / "draft_a_compliant.json")
    draft_b = br.Draft.from_file(SCENARIO_DIR / "draft_b_contract_breach.json")
    return ledger, contract, draft_a, draft_b


def _codes(report: br.RehearsalReport) -> set[str]:
    return {violation.code for violation in report.contract_violations}


def render_draft_section(label: str, draft: br.Draft,
                         commit: br.CommitResult,
                         contract: br.TotalContract) -> str:
    report = commit.report
    lines: list[str] = []
    lines.append("=" * 78)
    lines.append(f"草案 {label}: {draft.draft_id} — {draft.title}")
    lines.append("=" * 78)
    lines.append(f"操作数={len(draft.ops)}  test 前置={report.test_count}  "
                 f"补丁完整应用={report.patch_applied}")
    if report.failure:
        lines.append(f"失败位置: {report.failure}")

    lines.append("-" * 78)
    lines.append("逐操作预演（JSON Patch + 操作前 test）:")
    for step in report.steps:
        marker = {
            "applied": "OK  ",
            "test-passed": "TEST",
            "failed": "FAIL",
        }.get(step.status, step.status.upper())
        detail = f"  {step.detail}" if step.detail else ""
        before = ""
        after = ""
        if step.has_before and step.op_name != "test":
            before = f"  before={br.decimal_to_jsonable(step.before)}"
        if step.has_after and step.op_name != "test":
            after = f"  after={br.decimal_to_jsonable(step.after)}"
        lines.append(
            f"  [{step.index:>2}] {marker} {step.op_name:<7} {step.path}"
            f"{before}{after}{detail}")

    if report.transfers:
        lines.append("-" * 78)
        lines.append("识别到的跨账户移动:")
        for transfer in report.transfers:
            lines.append(
                f"  {transfer.amount} {transfer.field}: "
                f"{transfer.source} -> {transfer.target} "
                f"(op {transfer.debit_op} debit / op {transfer.credit_op} credit)")

    lines.append("-" * 78)
    before_totals = report.before_totals
    after_totals = report.after_totals
    after_period = after_totals.period_total if after_totals else "N/A"
    after_carry = after_totals.carryover_total if after_totals else "N/A"
    lines.append(
        f"总量: 本期 grant {before_totals.period_total} -> {after_period} "
        f"(合同上限 {contract.period_total_cap})")
    lines.append(
        f"      结转 carryover {before_totals.carryover_total} -> "
        f"{after_carry} (合同上限 {contract.carryover_total_cap})")

    if report.item_issues:
        lines.append("逐项合法性问题:")
        for issue in report.item_issues:
            lines.append(f"  - [{issue.code}] {issue.message}")
    else:
        lines.append("逐项合法性: 全部通过（每条操作单独成立）")

    if report.contract_violations:
        lines.append("总量合同违约:")
        for violation in report.contract_violations:
            lines.append(f"  - [{violation.code}] {violation.message}")
    else:
        lines.append("总量合同: 满足本期总额与结转限制")

    lines.append("-" * 78)
    if commit.committed and commit.approval is not None:
        lines.append(
            f"提交结果: 已生效；审批消耗 1 次 "
            f"(approval#{commit.approval.seq}, {commit.approval.draft_id})")
    else:
        lines.append("提交结果: 拒绝提交；审批消耗 0 次，台账保持不变")
    verdict = "ACCEPTED（可提交）" if report.accepted else "REJECTED（合同/规则不满足）"
    lines.append(f"预演结论: {verdict}")
    return chr(10).join(lines)


def main() -> int:
    ledger, contract, draft_a, draft_b = load_bundle()

    book_a = br.ApprovalBook()
    book_b = br.ApprovalBook()
    commit_a = br.commit_draft(ledger, draft_a, contract, book_a)
    commit_b = br.commit_draft(ledger, draft_b, contract, book_b)
    report_a = commit_a.report
    report_b = commit_b.report

    print(render_draft_section("A", draft_a, commit_a, contract))
    print()
    print(render_draft_section("B", draft_b, commit_b, contract))

    codes_b = _codes(report_b)
    checks: list[tuple[str, bool]] = [
        ("两份草案的补丁均完整应用、且无逐项规则问题（各自逐项合法）",
         report_a.patch_applied and report_b.patch_applied
         and not report_a.item_issues and not report_b.item_issues),
        ("草案 A 满足本期总额与结转限制并被接受", report_a.accepted),
        ("草案 B 被本期总额合同拒绝 (PERIOD_TOTAL_EXCEEDED)",
         br.CODE_PERIOD_TOTAL_EXCEEDED in codes_b),
        ("草案 B 被结转限制拒绝 (CARRYOVER_TOTAL_EXCEEDED)",
         br.CODE_CARRY_TOTAL_EXCEEDED in codes_b),
        ("两份草案中恰好一份满足合同",
         report_a.accepted and not report_b.accepted),
        ("A 提交恰好消耗 1 次审批",
         book_a.consumed == 1 and commit_a.committed),
        ("B 被拒绝且未消耗审批、未生成新台账",
         book_b.consumed == 0 and not commit_b.committed
         and commit_b.ledger is None),
        ("原始台账未被预演/拒绝提交修改",
         ledger["accounts"]["privacy-cell"]["grant"] == 200.00
         and ledger["drafts"]["D-OLD-202611"]["status"] == "draft"),
    ]

    print()
    print("=" * 78)
    print("验收检查")
    print("=" * 78)
    all_passed = True
    for description, passed in checks:
        all_passed = all_passed and passed
        print(f"  [{'PASS' if passed else 'FAIL'}] {description}")

    bundle = {
        "contract": contract.to_dict(),
        "acceptance_invariant": {
            "exactly_one_draft_accepted": report_a.accepted
            and not report_b.accepted,
            "draft_a_accepted": report_a.accepted,
            "draft_b_accepted": report_b.accepted,
        },
        "drafts": {
            "A": {
                "draft_id": draft_a.draft_id,
                "committed": commit_a.committed,
                "approval_book": book_a.to_dict(),
                "report": report_a.to_dict(),
            },
            "B": {
                "draft_id": draft_b.draft_id,
                "committed": commit_b.committed,
                "approval_book": book_b.to_dict(),
                "report": report_b.to_dict(),
            },
        },
    }
    REPORT_PATH.write_text(br.dump_json_decimal(bundle), encoding="utf-8")
    try:
        report_display = REPORT_PATH.relative_to(Path.cwd())
    except ValueError:
        report_display = REPORT_PATH
    print()
    print(f"机器可读报告已写入: {report_display}")
    print("ACCEPTANCE PASSED" if all_passed else "ACCEPTANCE FAILED")
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
