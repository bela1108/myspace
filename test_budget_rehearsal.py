"""Tests for the JSON-Patch budget rehearsal / total-contract layer.

The acceptance core is the two bundled drafts in budget_scenarios/: both are
legal operation-by-operation, but only D-2026-12-A satisfies the configured
current-period total cap and carry-over cap.
"""

from __future__ import annotations

import contextlib
import copy
import io
import unittest
from decimal import Decimal
from pathlib import Path

import jsonpatch

import budget_rehearsal as br

SCENARIO_DIR = Path(__file__).resolve().parent / "budget_scenarios"


def load_scenario(name: str):
    return br.load_json_decimal(SCENARIO_DIR / name)


def make_contract(*, contract_id: str = "test-contract",
                  period: str = "2026-12", period_cap: str = "9999.00",
                  carry_cap: str = "9999.00", ratio: str = "1.00") -> br.TotalContract:
    return br.TotalContract(
        contract_id=contract_id,
        period=period,
        period_total_cap=Decimal(period_cap),
        carryover_total_cap=Decimal(carry_cap),
        carryover_ratio_max=Decimal(ratio),
    )


class DecimalStrictnessTests(unittest.TestCase):
    def test_money_coerces_decimal_str_and_int(self):
        self.assertEqual(br.money("1200.00"), Decimal("1200.00"))
        self.assertEqual(br.money(100), Decimal("100.00"))
        self.assertEqual(br.money(Decimal("1.234")), Decimal("1.23"))
        self.assertEqual(br.money("0"), Decimal("0.00"))

    def test_float_budget_values_are_rejected(self):
        with self.assertRaises(br.BudgetDecimalError):
            br.money(1.5)
        with self.assertRaises(br.BudgetDecimalError):
            br.to_decimal(0.1, what="budget")

    def test_bool_is_not_accepted_as_money(self):
        with self.assertRaises(br.BudgetDecimalError):
            br.money(True)

    def test_scenario_bundle_contains_no_float_values(self):
        documents = {
            name: load_scenario(name)
            for name in (
                "ledger.json",
                "contract.json",
                "draft_a_compliant.json",
                "draft_b_contract_breach.json",
            )
        }

        def walk(value):
            self.assertNotIsInstance(value, float)
            if isinstance(value, dict):
                for item in value.values():
                    walk(item)
            elif isinstance(value, list):
                for item in value:
                    walk(item)

        for document in documents.values():
            walk(document)

    def test_report_json_renders_decimals_as_strings(self):
        ledger = load_scenario("ledger.json")
        contract = br.TotalContract.from_dict(load_scenario("contract.json"))
        draft_a = br.Draft.from_file(SCENARIO_DIR / "draft_a_compliant.json")
        report = br.rehearse(ledger, draft_a, contract)
        serialized = br.dump_json_decimal(report.to_dict())
        self.assertIn('"period_total": "1000.00"', serialized)
        self.assertIn('"carryover_total": "180.00"', serialized)
        self.assertNotIn("Decimal(", serialized)


class AcceptanceScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ledger = load_scenario("ledger.json")
        cls.contract = br.TotalContract.from_dict(load_scenario("contract.json"))
        cls.draft_a = br.Draft.from_file(
            SCENARIO_DIR / "draft_a_compliant.json")
        cls.draft_b = br.Draft.from_file(
            SCENARIO_DIR / "draft_b_contract_breach.json")
        cls.report_a = br.rehearse(cls.ledger, cls.draft_a, cls.contract)
        cls.report_b = br.rehearse(cls.ledger, cls.draft_b, cls.contract)

    def test_both_drafts_are_valid_json_patch_documents(self):
        jsonpatch.JsonPatch(self.draft_a.ops)
        jsonpatch.JsonPatch(self.draft_b.ops)

    def test_draft_a_is_item_legal_and_contract_compliant(self):
        report = self.report_a
        self.assertTrue(report.patch_applied)
        self.assertTrue(report.accepted)
        self.assertEqual(report.item_issues, [])
        self.assertEqual(report.contract_violations, [])
        self.assertGreaterEqual(report.test_count, 7)
        self.assertTrue(all(
            step.status in ("applied", "test-passed") for step in report.steps))

        state = report.result_state
        self.assertEqual(
            br.money(state["accounts"]["archive-core"]["grant"]),
            Decimal("420.00"))
        self.assertEqual(
            br.money(state["accounts"]["stats-lab"]["grant"]),
            Decimal("380.00"))
        self.assertEqual(
            br.money(state["accounts"]["privacy-cell"]["grant"]),
            Decimal("200.00"))
        self.assertEqual(
            br.money(state["accounts"]["archive-core"]["carryover"]),
            Decimal("90.00"))
        self.assertEqual(
            br.money(state["accounts"]["stats-lab"]["carryover"]),
            Decimal("60.00"))
        self.assertEqual(
            br.money(state["accounts"]["privacy-cell"]["carryover"]),
            Decimal("30.00"))
        self.assertEqual(
            state["drafts"]["D-OLD-202611"]["status"], "revoked")

        self.assertEqual(report.after_totals.period_total, Decimal("1000.00"))
        self.assertEqual(
            report.after_totals.carryover_total, Decimal("180.00"))
        self.assertEqual(len(report.transfers), 1)
        transfer = report.transfers[0]
        self.assertEqual(transfer.source, "archive-core")
        self.assertEqual(transfer.target, "stats-lab")
        self.assertEqual(transfer.amount, Decimal("60.00"))

    def test_draft_b_is_item_legal_but_contract_rejected(self):
        report = self.report_b
        # Every operation, including every test precondition, applies.
        self.assertTrue(report.patch_applied)
        self.assertEqual(report.item_issues, [])
        self.assertTrue(all(
            step.status in ("applied", "test-passed") for step in report.steps))
        self.assertFalse(report.accepted)

        violations = {v.code: v for v in report.contract_violations}
        self.assertEqual(
            set(violations),
            {br.CODE_PERIOD_TOTAL_EXCEEDED,
             br.CODE_CARRY_TOTAL_EXCEEDED})
        period_violation = violations[br.CODE_PERIOD_TOTAL_EXCEEDED]
        self.assertEqual(period_violation.actual, "1120.00")
        self.assertEqual(period_violation.limit, "1100.00")
        self.assertEqual(period_violation.excess, "20.00")
        carry_violation = violations[br.CODE_CARRY_TOTAL_EXCEEDED]
        self.assertEqual(carry_violation.actual, "270.00")
        self.assertEqual(carry_violation.limit, "180.00")
        self.assertEqual(carry_violation.excess, "90.00")

        self.assertEqual(len(report.transfers), 1)
        self.assertEqual(
            (report.transfers[0].source, report.transfers[0].target,
             report.transfers[0].amount),
            ("archive-core", "privacy-cell", Decimal("40.00")))

    def test_exactly_one_of_the_two_drafts_is_accepted(self):
        self.assertTrue(self.report_a.accepted)
        self.assertFalse(self.report_b.accepted)
        self.assertNotEqual(
            self.report_a.accepted, self.report_b.accepted)

    def test_acceptance_script_exits_zero(self):
        import acceptance_budget

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            return_code = acceptance_budget.main()
        self.assertEqual(return_code, 0)
        self.assertIn("ACCEPTANCE PASSED", output.getvalue())
        report_file = SCENARIO_DIR / "acceptance_report.json"
        self.assertTrue(report_file.exists())
        archived = load_scenario("acceptance_report.json")
        self.assertTrue(
            archived["acceptance_invariant"]["exactly_one_draft_accepted"])


class TestPreconditionAndAtomicityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = load_scenario("ledger.json")
        self.contract = make_contract()

    def test_failed_test_aborts_without_touching_ledger(self):
        snapshot = copy.deepcopy(self.ledger)
        draft = br.Draft(
            "T-FAILED-TEST", "wrong guard value",
            [
                {"op": "test",
                 "path": "/accounts/archive-core/grant",
                 "value": Decimal("1.00")},
                {"op": "replace",
                 "path": "/accounts/archive-core/grant",
                 "value": Decimal("999.00")},
            ])
        report = br.rehearse(self.ledger, draft, self.contract)

        self.assertFalse(report.accepted)
        self.assertFalse(report.patch_applied)
        self.assertIsNone(report.result_state)
        self.assertEqual(len(report.steps), 1)
        self.assertEqual(report.steps[0].status, "failed")
        self.assertIn("JsonPatchTestFailed", report.failure or "")
        self.assertEqual(self.ledger, snapshot)

    def test_missing_path_operation_fails(self):
        draft = br.Draft(
            "T-MISSING-PATH", "unknown account",
            [{"op": "replace",
              "path": "/accounts/ghost-account/grant",
              "value": Decimal("1.00")}])
        report = br.rehearse(self.ledger, draft, self.contract)
        self.assertFalse(report.patch_applied)
        self.assertEqual(report.steps[0].status, "failed")
        self.assertIn("JsonPointerException", report.failure or "")

    def test_passing_test_guard_then_mutation_applies(self):
        draft = br.Draft(
            "T-GUARD-OK", "guarded increase",
            [
                {"op": "test", "path": "/period/current",
                 "value": "2026-12"},
                {"op": "test",
                 "path": "/accounts/privacy-cell/grant",
                 "value": Decimal("200.00")},
                {"op": "replace",
                 "path": "/accounts/privacy-cell/grant",
                 "value": Decimal("260.00")},
            ])
        contract = make_contract(period_cap="5000.00")
        report = br.rehearse(self.ledger, draft, contract)
        self.assertTrue(
            report.accepted,
            msg=(report.failure,
                 [i.message for i in report.item_issues],
                 [v.message for v in report.contract_violations]))
        self.assertEqual(report.steps[0].status, "test-passed")
        self.assertEqual(report.steps[1].status, "test-passed")
        self.assertEqual(
            report.result_state["accounts"]["privacy-cell"]["grant"],
            Decimal("260.00"))


class CrossAccountMoveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = load_scenario("ledger.json")
        self.scenario_contract = br.TotalContract.from_dict(
            load_scenario("contract.json"))

    def test_builder_transfer_is_guarded_and_conserves_total(self):
        builder = br.DraftBuilder(self.ledger, "T-MOVE-BUILDER", "move")
        builder.transfer_grant("archive-core", "stats-lab", "60.00")
        draft = builder.build()
        report = br.rehearse(self.ledger, draft, self.scenario_contract)
        self.assertTrue(
            report.accepted,
            msg=([i.message for i in report.item_issues]
                 + [v.message for v in report.contract_violations]))
        state = report.result_state
        self.assertEqual(
            state["accounts"]["archive-core"]["grant"], Decimal("420.00"))
        self.assertEqual(
            state["accounts"]["stats-lab"]["grant"], Decimal("380.00"))
        self.assertEqual(
            report.before_totals.period_total,
            report.after_totals.period_total)
        self.assertEqual(len(report.transfers), 1)
        self.assertEqual(report.transfers[0].amount, Decimal("60.00"))

    def test_builder_rejects_move_exceeding_source_quota(self):
        builder = br.DraftBuilder(self.ledger, "T-MOVE-TOO-BIG", "move")
        with self.assertRaises(br.BudgetRehearsalError):
            builder.transfer_grant(
                "privacy-cell", "stats-lab", Decimal("9999.00"))

    def test_negative_debit_is_an_item_issue(self):
        draft = br.Draft(
            "T-NEGATIVE", "overdrawn source",
            [
                {"op": "test",
                 "path": "/accounts/archive-core/grant",
                 "value": Decimal("480.00")},
                {"op": "replace",
                 "path": "/accounts/archive-core/grant",
                 "value": Decimal("-5.00")},
            ])
        report = br.rehearse(self.ledger, draft, make_contract())
        self.assertTrue(report.patch_applied)
        self.assertFalse(report.accepted)
        self.assertIn(
            br.CODE_NEGATIVE_AMOUNT,
            {issue.code for issue in report.item_issues})


class CarryoverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = load_scenario("ledger.json")

    @staticmethod
    def _carry_ops(entries):
        ops = [{"op": "test", "path": "/period/current",
                "value": "2026-12"}]
        for account, amount in entries:
            ops.append({"op": "test",
                        "path": f"/accounts/{account}/carryover",
                        "value": Decimal("0.00")})
            ops.append({"op": "replace",
                        "path": f"/accounts/{account}/carryover",
                        "value": Decimal(amount)})
        return ops

    def test_each_carry_within_unused_passes_item_rules(self):
        draft = br.Draft(
            "T-CARRY-ITEM-OK", "max per-account carry",
            self._carry_ops([
                ("archive-core", "150.00"),
                ("stats-lab", "90.00"),
                ("privacy-cell", "30.00"),
            ]))
        report = br.rehearse(self.ledger, draft, make_contract())
        self.assertEqual(report.item_issues, [])
        self.assertTrue(report.accepted)
        self.assertEqual(
            report.after_totals.carryover_total, Decimal("270.00"))

    def test_carry_over_unused_is_item_issue_even_with_loose_contract(self):
        draft = br.Draft(
            "T-CARRY-TOO-MUCH", "above unused",
            self._carry_ops([("archive-core", "200.00")]))
        report = br.rehearse(self.ledger, draft, make_contract())
        self.assertTrue(report.patch_applied)
        self.assertEqual(len(report.item_issues), 1)
        issue = report.item_issues[0]
        self.assertEqual(issue.code, br.CODE_CARRY_EXCEEDS_UNUSED)
        self.assertEqual(issue.actual, "200.00")
        self.assertEqual(issue.limit, "150.00")
        self.assertFalse(report.accepted)

    def test_carry_ratio_is_configurable(self):
        too_much = br.Draft(
            "T-RATIO-BAD", "ratio 0.5",
            self._carry_ops([("archive-core", "80.00")]))
        report = br.rehearse(
            self.ledger, too_much, make_contract(ratio="0.50"))
        self.assertIn(
            br.CODE_CARRY_EXCEEDS_UNUSED,
            {issue.code for issue in report.item_issues})
        self.assertEqual(report.item_issues[0].limit, "75.00")

        within_ratio = br.Draft(
            "T-RATIO-OK", "ratio 0.5",
            self._carry_ops([("archive-core", "70.00")]))
        report_ok = br.rehearse(
            self.ledger, within_ratio, make_contract(ratio="0.50"))
        self.assertEqual(report_ok.item_issues, [])
        self.assertTrue(report_ok.accepted)


class RevocationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger = load_scenario("ledger.json")
        self.contract = br.TotalContract.from_dict(
            load_scenario("contract.json"))

    def test_builder_revokes_pending_draft(self):
        builder = br.DraftBuilder(self.ledger, "T-REVOKE-OK", "revoke old")
        builder.revoke_draft("D-OLD-202611")
        report = br.rehearse(self.ledger, builder.build(), self.contract)
        self.assertTrue(
            report.accepted,
            msg=[i.message for i in report.item_issues])
        self.assertEqual(
            report.result_state["drafts"]["D-OLD-202611"]["status"],
            "revoked")

    def test_guard_blocks_revoking_effective_draft(self):
        draft = br.Draft(
            "T-REVOKE-EFFECTIVE-GUARD", "revoke effective",
            [
                {"op": "test",
                 "path": "/drafts/D-EFF-202611/status",
                 "value": "draft"},
                {"op": "replace",
                 "path": "/drafts/D-EFF-202611/status",
                 "value": "revoked"},
            ])
        report = br.rehearse(self.ledger, draft, self.contract)
        self.assertFalse(report.patch_applied)
        self.assertIn("JsonPatchTestFailed", report.failure or "")
        self.assertEqual(
            self.ledger["drafts"]["D-EFF-202611"]["status"], "effective")

    def test_revoking_effective_draft_without_guard_is_item_issue(self):
        draft = br.Draft(
            "T-REVOKE-EFFECTIVE-NO-GUARD", "bare revoke",
            [{"op": "replace",
              "path": "/drafts/D-EFF-202611/status",
              "value": "revoked"}])
        report = br.rehearse(self.ledger, draft, self.contract)
        self.assertTrue(report.patch_applied)
        self.assertIn(
            br.CODE_REVOKE_NOT_DRAFT,
            {issue.code for issue in report.item_issues})


class ApprovalGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ledger = load_scenario("ledger.json")
        cls.contract = br.TotalContract.from_dict(load_scenario("contract.json"))
        cls.draft_a = br.Draft.from_file(
            SCENARIO_DIR / "draft_a_compliant.json")
        cls.draft_b = br.Draft.from_file(
            SCENARIO_DIR / "draft_b_contract_breach.json")

    def test_rehearsal_never_consumes_approval(self):
        book = br.ApprovalBook()
        br.rehearse(self.ledger, self.draft_a, self.contract)
        br.rehearse(self.ledger, self.draft_b, self.contract)
        self.assertEqual(book.consumed, 0)
        self.assertEqual(book.events, [])

    def test_commit_accepted_draft_consumes_exactly_one_approval(self):
        book = br.ApprovalBook()
        result = br.commit_draft(
            self.ledger, self.draft_a, self.contract, book)
        self.assertTrue(result.committed)
        self.assertIsNotNone(result.ledger)
        self.assertEqual(book.consumed, 1)
        self.assertEqual(book.events[0].draft_id, "D-2026-12-A")
        self.assertEqual(book.events[0].period_total, "1000.00")
        self.assertEqual(book.events[0].carryover_total, "180.00")
        self.assertEqual(
            result.ledger["drafts"]["D-2026-12-A"]["status"], "effective")
        self.assertEqual(
            result.ledger["drafts"]["D-OLD-202611"]["status"], "revoked")
        # The caller's ledger stays at the pre-commit state.
        self.assertEqual(
            self.ledger["drafts"]["D-OLD-202611"]["status"], "draft")
        self.assertEqual(
            self.ledger["accounts"]["archive-core"]["grant"],
            Decimal("480.00"))

    def test_commit_rejected_draft_consumes_nothing_and_keeps_ledger(self):
        snapshot = copy.deepcopy(self.ledger)
        book = br.ApprovalBook()
        result = br.commit_draft(
            self.ledger, self.draft_b, self.contract, book)
        self.assertFalse(result.committed)
        self.assertIsNone(result.ledger)
        self.assertIsNone(result.approval)
        self.assertEqual(book.consumed, 0)
        self.assertEqual(book.events, [])
        self.assertEqual(self.ledger, snapshot)

    def test_commit_failed_patch_consumes_nothing(self):
        bad = br.Draft(
            "T-COMMIT-FAIL", "failing precondition",
            [{"op": "test", "path": "/does/not/exist", "value": 1}])
        book = br.ApprovalBook()
        result = br.commit_draft(self.ledger, bad, self.contract, book)
        self.assertFalse(result.committed)
        self.assertEqual(book.consumed, 0)

    def test_each_successful_commit_consumes_one_event(self):
        book = br.ApprovalBook()
        first = br.commit_draft(
            self.ledger, self.draft_a, self.contract, book)
        second_draft = br.DraftBuilder(
            self.ledger, "D-REV-ONLY", "revoke only").revoke_draft(
            "D-OLD-202611").build()
        second = br.commit_draft(
            self.ledger, second_draft, self.contract, book)
        self.assertTrue(first.committed)
        self.assertTrue(second.committed)
        self.assertEqual(book.consumed, 2)
        self.assertEqual(
            [event.draft_id for event in book.events],
            ["D-2026-12-A", "D-REV-ONLY"])


class ContractConfigurabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ledger = load_scenario("ledger.json")
        cls.scenario_contract = br.TotalContract.from_dict(
            load_scenario("contract.json"))
        cls.draft_b = br.Draft.from_file(
            SCENARIO_DIR / "draft_b_contract_breach.json")
        cls.draft_a = br.Draft.from_file(
            SCENARIO_DIR / "draft_a_compliant.json")

    def test_relaxed_contract_accepts_draft_b(self):
        loose = make_contract(
            contract_id="loose", period_cap="9999.00", carry_cap="9999.00")
        report = br.rehearse(self.ledger, self.draft_b, loose)
        self.assertEqual(report.item_issues, [])
        self.assertEqual(report.contract_violations, [])
        self.assertTrue(report.accepted)

    def test_stricter_contract_rejects_draft_a(self):
        strict = make_contract(
            contract_id="strict", period_cap="900.00", carry_cap="50.00")
        report = br.rehearse(self.ledger, self.draft_a, strict)
        codes = {v.code for v in report.contract_violations}
        self.assertEqual(
            codes,
            {br.CODE_PERIOD_TOTAL_EXCEEDED,
             br.CODE_CARRY_TOTAL_EXCEEDED})
        self.assertFalse(report.accepted)

    def test_cap_equality_is_allowed(self):
        report_a = br.rehearse(
            self.ledger, self.draft_a, self.scenario_contract)
        self.assertEqual(report_a.contract_violations, [])
        at_cap = br.TotalContract(
            contract_id="at-cap",
            period=self.scenario_contract.period,
            period_total_cap=report_a.after_totals.period_total,
            carryover_total_cap=report_a.after_totals.carryover_total,
            carryover_ratio_max=Decimal("1.00"))
        self.assertEqual(
            br.evaluate_contract(report_a.result_state, at_cap), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
