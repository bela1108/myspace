#
# SPDX-License-Identifier: Apache-2.0
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from bandit.core import audit_groups
from bandit.core import config
from bandit.core import constants
from bandit.core import issue
from bandit.core import manager
from bandit.formatters import audit as audit_formatter

REPO_ROOT = Path(__file__).resolve().parents[3]
DEMO_ROOT = REPO_ROOT / "examples" / "audit_case_grouping"
PROBE_PATH = (
    REPO_ROOT
    / "tests"
    / "unit"
    / "formatters"
    / "fixtures"
    / "audit_case_probe.py"
)
ALERT_TEXT = "Audit probe observed the same harmless audit_touch operation"
RULE_VERSION = "1.4.2"


def make_issue(
    relative_file,
    line_number,
    operation_entry,
    module_name,
    scope_name,
    observed_at,
):
    test_issue = issue.Issue(
        constants.LOW,
        issue.Cwe.NOTSET,
        constants.HIGH,
        ALERT_TEXT,
        test_id="B990",
        lineno=line_number,
    )
    test_issue.fname = str(REPO_ROOT / relative_file)
    test_issue.test = "audit_case_probe"
    test_issue.linerange = [line_number]
    test_issue.module_qualname = module_name
    test_issue.scope_qualname = scope_name
    test_issue.operation_qualname = operation_entry
    test_issue.rule_version = RULE_VERSION
    test_issue.observed_at = observed_at
    return test_issue


class AuditGroupingTests(unittest.TestCase):
    def setUp(self):
        self.issues = [
            make_issue(
                "examples/audit_case_grouping/copies/alpha_copy.py",
                12,
                "examples.audit_case_grouping.copies.alpha_copy.audit_touch",
                "examples.audit_case_grouping.copies.alpha_copy",
                "examples.audit_case_grouping.copies.alpha_copy.record_alpha",
                "2026-12-04T02:00:00+00:00",
            ),
            make_issue(
                "examples/audit_case_grouping/copies/beta_copy.py",
                12,
                "examples.audit_case_grouping.copies.beta_copy.audit_touch",
                "examples.audit_case_grouping.copies.beta_copy",
                "examples.audit_case_grouping.copies.beta_copy.record_beta",
                "2026-12-04T02:00:01+00:00",
            ),
            make_issue(
                "examples/audit_case_grouping/modules/billing.py",
                11,
                "examples.audit_case_grouping.shared_entry.audit_touch",
                "examples.audit_case_grouping.modules.billing",
                "examples.audit_case_grouping.modules.billing.record_billing",
                "2026-12-04T02:00:02+00:00",
            ),
            make_issue(
                "examples/audit_case_grouping/modules/orders.py",
                11,
                "examples.audit_case_grouping.shared_entry.audit_touch",
                "examples.audit_case_grouping.modules.orders",
                "examples.audit_case_grouping.modules.orders.record_order",
                "2026-12-04T02:00:03+00:00",
            ),
        ]
        self.report = audit_groups.build_audit_report(
            self.issues,
            generated_at="2026-12-04T02:00:04Z",
            base_dir=REPO_ROOT,
        )

    def test_summary_retains_every_finding(self):
        summary = self.report["summary"]
        self.assertEqual(4, summary["finding_count"])
        self.assertEqual(3, summary["case_count"])
        self.assertEqual(1, summary["comparison_family_count"])
        self.assertEqual(
            1, summary["classification_counts"]["shared_call_entry"]
        )
        self.assertEqual(
            2, summary["classification_counts"]["single_occurrence"]
        )
        self.assertEqual(2, summary["shared_call_entry_event_count"])
        self.assertEqual(2, summary["standalone_case_event_count"])

    def test_shared_entry_is_one_case_with_two_events(self):
        shared_cases = [
            case
            for case in self.report["case_groups"]
            if case["classification"] == audit_groups.SHARED_CALL_ENTRY
        ]
        self.assertEqual(1, len(shared_cases))
        shared = shared_cases[0]
        self.assertEqual(2, shared["event_count"])
        self.assertEqual(2, shared["finding_count"])
        self.assertTrue(shared["individual_findings_retained"])
        self.assertEqual(
            "examples.audit_case_grouping.shared_entry.audit_touch",
            shared["operation"]["entry"],
        )
        self.assertEqual(
            [
                "examples/audit_case_grouping/modules/billing.py",
                "examples/audit_case_grouping/modules/orders.py",
            ],
            shared["distinct_relative_files"],
        )
        self.assertEqual(1, shared["event_span"]["scan_order_span"])
        self.assertEqual(
            1.0,
            shared["event_span"]["observed_duration_seconds"],
        )
        self.assertEqual(
            ["examples", "audit_case_grouping", "shared_entry"],
            shared["operation"]["defining_module_hierarchy"],
        )

    def test_duplicate_copies_remain_separate_cases(self):
        copy_cases = [
            case
            for case in self.report["case_groups"]
            if case["classification"] == audit_groups.SINGLE_OCCURRENCE
        ]
        self.assertEqual(2, len(copy_cases))
        self.assertNotEqual(
            copy_cases[0]["operation"]["entry"],
            copy_cases[1]["operation"]["entry"],
        )
        self.assertEqual(
            "alpha_copy.py",
            Path(copy_cases[0]["events"][0]["relative_file"]).name,
        )
        self.assertEqual(
            "beta_copy.py",
            Path(copy_cases[1]["events"][0]["relative_file"]).name,
        )

    def test_comparison_family_juxtaposes_without_merging(self):
        family = self.report["comparison_families"][0]
        self.assertEqual(
            audit_groups.MIXED_ENTRY_TOPOLOGY, family["relationship"]
        )
        self.assertTrue(family["side_by_side_review"])
        self.assertEqual(3, family["case_count"])
        self.assertEqual(4, family["finding_count"])
        self.assertEqual(
            {
                "B990",
                RULE_VERSION,
                ALERT_TEXT,
                "audit_touch",
            },
            {
                family["comparison_basis"]["rule_id"],
                family["comparison_basis"]["rule_version"],
                family["comparison_basis"]["issue_text"],
                family["comparison_basis"]["operation_name"],
            },
        )

    def test_rule_version_and_hierarchy_are_connected(self):
        self.assertEqual(
            [
                {
                    "test_id": "B990",
                    "test_name": "audit_case_probe",
                    "rule_version": RULE_VERSION,
                }
            ],
            self.report["rule_versions"],
        )
        alpha_event = self.report["case_groups"][0]["events"][0]
        self.assertEqual(
            [
                "examples",
                "audit_case_grouping",
                "copies",
                "alpha_copy",
            ],
            alpha_event["module_hierarchy"],
        )
        self.assertEqual(
            "examples.audit_case_grouping.copies.alpha_copy.record_alpha",
            alpha_event["scope"],
        )

    def test_report_contains_no_source_snippets(self):
        serialized = json.dumps(self.report)
        self.assertNotIn('"code"', serialized)
        self.assertNotIn("return {", serialized)
        for case in self.report["case_groups"]:
            for event in case["events"]:
                self.assertNotIn("code", event)
                self.assertNotIn("file_data", event)

    def test_formatter_writes_json_report(self):
        b_mgr = manager.BanditManager(config.BanditConfig(), "file")
        b_mgr.results.append(self.issues[0])
        with tempfile.NamedTemporaryFile(
            "w+", suffix=".json", delete=False
        ) as temporary:
            output_path = temporary.name

        try:
            with open(output_path, "w", encoding="utf-8") as output_file:
                audit_formatter.report(
                    b_mgr, output_file, constants.LOW, constants.LOW
                )
            with open(output_path, encoding="utf-8") as input_file:
                data = json.load(input_file)
            self.assertTrue(
                data["audit_schema"].startswith("bandit.audit_groups/")
            )
            self.assertEqual(1, data["summary"]["finding_count"])
            self.assertNotIn("code", json.dumps(data))
        finally:
            os.unlink(output_path)


class DemoPluginIntegrationTests(unittest.TestCase):
    def load_probe(self):
        spec = importlib.util.spec_from_file_location(
            "audit_case_probe_test", PROBE_PATH
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.audit_case_probe

    def run_demo_manager(self):
        plugin = self.load_probe()

        class ProbeTestSet:
            def get_tests(self, checktype):
                return [plugin] if checktype == "Call" else []

        b_mgr = manager.BanditManager(config.BanditConfig(), "file")
        b_mgr.b_ts = ProbeTestSet()
        b_mgr.discover_files([str(DEMO_ROOT)], recursive=True)
        b_mgr.run_tests()
        return b_mgr

    def test_demo_scan_produces_four_groupable_findings(self):
        b_mgr = self.run_demo_manager()
        self.assertEqual([], b_mgr.skipped)
        self.assertEqual(4, len(b_mgr.results))
        self.assertTrue(
            all(result.test_id == "B990" for result in b_mgr.results)
        )
        self.assertTrue(
            all(result.text == ALERT_TEXT for result in b_mgr.results)
        )
        self.assertTrue(
            all(
                result.rule_version == RULE_VERSION for result in b_mgr.results
            )
        )
        entries = {result.operation_qualname for result in b_mgr.results}
        self.assertIn(
            "examples.audit_case_grouping.shared_entry.audit_touch",
            entries,
        )
        self.assertIn(
            "examples.audit_case_grouping.copies.alpha_copy.audit_touch",
            entries,
        )
        self.assertIn(
            "examples.audit_case_grouping.copies.beta_copy.audit_touch",
            entries,
        )

        report = audit_groups.build_audit_report(
            b_mgr.results, base_dir=REPO_ROOT
        )
        self.assertEqual(4, report["summary"]["finding_count"])
        self.assertEqual(3, report["summary"]["case_count"])
        self.assertEqual(1, report["summary"]["comparison_family_count"])

    def test_demo_runner_json_stdout(self):
        runner = DEMO_ROOT / "run_audit_demo.py"
        completed = subprocess.run(
            [sys.executable, str(runner), "--json-stdout"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(
            0,
            completed.returncode,
            completed.stderr + completed.stdout,
        )
        report = json.loads(completed.stdout)
        self.assertEqual(4, report["summary"]["finding_count"])
        self.assertNotIn("code", completed.stdout)

    def test_audit_formatter_is_registered(self):
        from bandit.core import extension_loader

        self.assertIn("audit", extension_loader.MANAGER.formatter_names)


if __name__ == "__main__":
    unittest.main()
