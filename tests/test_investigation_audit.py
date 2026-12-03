# -*- coding: utf-8 -*-
"""Tests for the offline signed-JSON consistency audit demo."""

import json
import tempfile
import unittest
from pathlib import Path

from investigation_audit.core import (
    MATERIALS_COMPLETE,
    MATERIALS_INCOMPLETE,
    VERDICT_MATERIALS_INCOMPLETE,
    VERDICT_NOT_REUSABLE,
    VERDICT_SAME_PROOF,
)
from investigation_audit.fixtures import ENTITY, KEY_VERSION, SEALED_VALUE, build_demo_workspace
from investigation_audit.runner import audit_root, expectation_failures, write_reports
from investigation_audit.__main__ import main as cli_main

REPO_ROOT = Path(__file__).resolve().parent.parent


class DemoWorkspaceTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="investigation-audit-")
        cls.root = Path(cls._tmp.name) / "audit_work"
        build_demo_workspace(cls.root)
        cls.bundle = audit_root(cls.root)
        cls.json_path, cls.md_path = write_reports(cls.root, cls.bundle)
        cls.report_md = cls.md_path.read_text(encoding="utf-8")
        cls.result_json = cls.json_path.read_text(encoding="utf-8")
        cls.cases = {case["case_id"]: case for case in cls.bundle["cases"]}
        cls.key_meta = json.loads(
            (cls.root / "keys" / "key_meta.json").read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_three_cases_present_and_expectations_met(self):
        self.assertEqual(
            set(self.cases),
            {
                "case_01_consistent_pair",
                "case_02_approval_changed",
                "case_03_materials_incomplete",
            },
        )
        self.assertEqual(expectation_failures(self.bundle), [])

    def test_case_one_two_identical_proofs_carrier_only(self):
        case = self.cases["case_01_consistent_pair"]
        self.assertEqual(case["verdict"]["code"], VERDICT_SAME_PROOF)
        self.assertTrue(case["canonical"]["equal"])
        self.assertEqual(case["canonical"]["protected_diff_count"], 0)
        self.assertGreater(case["canonical"]["unsigned_diff_count"], 0)
        self.assertTrue(case["signature"]["verification_copy_a"]["valid"])
        self.assertTrue(case["signature"]["verification_copy_b"]["valid"])
        self.assertEqual(case["materials"]["classification"], MATERIALS_COMPLETE)
        self.assertIn("同一", case["verdict"]["conclusion_zh"])
        # The two carriers really do differ in serialization.
        self.assertNotEqual(case["copies"][0]["sha256"],
                            case["copies"][1]["sha256"])
        self.assertNotEqual(case["copies"][0]["indent"],
                            case["copies"][1]["indent"])

    def test_case_two_approval_change_forbids_signature_reuse(self):
        case = self.cases["case_02_approval_changed"]
        self.assertEqual(case["verdict"]["code"], VERDICT_NOT_REUSABLE)
        self.assertEqual(case["verdict"]["signature_reuse"], "forbidden")
        self.assertFalse(case["canonical"]["equal"])
        diffs = case["canonical"]["protected_diffs"]
        self.assertEqual([diff["path"] for diff in diffs], ["/approval/status"])
        self.assertEqual(diffs[0]["before"], "approved")
        self.assertEqual(diffs[0]["after"], "rejected")
        self.assertTrue(case["signature"]["signature_block_identical"])
        self.assertTrue(case["signature"]["verification_copy_a"]["valid"])
        self.assertFalse(case["signature"]["verification_copy_b"]["valid"])
        self.assertIn("不能沿用签名", case["verdict"]["conclusion_zh"])
        self.assertIn("不能沿用签名", self.report_md)

    def test_case_three_declared_materials_incomplete(self):
        case = self.cases["case_03_materials_incomplete"]
        self.assertEqual(case["verdict"]["code"], VERDICT_MATERIALS_INCOMPLETE)
        self.assertEqual(case["materials"]["classification"], MATERIALS_INCOMPLETE)
        self.assertTrue(case["canonical"]["equal"])
        self.assertTrue(case["signature"]["verification_copy_a"]["valid"])
        self.assertTrue(case["signature"]["verification_copy_b"]["valid"])
        statuses = {item["material_id"]: item["status"]
                    for item in case["materials"]["items"]}
        self.assertEqual(statuses["MAT-001"], "present_match")
        self.assertEqual(statuses["MAT-002"], "present_match")
        self.assertEqual(statuses["MAT-003"], "missing")
        missing_ids = [item["material_id"]
                        for item in case["materials"]["missing_or_invalid"]]
        self.assertEqual(missing_ids, ["MAT-003"])

    def test_report_and_json_never_restate_hidden_values_or_private_key(self):
        self.assertNotIn(SEALED_VALUE, self.report_md)
        self.assertNotIn(SEALED_VALUE, self.result_json)
        self.assertNotIn(self.key_meta["signing_key_b64"], self.report_md)
        self.assertNotIn(self.key_meta["signing_key_b64"], self.result_json)
        for case in self.bundle["cases"]:
            redacted_paths = [item["path"]
                              for item in case["redacted_fields"]["copy_a"]]
            self.assertIn("/sealed", redacted_paths)
            for item in case["redacted_fields"]["copy_a"]:
                self.assertNotIn("value", item)

    def test_cli_audit_all_and_audit_pair(self):
        rc = cli_main(["audit-all", "--root", str(self.root),
                       "--check-expectations"])
        self.assertEqual(rc, 0)
        out_json = self._tmp.name + "/pair_result.json"
        out_md = self._tmp.name + "/pair_report.md"
        verify_key_file = self.root / "keys" / (
            "verify_key.ed25519-%s.b64" % KEY_VERSION)
        case_dir = self.root / "cases" / "case_02_approval_changed"
        rc = cli_main([
            "audit-pair",
            str(case_dir / "genuine_approval.json"),
            str(case_dir / "approval_modified.json"),
            "--entity", ENTITY,
            "--verify-key", str(verify_key_file),
            "--key-version", KEY_VERSION,
            "--materials-dir", str(case_dir / "materials"),
            "--out-json", out_json,
            "--out-md", out_md,
        ])
        self.assertEqual(rc, 0)
        pair_result = json.loads(Path(out_json).read_text(encoding="utf-8"))
        self.assertEqual(pair_result["verdict"]["code"], VERDICT_NOT_REUSABLE)
        self.assertIn("不能沿用签名", Path(out_md).read_text(encoding="utf-8"))


class ShippedArtifactsTestCase(unittest.TestCase):
    """The audit_work/ artifacts left in the workspace must pass self-check."""

    def test_shipped_report_matches_expectations(self):
        root = REPO_ROOT / "audit_work"
        if not (root / "keys" / "key_meta.json").exists():
            self.skipTest("audit_work fixtures have not been generated")
        bundle = audit_root(root)
        self.assertEqual(expectation_failures(bundle), [])
        report = (root / "reports" / "consistency_report.md").read_text(
            encoding="utf-8")
        self.assertIn("不能沿用签名", report)
        self.assertNotIn(SEALED_VALUE, report)


if __name__ == "__main__":
    unittest.main(verbosity=2)
