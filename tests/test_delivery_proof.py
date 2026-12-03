# -*- coding: utf-8 -*-

"""End-to-end test that the delivery proof script proves localized revocation."""

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = ROOT / "delivery" / "delivery_checklist.py"

spec = importlib.util.spec_from_file_location("delivery_checklist_proof", SCRIPT_PATH)
delivery = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = delivery
spec.loader.exec_module(delivery)


class DeliveryChecklistProofTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenario = delivery.build_scenario()
        cls.checks = delivery.check_proof(cls.scenario)

    def test_all_in_memory_proof_checks_pass(self):
        failed = [check for check in self.checks if not check.passed]
        details = [check.name + " :: " + check.detail for check in failed]
        self.assertEqual(failed, [], chr(10).join(details))
        self.assertEqual(len(self.checks), 16)

    def test_revocation_is_local_to_one_product_line(self):
        cur = self.scenario.current_report
        pub = self.scenario.publication_report

        def conclusion(report, category, label):
            return report.category_conclusions[category][label]

        self.assertEqual(
            conclusion(cur, delivery.CATEGORY_PACKAGING, delivery.ALPHA_LABEL)["status"],
            delivery.STATUS_REVOKED,
        )
        self.assertEqual(
            conclusion(cur, delivery.CATEGORY_PACKAGING, delivery.BETA_LABEL)["status"],
            delivery.STATUS_ACCEPTED,
        )
        self.assertEqual(
            conclusion(cur, delivery.CATEGORY_LICENSE, delivery.ALPHA_LABEL)["status"],
            delivery.STATUS_ACCEPTED,
        )
        self.assertEqual(
            conclusion(cur, delivery.CATEGORY_LICENSE, delivery.BETA_LABEL)["status"],
            delivery.STATUS_ACCEPTED,
        )
        self.assertTrue(cur.proof_intact)
        self.assertTrue(pub.proof_intact)
        self.assertEqual(
            conclusion(pub, delivery.CATEGORY_PACKAGING, delivery.ALPHA_LABEL)["status"],
            delivery.STATUS_ACCEPTED,
        )

        combo = next(
            field for field in cur.fields if field.item_id == "COMBO-ALPHA-001"
        )
        self.assertTrue(combo.partial)
        self.assertFalse(combo.accepted)
        self.assertEqual(combo.status, delivery.STATUS_REVOKED)

        unknown = next(
            field for field in cur.fields if field.item_id == "BIZ-UNKNOWN-001"
        )
        self.assertEqual(unknown.status, delivery.STATUS_UNKNOWN_CATEGORY)

    def test_main_regenerates_artifacts_and_passes_disk_verification(self):
        exit_code = delivery.main()
        self.assertEqual(exit_code, 0)
        expected_files = [
            "test_keys.json",
            "delivery_checklist.signed.json",
            "publication_review.json",
            "current_review.json",
            "proof_checks.json",
        ]
        for filename in expected_files:
            self.assertTrue(
                (delivery.DELIVERY_DIR / filename).is_file(), filename
            )

        import json

        proof = json.loads(
            (delivery.DELIVERY_DIR / "proof_checks.json").read_text(encoding="utf-8")
        )
        self.assertTrue(proof["all_passed"])
        self.assertEqual(proof["passed"], proof["total"])


if __name__ == "__main__":
    unittest.main()
