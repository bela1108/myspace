from __future__ import unicode_literals

import json
import os
import subprocess
import sys
import unittest

from cpe.audit import (
    AuditError,
    STATUS_DOUBLE_CLAIMED,
    STATUS_LOST,
    STATUS_OUT_OF_SCOPE,
    STATUS_OWNED,
    STATUS_UNKNOWN_MODEL,
    audit_migration,
    replay_audit,
)


class MigrationAuditTest(unittest.TestCase):

    def facts(self):
        return {
            "old": "cpe:/h:acme:edge_router",
            "new": {
                "A": "cpe:/h:acme:edge_router:er-1000",
                "B": "cpe:/h:acme:edge_router:er-2000",
            },
            "assets": [
                {"id": "dev-a", "cpe": "cpe:/h:acme:edge_router:er-1000"},
                {"id": "dev-b", "cpe": "cpe:/h:acme:edge_router:er-2000"},
                {"id": "dev-unknown", "cpe": "cpe:/h:acme:edge_router"},
                {"id": "dev-other", "cpe": "cpe:/h:other:switch:1"},
                {"id": "dev-lost", "cpe": "cpe:/h:acme:edge_router:er-3000"},
            ],
        }

    def test_classifies_all_required_categories(self):
        report = audit_migration(self.facts())
        by_id = {asset["id"]: asset for asset in report["assets"]}

        self.assertEqual(by_id["dev-a"]["status"], STATUS_OWNED)
        self.assertEqual(by_id["dev-a"]["new_matches"], ["A"])
        self.assertEqual(by_id["dev-b"]["status"], STATUS_OWNED)
        self.assertEqual(by_id["dev-b"]["new_matches"], ["B"])

        self.assertEqual(by_id["dev-unknown"]["status"], STATUS_UNKNOWN_MODEL)
        self.assertEqual(by_id["dev-unknown"]["new_matches"], ["A", "B"])
        self.assertTrue(by_id["dev-unknown"]["double_claimed"])
        self.assertIn("version", by_id["dev-unknown"]["unknown_attributes"])

        self.assertEqual(by_id["dev-other"]["status"], STATUS_OUT_OF_SCOPE)
        self.assertFalse(by_id["dev-other"]["old_match"])

        self.assertEqual(by_id["dev-lost"]["status"], STATUS_LOST)
        self.assertTrue(by_id["dev-lost"]["lost"])

        self.assertEqual(report["counts"]["old"], 4)
        self.assertEqual(report["counts"]["new"], 4)
        self.assertEqual(report["counts"]["new_unique"], 3)
        self.assertEqual(report["counts"]["new_naive"], 4)
        self.assertEqual(report["counts"]["double_claimed"], 1)
        self.assertEqual(report["counts"]["lost"], 1)
        self.assertEqual(report["counts"]["unknown_model"], 1)
        self.assertEqual(report["counts"]["out_of_scope"], 1)
        self.assertFalse(report["ok"])
        self.assertIn("double_claimed", report["blockers"])
        self.assertIn("lost_ownership", report["blockers"])
        self.assertIn("unknown_model", report["blockers"])

    def test_double_claim_and_loss_hidden_by_equal_naive_total(self):
        report = audit_migration(self.facts())
        reconciliation = report["reconciliation"]
        self.assertTrue(reconciliation["naive_counts_equal"])
        self.assertTrue(reconciliation["counts_equal"])
        self.assertFalse(reconciliation["unique_counts_equal"])
        self.assertFalse(reconciliation["sets_equal"])
        self.assertTrue(reconciliation["count_preserving_substitution"])
        self.assertIn("new_naive", reconciliation["equal_count_views"])
        self.assertIn("count_preserving_substitution", report["blockers"])

    def test_equal_counts_but_different_asset_sets(self):
        facts = {
            "old": "cpe:/h:acme:router",
            "new": {
                "A": "cpe:/h:acme:router:1000",
                "B": "cpe:/h:acme:router:2000",
            },
            "assets": [
                {"id": "kept", "cpe": "cpe:/h:acme:router:1000"},
                {"id": "dropped", "cpe": "cpe:/h:acme:router:3000"},
                {"id": "added", "cpe": "cpe:/vendor_any:router:1000"},
            ],
        }
        # Make A vendor-neutral so "added" is a genuine new acceptance while
        # still being outside the old vendor-specific entry.
        facts["new"]["A"] = "cpe:/h::router:1000"
        report = audit_migration(facts)
        reconciliation = report["reconciliation"]
        self.assertEqual(reconciliation["old_count"], 2)
        self.assertEqual(reconciliation["new_count"], 2)
        self.assertTrue(reconciliation["counts_equal"])
        self.assertFalse(reconciliation["sets_equal"])
        self.assertEqual(reconciliation["lost_ids"], ["dropped"])
        self.assertEqual(reconciliation["gained_ids"], ["added"])
        self.assertTrue(reconciliation["count_preserving_substitution"])

    def test_unknown_model_is_not_out_of_scope(self):
        facts = {
            "old": "cpe:/h:acme:router",
            "new": {
                "A": "cpe:/h:acme:router:1000",
                "B": "cpe:/h:acme:router:2000",
            },
            "assets": [
                {"id": "unknown", "cpe": "cpe:/h:acme:router"},
                {"id": "wrong-product", "cpe": "cpe:/h:acme:switch:1000"},
                {"id": "wrong-vendor", "cpe": "cpe:/h:other:router:1000"},
            ],
        }
        report = audit_migration(facts)
        by_id = {asset["id"]: asset for asset in report["assets"]}
        self.assertEqual(by_id["unknown"]["status"], STATUS_UNKNOWN_MODEL)
        self.assertNotEqual(by_id["unknown"]["status"], STATUS_OUT_OF_SCOPE)
        self.assertTrue(by_id["unknown"]["old_match"])
        self.assertEqual(by_id["wrong-product"]["status"], STATUS_OUT_OF_SCOPE)
        self.assertEqual(by_id["wrong-vendor"]["status"], STATUS_OUT_OF_SCOPE)

    def test_overlapping_new_models_are_blocked(self):
        facts = {
            "old": "cpe:/h:acme:router",
            "new": {
                "A": "cpe:/h:acme:router",
                "B": "cpe:/h:acme:router:2000",
            },
            "assets": [{"id": "one", "cpe": "cpe:/h:acme:router:2000"}],
        }
        report = audit_migration(facts)
        self.assertFalse(report["ok"])
        self.assertIn("new_models_overlap", report["blockers"])
        self.assertEqual(report["assets"][0]["status"], STATUS_DOUBLE_CLAIMED)

    def test_ownership_swap_is_blocked_even_when_counts_match(self):
        facts = {
            "old": "cpe:/h:acme:router",
            "new": {
                "A": "cpe:/h:acme:router:1000",
                "B": "cpe:/h:acme:router:2000",
            },
            "assets": [
                {"id": "x", "cpe": "cpe:/h:acme:router:1000", "expected_owner": "B"},
                {"id": "y", "cpe": "cpe:/h:acme:router:2000", "expected_owner": "A"},
            ],
        }
        report = audit_migration(facts)
        self.assertEqual(report["counts"]["by_model"]["A"]["owned"], 1)
        self.assertEqual(report["counts"]["by_model"]["B"]["owned"], 1)
        self.assertTrue(report["reconciliation"]["counts_equal"])
        self.assertEqual(len(report["reconciliation"]["owner_swaps"]), 1)
        codes = [finding["code"] for finding in report["findings"]]
        self.assertIn("ownership_swap", codes)
        self.assertIn("expected_owner_mismatch", codes)

    def test_old_owner_swap_is_also_detected(self):
        facts = {
            "old": "cpe:/h:acme:router",
            "new": {
                "A": "cpe:/h:acme:router:1000",
                "B": "cpe:/h:acme:router:2000",
            },
            "assets": [
                {"id": "x", "cpe": "cpe:/h:acme:router:1000", "old_owner": "B"},
                {"id": "y", "cpe": "cpe:/h:acme:router:2000", "old_owner": "A"},
            ],
        }
        report = audit_migration(facts)
        self.assertEqual(len(report["reconciliation"]["owner_swaps"]), 1)
        self.assertIn("ownership_swap", report["blockers"])

    def test_wildcard_models_do_not_cross_accept(self):
        facts = {
            "old": "cpe:/h:acme:router",
            "new": {
                "A": r'wfn:[part="h", vendor="acme", product="router", version="1000\.*"]',
                "B": r'wfn:[part="h", vendor="acme", product="router", version="2000\.*"]',
            },
            "assets": [
                {"id": "a", "cpe": "cpe:/h:acme:router:1000.1"},
                {"id": "b", "cpe": "cpe:/h:acme:router:2000.1"},
                {"id": "c", "cpe": "cpe:/h:acme:router:3000.1"},
                {"id": "u", "cpe": "cpe:/h:acme:router"},
            ],
        }
        report = audit_migration(facts)
        by_id = {asset["id"]: asset for asset in report["assets"]}
        self.assertTrue(report["model_relations"]["new_pairwise"][0]["disjoint"])
        self.assertEqual(by_id["a"]["new_matches"], ["A"])
        self.assertEqual(by_id["b"]["new_matches"], ["B"])
        self.assertEqual(by_id["c"]["status"], STATUS_LOST)
        self.assertEqual(by_id["u"]["status"], STATUS_UNKNOWN_MODEL)
        self.assertNotEqual(by_id["u"]["status"], STATUS_OUT_OF_SCOPE)

    def test_fact_domain_attributes_without_cpe_string(self):
        facts = {
            "old": "cpe:/h:acme:router",
            "new": {
                "A": "cpe:/h:acme:router:1000",
                "B": "cpe:/h:acme:router:2000",
            },
            "assets": [
                {"id": "facts-a", "part": "hardware", "vendor": "acme",
                 "product": "router", "model": "1000"},
                {"id": "facts-unknown", "part": "hardware", "vendor": "acme",
                 "product": "router"},
            ],
        }
        report = audit_migration(facts)
        by_id = {asset["id"]: asset for asset in report["assets"]}
        self.assertEqual(by_id["facts-a"]["status"], STATUS_OWNED)
        self.assertEqual(by_id["facts-a"]["new_matches"], ["A"])
        self.assertEqual(by_id["facts-unknown"]["status"], STATUS_UNKNOWN_MODEL)

    def test_replay_is_deterministic(self):
        first = audit_migration(self.facts())
        second = audit_migration(self.facts())
        self.assertEqual(first["replay"]["facts_sha256"], second["replay"]["facts_sha256"])
        self.assertEqual(first["replay"]["ledger_sha256"], second["replay"]["ledger_sha256"])
        self.assertEqual(first.to_json(), second.to_json())
        replayed = replay_audit(json.loads(first.to_json()))
        self.assertTrue(replayed["replay_check"]["identical"])

    def test_call_shapes(self):
        old = "cpe:/h:acme:router"
        a = "cpe:/h:acme:router:1000"
        b = "cpe:/h:acme:router:2000"
        assets = [{"id": "one", "cpe": a}]
        shapes = [
            audit_migration(old, [a, b], assets),
            audit_migration(old, a, b, assets),
            audit_migration(old=old, new_a=a, new_b=b, assets=assets),
            audit_migration({"old": old, "new": {"A": a, "B": b}, "assets": assets}),
        ]
        for report in shapes:
            self.assertEqual(report["assets"][0]["status"], STATUS_OWNED)

    def test_invalid_input_raises(self):
        with self.assertRaises(AuditError):
            audit_migration("not-a-cpe", ["cpe:/h:a:p:1"], [])

    def test_cli_writes_replayable_report(self):
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        facts_path = os.path.join(root, "examples", "migration_facts.json")
        process = subprocess.Popen(
            [sys.executable, "-m", "cpe.audit", facts_path],
            cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stdout, stderr = process.communicate()
        self.assertEqual(process.returncode, 2, stderr.decode("utf-8"))
        report = json.loads(stdout.decode("utf-8"))
        self.assertEqual(report["schema"], "cpe-migration-audit/1.0")
        self.assertIn("counts", report)
        self.assertIn("facts", report)


if __name__ == "__main__":
    unittest.main()
