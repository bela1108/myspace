#!/usr/bin/env python
# vim: set et ai ts=4 sts=4 sw=4:
"""Tests for the offline trust-store migration ledger."""

from __future__ import print_function

import contextlib
import io
import json
import os
import shutil
import socket
import tempfile
import unittest

from jks import migration


CUR_PATH = os.path.dirname(os.path.abspath(__file__))
FIXTURE_PATH = os.path.join(CUR_PATH, "keystores", "migration")
LEDGER_PATH = os.path.join(FIXTURE_PATH, "ledger.json")
NOW = "2026-11-29T00:00:00Z"

LEGACY_ROOT = "c6f621a467cc9ea9e802a3aefd2f716d3b8143eabf0a007909772d796a60b80d"
CLIENT_ROOT = "347abff6396245799d67c308bd57bd4f9f3837f83df1c27db266477bebb635eb"
FUTURE_ROOT = "03622d5d587dc5a2cf1be3fcee76bfd717542c9e8e319b86cbc8ed37e54805a1"


class MigrationLedgerTests(unittest.TestCase):
    def setUp(self):
        self.ledger = migration.MigrationLedger.from_file(LEDGER_PATH)

    def test_extracts_only_public_trusted_certificates(self):
        snapshot = migration.load_trust_store(
            os.path.join(FIXTURE_PATH, "g1.jks"),
            store_type="jks",
            password="fixture-password",
            generation="g1",
        )
        self.assertTrue(snapshot.integrity_verified)
        self.assertEqual(set(snapshot.fingerprints), {LEGACY_ROOT, CLIENT_ROOT})
        self.assertEqual(snapshot.certificates[LEGACY_ROOT].aliases, ["legacy-root"])
        self.assertEqual(snapshot.certificates[CLIENT_ROOT].aliases, ["client-root"])
        self.assertNotIn("fixture-password", json.dumps(snapshot.as_dict()))

    def test_audit_finds_last_covering_generation(self):
        report = self.ledger.audit(now=NOW)
        self.assertTrue(report["offline"])
        self.assertEqual(report["current"], "g2")
        self.assertEqual(report["status"], "needs_rollback")
        self.assertEqual(report["recommended_target"], "g1")
        self.assertEqual(len(report["required_certificates"]), 2)
        required = set(item["sha256"] for item in report["required_certificates"])
        self.assertEqual(required, {LEGACY_ROOT, CLIENT_ROOT})

        generations = dict((item["id"], item) for item in report["generations"])
        self.assertEqual(generations["g0"]["missing_required"], [CLIENT_ROOT])
        self.assertEqual(generations["g1"]["missing_required"], [])
        self.assertEqual(generations["g2"]["missing_required"],
                         sorted([LEGACY_ROOT, CLIENT_ROOT]))

    def test_plan_is_one_step_rollback_to_g1(self):
        report = self.ledger.plan(now=NOW)
        self.assertEqual(report["status"], "ready")
        self.assertTrue(report["executable"])
        self.assertEqual(report["target"], "g1")
        self.assertEqual(len(report["steps"]), 1)
        step = report["steps"][0]
        self.assertEqual((step["from_generation"], step["to_generation"]), ("g2", "g1"))
        self.assertEqual(step["required_coverage"], "complete")
        self.assertEqual(report["missing_conditions"], [])

    def test_skip_audit_proves_g1_client_root_would_be_lost(self):
        report = self.ledger.audit(now=NOW)
        rows = [row for row in report["skip_audit"]
                if row["from"] == "g2" and row["to"] == "g0"]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["direction"], "rollback")
        self.assertEqual(row["skipped"], ["g1"])
        self.assertEqual(row["lost_required"], [CLIENT_ROOT])
        self.assertEqual([item["sha256"] for item in row["skip_caused"]], [CLIENT_ROOT])
        self.assertEqual(row["skip_caused"][0]["present_in_skipped"], ["g1"])
        self.assertEqual(row["skip_caused"][0]["approvals"], ["client-root-still-needed"])

    def test_explicit_older_target_is_blocked(self):
        report = self.ledger.plan(target="g0", now=NOW)
        self.assertEqual(report["status"], "blocked")
        self.assertFalse(report["executable"])
        codes = [item["code"] for item in report["missing_conditions"]]
        self.assertIn("target_missing_required_trust", codes)
        self.assertIn("step_would_drop_required_trust", codes)
        self.assertEqual(report["steps"][-1]["required_coverage"], "incomplete")

    def test_expired_and_pending_approvals_are_ignored(self):
        report = self.ledger.audit(now=NOW)
        required = set(item["sha256"] for item in report["required_certificates"])
        self.assertNotIn(FUTURE_ROOT, required)
        reasons = dict((item["id"], item["reason"])
                       for item in report["approvals"]["ignored"])
        self.assertEqual(reasons["future-root-pending"], "status=pending")
        self.assertEqual(reasons["future-root-expired"], "expired")
        self.assertEqual(reasons["future-root-revoked"], "status=revoked")
        self.assertEqual(reasons["legacy-root-expired-copy"], "expired")

    def test_missing_store_is_a_missing_condition(self):
        temp_dir = self._copy_fixture()
        ledger_path = os.path.join(temp_dir, "ledger.json")
        with open(ledger_path) as handle:
            manifest = json.load(handle)
        manifest["generations"][1]["store"] = "g1-missing.jks"
        with open(ledger_path, "w") as handle:
            json.dump(manifest, handle)

        ledger = migration.MigrationLedger.from_file(ledger_path)
        report = ledger.plan(now=NOW)
        self.assertEqual(report["status"], "blocked")
        codes = [item["code"] for item in report["missing_conditions"]]
        self.assertIn("store_unavailable", codes)

    def test_wrong_password_extracts_certs_but_blocks_plan(self):
        temp_dir = self._copy_fixture()
        ledger_path = os.path.join(temp_dir, "ledger.json")
        with open(ledger_path) as handle:
            manifest = json.load(handle)
        manifest["generations"][1]["store_password"] = "wrong-password"
        with open(ledger_path, "w") as handle:
            json.dump(manifest, handle)

        ledger = migration.MigrationLedger.from_file(ledger_path)
        audit = ledger.audit(now=NOW)
        g1 = dict((item["id"], item) for item in audit["generations"])["g1"]
        self.assertEqual(len(g1["certificates"]), 2)
        self.assertFalse(g1["integrity_verified"])
        codes = [item["code"] for item in audit["missing_conditions"]]
        self.assertIn("store_integrity_failed", codes)

        plan = ledger.plan(now=NOW)
        self.assertEqual(plan["status"], "blocked")
        plan_codes = [item["code"] for item in plan["missing_conditions"]]
        self.assertIn("store_integrity_failed", plan_codes)

    def test_unverified_store_blocks_plan_unless_explicitly_allowed(self):
        temp_dir = self._copy_fixture()
        ledger_path = os.path.join(temp_dir, "ledger.json")
        with open(ledger_path) as handle:
            manifest = json.load(handle)
        del manifest["generations"][1]["store_password"]
        with open(ledger_path, "w") as handle:
            json.dump(manifest, handle)

        ledger = migration.MigrationLedger.from_file(ledger_path)
        blocked = ledger.plan(now=NOW)
        self.assertEqual(blocked["status"], "blocked")
        self.assertIn("store_integrity_unverified",
                      [item["code"] for item in blocked["missing_conditions"]])
        allowed = ledger.plan(now=NOW, allow_unverified=True)
        self.assertEqual(allowed["status"], "ready")

    def test_dependency_order_must_be_explicit_and_linear(self):
        temp_dir = self._copy_fixture()
        ledger_path = os.path.join(temp_dir, "ledger.json")
        with open(ledger_path) as handle:
            manifest = json.load(handle)
        manifest["generations"][2]["depends_on"] = "g0"
        with open(ledger_path, "w") as handle:
            json.dump(manifest, handle)
        with self.assertRaises(migration.ManifestError):
            migration.MigrationLedger.from_file(ledger_path)

    def test_future_generation_does_not_block_current_rollback(self):
        temp_dir = self._copy_fixture()
        ledger_path = os.path.join(temp_dir, "ledger.json")
        with open(ledger_path) as handle:
            manifest = json.load(handle)
        manifest["generations"].append({
            "id": "g3",
            "depends_on": "g2",
            "store": "missing-g3.jks",
            "store_type": "jks",
            "store_password": "fixture-password",
        })
        with open(ledger_path, "w") as handle:
            json.dump(manifest, handle)

        ledger = migration.MigrationLedger.from_file(ledger_path)
        self.assertEqual(ledger.audit(now=NOW)["status"], "blocked")
        report = ledger.plan(now=NOW)
        self.assertEqual(report["status"], "ready")
        self.assertEqual(report["target"], "g1")

    def test_current_override_can_make_the_plan_a_noop(self):
        report = self.ledger.plan(current="g1", now=NOW)
        self.assertEqual(report["status"], "noop")
        self.assertEqual(report["target"], "g1")
        self.assertEqual(report["steps"], [])

    def test_report_does_not_contain_inline_password(self):
        report = self.ledger.plan(now=NOW)
        self.assertNotIn("fixture-password", json.dumps(report))

    def test_analysis_does_not_touch_the_network(self):
        def fail(*args, **kwargs):
            raise AssertionError("network access attempted")

        original_socket = socket.socket
        original_create_connection = socket.create_connection
        socket.socket = fail
        socket.create_connection = fail
        try:
            report = self.ledger.plan(now=NOW)
        finally:
            socket.socket = original_socket
            socket.create_connection = original_create_connection
        self.assertEqual(report["status"], "ready")

    def test_cli_json_and_exit_codes(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = migration.main([
                "plan", "--ledger", LEDGER_PATH, "--now", NOW, "--json"
            ])
        self.assertEqual(code, 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["status"], "ready")
        self.assertEqual(report["target"], "g1")

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = migration.main([
                "plan", "--ledger", LEDGER_PATH, "--now", NOW,
                "--to", "g0", "--json"
            ])
        self.assertEqual(code, 2)
        report = json.loads(output.getvalue())
        self.assertEqual(report["status"], "blocked")

    def _copy_fixture(self):
        temp_dir = tempfile.mkdtemp(prefix="jks-migration-")
        self.addCleanup(shutil.rmtree, temp_dir, True)
        for filename in os.listdir(FIXTURE_PATH):
            source = os.path.join(FIXTURE_PATH, filename)
            if os.path.isfile(source):
                shutil.copy(source, os.path.join(temp_dir, filename))
        return temp_dir


if __name__ == "__main__":
    unittest.main()
