#
# SPDX-License-Identifier: Apache-2.0
import json
import os
import tempfile

import testtools

from bandit.core import config as b_config
from bandit.core import constants
from bandit.core import issue as b_issue
from bandit.core import manager as b_manager
from bandit.formatters import audit as b_audit


class AuditFormatterTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.source_path = os.path.join(self.temp_dir.name, "sample.py")
        with open(self.source_path, "w", encoding="utf-8") as handle:
            handle.write(
                "import subprocess\n"
                "subprocess.Popen('/bin/ls', shell=True)  # nosec B602\n"
                "subprocess.Popen('/bin/ls', shell=True)\n"
            )
        self.manager = b_manager.BanditManager(
            b_config.BanditConfig(), "file"
        )
        self.manager.discover_files([self.source_path])
        self.manager.run_tests()

    def _render(self):
        report_path = os.path.join(self.temp_dir.name, "audit.json")
        with open(report_path, "w", encoding="utf-8") as buffer:
            b_audit.report(
                self.manager,
                buffer,
                sev_level=constants.LOW,
                conf_level=constants.LOW,
            )
        with open(report_path, encoding="utf-8") as handle:
            return json.loads(handle.read())

    def test_report_separates_reported_and_suppressed(self):
        data = self._render()

        reported = {
            (entry["test_id"], entry["line_number"])
            for entry in data["reported"]
        }
        suppressed = data["suppressions"]

        self.assertIn(("B602", 3), reported)
        self.assertNotIn(("B602", 2), reported)
        self.assertEqual(1, len(suppressed))
        entry = suppressed[0]
        self.assertEqual("B602", entry["test_id"])
        self.assertEqual(2, entry["line_number"])
        self.assertEqual(
            constants.AUDIT_KNOWLEDGE_CONFIRMED, entry["knowledge"]
        )
        self.assertEqual(
            constants.SUPPRESSION_SOURCE_INLINE, entry["source"]
        )

    def test_report_contains_no_source_code_fields(self):
        data = self._render()

        def keys_of(value):
            found = set()
            if isinstance(value, dict):
                for key, item in value.items():
                    found.add(key)
                    found.update(keys_of(item))
            elif isinstance(value, list):
                for item in value:
                    found.update(keys_of(item))
            return found

        keys = keys_of(data)
        for forbidden_key in ("code", "issue_text", "line_range"):
            self.assertNotIn(forbidden_key, keys)
        # The scanned statement itself must never be embedded in the report.
        serialized = json.dumps(data)
        self.assertNotIn("Popen", serialized)
        self.assertNotIn("/bin/ls", serialized)
        self.assertNotIn("nosec B602", serialized)

    def test_policy_suppression_entries_have_no_location(self):
        self.manager._add_audit(
            b_issue.SuppressionAudit(
                test_id="B404",
                test_name="blacklist",
                reason="rule disabled by caller supplied policy",
                knowledge=constants.AUDIT_KNOWLEDGE_CONFIRMED,
                source=constants.SUPPRESSION_SOURCE_CALLER,
            )
        )

        data = self._render()
        policy_entries = [
            entry
            for entry in data["suppressions"]
            if entry["source"]
            == constants.SUPPRESSION_SOURCE_CALLER
        ]

        self.assertEqual(1, len(policy_entries))
        self.assertIsNone(policy_entries[0]["filename"])
        self.assertIsNone(policy_entries[0]["line_number"])
