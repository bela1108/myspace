#
# SPDX-License-Identifier: Apache-2.0
import os
import tempfile

import testtools

from bandit.core import config as b_config
from bandit.core import constants
from bandit.core import issue as b_issue
from bandit.core import manager as b_manager


NORMAL_SOURCE = (
    "import subprocess\n"
    "subprocess.Popen('/bin/ls', shell=True)\n"
)

OLD_RULE_SOURCE = (
    "import subprocess\n"
    "subprocess.Popen('/bin/ls', shell=True)  # nosec B999\n"
)

PARTIAL_EXCLUSION_SOURCE = (
    "import subprocess\n"
    "subprocess.Popen('/bin/ls', shell=True)  # nosec B602\n"
    "subprocess.Popen('/bin/ls', shell=True)\n"
)


class SuppressionAuditModelTests(testtools.TestCase):
    def test_as_dict_contains_no_source_code(self):
        entry = b_issue.SuppressionAudit(
            test_id="B602",
            test_name="subprocess_popen_with_shell_equals_true",
            reason="inline # nosec comment names the suppressed rule",
            knowledge=constants.AUDIT_KNOWLEDGE_CONFIRMED,
            source=constants.SUPPRESSION_SOURCE_INLINE,
            filename="sample.py",
            line_number=2,
        )

        data = entry.as_dict()

        self.assertEqual("B602", data["test_id"])
        self.assertEqual(2, data["line_number"])
        self.assertNotIn("code", data)
        self.assertNotIn("issue_text", data)
        self.assertNotIn("comment", data)


class AuditCollectionTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

    def _write_source(self, name, source):
        path = os.path.join(self.temp_dir.name, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(source)
        return path

    def _scan(self, source, name="sample.py", manager=None):
        path = self._write_source(name, source)
        if manager is None:
            manager = b_manager.BanditManager(b_config.BanditConfig(), "file")
        manager.discover_files([path])
        manager.run_tests()
        return manager

    @staticmethod
    def _audit_index(manager):
        return {
            (entry.test_id, entry.knowledge): entry
            for entry in manager.get_suppression_audit()
        }

    def test_normal_source_reports_findings_without_suppression(self):
        manager = self._scan(NORMAL_SOURCE, name="normal.py")

        reported = {result.test_id for result in manager.results}

        self.assertIn("B602", reported)
        self.assertEqual([], manager.get_suppression_audit())

    def test_misused_old_rule_does_not_suppress_and_is_flagged_stale(self):
        manager = self._scan(OLD_RULE_SOURCE, name="old_rule.py")

        reported = {result.test_id for result in manager.results}
        audit = self._audit_index(manager)

        # The stale approval must not be applied to the current rule.
        self.assertIn("B602", reported)
        stale_entry = audit[("", constants.AUDIT_KNOWLEDGE_STALE)]
        self.assertEqual("B999", stale_entry.referenced_rule)
        self.assertEqual(
            constants.SUPPRESSION_SOURCE_INLINE, stale_entry.source
        )
        self.assertIsNone(stale_entry.renamed_to)

    def test_explicit_rename_is_audited_but_not_applied(self):
        config_path = os.path.join(self.temp_dir.name, "bandit.yaml")
        with open(config_path, "w", encoding="utf-8") as handle:
            handle.write("rule_renames:\n  B999: B602\n")
        manager = b_manager.BanditManager(
            b_config.BanditConfig(config_path), "file"
        )
        self._scan(OLD_RULE_SOURCE, name="old_rule.py", manager=manager)

        reported = {result.test_id for result in manager.results}
        audit = self._audit_index(manager)

        self.assertIn("B602", reported)
        renamed_entry = audit[
            ("B602", constants.AUDIT_KNOWLEDGE_RENAMED)
        ]
        self.assertEqual("B999", renamed_entry.referenced_rule)
        self.assertEqual("B602", renamed_entry.renamed_to)

    def test_invalid_rename_target_is_ignored(self):
        config_path = os.path.join(self.temp_dir.name, "bad_rename.yaml")
        with open(config_path, "w", encoding="utf-8") as handle:
            handle.write("rule_renames:\n  B999: B000\n")
        manager = b_manager.BanditManager(
            b_config.BanditConfig(config_path), "file"
        )
        self._scan(OLD_RULE_SOURCE, name="old_rule.py", manager=manager)

        audit = self._audit_index(manager)

        self.assertEqual({}, manager.rule_renames)
        self.assertIn(
            ("", constants.AUDIT_KNOWLEDGE_STALE), audit
        )

    def test_partial_exclusion_hides_only_named_rule_and_line(self):
        manager = self._scan(
            PARTIAL_EXCLUSION_SOURCE, name="partial_exclusion.py"
        )

        reported_lines = {
            (result.test_id, result.lineno) for result in manager.results
        }
        audit = self._audit_index(manager)

        # The second Popen call still reports B602; the first is hidden.
        self.assertIn(("B602", 3), reported_lines)
        self.assertNotIn(("B602", 2), reported_lines)
        entry = audit[("B602", constants.AUDIT_KNOWLEDGE_CONFIRMED)]
        self.assertEqual(2, entry.line_number)
        self.assertEqual("B602", entry.referenced_rule)
        self.assertEqual(
            constants.SUPPRESSION_SOURCE_INLINE, entry.source
        )

    def test_mixed_token_comment_audits_suppressed_and_unused_rules(self):
        source = (
            "import subprocess\n"
            "subprocess.Popen('x', shell=True)  # nosec B607, B101\n"
        )
        manager = self._scan(source, name="mixed.py")
        audit = self._audit_index(manager)

        self.assertIn(
            ("B607", constants.AUDIT_KNOWLEDGE_CONFIRMED), audit
        )
        self.assertIn(
            ("B101", constants.AUDIT_KNOWLEDGE_UNUSED), audit
        )
        unused_entry = audit[("B101", constants.AUDIT_KNOWLEDGE_UNUSED)]
        self.assertEqual(2, unused_entry.line_number)

    def test_blanket_nosec_is_recorded_with_blanket_knowledge(self):
        source = (
            "import subprocess\n"
            "subprocess.Popen('/bin/ls', shell=True)  # nosec\n"
        )
        manager = self._scan(source, name="blanket.py")
        audit = self._audit_index(manager)

        entry = audit[("B602", constants.AUDIT_KNOWLEDGE_BLANKET)]
        self.assertIsNone(entry.referenced_rule)

    def test_config_and_caller_policy_are_separate_sources(self):
        config_path = os.path.join(self.temp_dir.name, "bandit.yaml")
        with open(config_path, "w", encoding="utf-8") as handle:
            handle.write(
                "profiles:\n"
                "  policy:\n"
                "    exclude:\n"
                "      - B602\n"
            )
        conf = b_config.BanditConfig(config_path)
        profile = {
            "include": set(),
            "exclude": {"B602", "B404"},
        }
        manager = b_manager.BanditManager(
            conf,
            "file",
            profile=profile,
            caller_skips=["B404"],
        )

        entries = {
            (entry.test_id, entry.source)
            for entry in manager.get_suppression_audit()
        }

        self.assertIn(
            ("B602", constants.SUPPRESSION_SOURCE_CONFIG), entries
        )
        self.assertIn(
            ("B404", constants.SUPPRESSION_SOURCE_CALLER), entries
        )
        self.assertNotIn(
            ("B602", constants.SUPPRESSION_SOURCE_CALLER), entries
        )

    def test_unused_rule_token_does_not_hide_another_rule(self):
        source = (
            "import hashlib\n"
            "hashlib.md5()  # nosec B101\n"
        )
        manager = self._scan(source, name="unused.py")
        audit = self._audit_index(manager)

        self.assertIn("B324", {result.test_id for result in manager.results})
        entry = audit[("B101", constants.AUDIT_KNOWLEDGE_UNUSED)]
        self.assertEqual(2, entry.line_number)
