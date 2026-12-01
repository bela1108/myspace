# SPDX-License-Identifier: Apache-2.0
import os

import testtools

from bandit.core import config as b_config
from bandit.core import manager as b_manager
from bandit.plugins import audit_export

FIXTURE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "fixtures", "audit_export"
)


def _source(name):
    path = os.path.join(FIXTURE_DIR, name)
    with open(path, encoding="utf-8") as source_file:
        return source_file.read()


def _diagnostics(name, enabled=True):
    return audit_export.analyze_source(
        _source(name), filename=name, config={"enabled": enabled}
    )


class AuditExportTests(testtools.TestCase):
    def _run_bandit(self, fixture, profile=None):
        conf = b_config.BanditConfig()
        manager = b_manager.BanditManager(conf, "file", profile=profile)
        manager.discover_files(
            [os.path.join(FIXTURE_DIR, fixture)], recursive=True
        )
        manager.run_tests()
        return [
            result for result in manager.results if result.test_id == "B616"
        ]

    def test_explicit_test_selection_enables_check(self):
        issues = self._run_bandit(
            "inside_then_after.py", profile={"include": {"B616"}}
        )
        self.assertEqual(1, len(issues))

    def test_default_scan_leaves_check_opt_in(self):
        self.assertEqual([], self._run_bandit("inside_then_after.py"))

    def test_direct_helper_is_opt_in(self):
        diagnostics = audit_export.analyze_source(
            _source("inside_then_after.py")
        )
        self.assertEqual(1, len(diagnostics))

    def test_explicit_disable(self):
        self.assertEqual(
            [], _diagnostics("inside_then_after.py", enabled=False)
        )

    def test_indentation_does_not_change_protected_scope(self):
        self.assertEqual([], _diagnostics("protected_indent_4.py"))
        self.assertEqual([], _diagnostics("protected_indent_8.py"))

    def test_indentation_does_not_change_outside_diagnostic(self):
        first = _diagnostics("outside_indent_4.py")
        second = _diagnostics("outside_indent_8.py")

        self.assertEqual(1, len(first))
        self.assertEqual(1, len(second))
        for field in (
            "kind",
            "guard",
            "reason",
            "export",
            "lineno",
            "message",
        ):
            self.assertEqual(first[0][field], second[0][field])

    def test_only_export_after_normal_exit_is_reported(self):
        diagnostics = _diagnostics("inside_then_after.py")
        self.assertEqual(1, len(diagnostics))
        self.assertEqual(audit_export.NORMAL_EXIT, diagnostics[0]["kind"])
        self.assertEqual(7, diagnostics[0]["lineno"])

    def test_nested_same_name_restores_outer_scope(self):
        self.assertEqual([], _diagnostics("nested_same_name.py"))

    def test_entry_failure_is_distinct_from_normal_exit(self):
        diagnostics = _diagnostics("entry_failure.py")
        self.assertEqual(1, len(diagnostics))
        self.assertEqual(audit_export.ENTRY_FAILED, diagnostics[0]["kind"])
        self.assertIn("sync 'with'", diagnostics[0]["reason"])

    def test_unregistered_same_short_name_is_not_accepted(self):
        source = (
            "from acme import audit_context\n"
            "from other import audit_context as other_audit_context\n"
            "from acme import export_report\n"
            "with audit_context():\n"
            "    with other_audit_context():\n"
            "        export_report('unsafe')\n"
        )
        diagnostics = audit_export.analyze_source(
            source,
            config={"sync_managers": ["acme.audit_context"]},
        )
        self.assertEqual(1, len(diagnostics))
        self.assertEqual(audit_export.ENTRY_FAILED, diagnostics[0]["kind"])
        self.assertIn("not registered", diagnostics[0]["reason"])
        self.assertTrue(diagnostics[0]["nested_same_name"])

    def test_async_manager_and_export_are_protected(self):
        self.assertEqual([], _diagnostics("async_protected.py"))

    def test_assigned_manager_instance_is_resolved(self):
        source = (
            "from audit import AuditContext, export_report\n"
            "ctx = AuditContext()\n"
            "with ctx:\n"
            "    export_report('safe')\n"
        )
        self.assertEqual([], audit_export.analyze_source(source))

    def test_unresolved_call_reason_is_visible(self):
        diagnostics = _diagnostics("unresolved_export.py")
        self.assertEqual(1, len(diagnostics))
        self.assertEqual(audit_export.UNRESOLVED_CALL, diagnostics[0]["kind"])
        self.assertIn("getattr", diagnostics[0]["unresolved_reason"])
        self.assertIn("unresolved-call", diagnostics[0]["message"])
