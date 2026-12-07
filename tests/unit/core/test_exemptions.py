# SPDX-License-Identifier: Apache-2.0
import datetime

import testtools

from bandit.core import constants
from bandit.core import exemptions
from bandit.core import issue


class ExemptionPolicyTests(testtools.TestCase):
    def _issue(self, filename="legacy/app.py", lineno=10, test_id="B602"):
        finding = issue.Issue(
            constants.MEDIUM,
            issue.Cwe.OS_COMMAND_INJECTION,
            constants.HIGH,
            "subprocess with shell=True",
            lineno=lineno,
            test_id=test_id,
        )
        finding.fname = filename
        finding.test = "subprocess_popen_with_shell_equals_true"
        finding.linerange = [lineno]
        return finding

    def _policy(self, freeze=False, quota=1, scope="legacy"):
        return exemptions.ExemptionPolicy(
            {
                "freeze": freeze,
                "exemptions": [
                    {
                        "id": "LEGACY-1",
                        "scope": scope,
                        "quota": quota,
                        "approval_source": "SEC-2026-001",
                        "expires_on": "2026-12-31",
                    }
                ],
            },
            today=datetime.date(2026, 12, 8),
        )

    def test_stable_identity_ignores_line_movement(self):
        before = self._issue(lineno=10)
        after = self._issue(lineno=13)

        self.assertEqual(before.stable_id, after.stable_id)
        matched, unmatched = exemptions.match_stable_findings(
            [before], [after]
        )

        self.assertEqual([after], matched)
        self.assertEqual([], unmatched)

    def test_duplicate_stable_findings_use_separate_baseline_slots(self):
        first = self._issue(lineno=10)
        second = self._issue(lineno=20)
        moved_first = self._issue(lineno=13)
        moved_second = self._issue(lineno=23)

        matched, unmatched = exemptions.match_stable_findings(
            [first, second], [moved_first, moved_second]
        )

        self.assertEqual([moved_first, moved_second], matched)
        self.assertEqual([], unmatched)

    def test_directory_exemption_uses_one_quota_per_stable_finding(self):
        policy = self._policy(quota=1)
        finding = self._issue()

        first = policy.cover(finding, is_new=False)
        moved = self._issue(lineno=13)
        second = policy.cover(moved, is_new=False)

        self.assertTrue(first.covered)
        self.assertFalse(second.covered)
        self.assertEqual("quota", second.reason)
        self.assertEqual(1, policy.as_summary()["exemptions"][0]["used"])
        self.assertEqual(
            1, policy.as_summary()["violations"][0]["exceeded"]
        )

    def test_freeze_rejects_new_finding_without_consuming_quota(self):
        policy = self._policy(freeze=True, quota=1)

        decision = policy.cover(self._issue(), is_new=True)

        self.assertFalse(decision.covered)
        self.assertEqual("frozen", decision.reason)
        self.assertEqual(0, policy.as_summary()["exemptions"][0]["used"])
        self.assertEqual(1, policy.violations()[0]["exceeded"])
        self.assertEqual(
            [decision.finding_id], policy.violations()[0]["finding_ids"]
        )

    def test_independent_findings_share_directory_quota(self):
        policy = self._policy(quota=1)
        first = self._issue(lineno=10, test_id="B602")
        second = self._issue(lineno=20, test_id="B506")

        self.assertTrue(policy.cover(first).covered)
        decision = policy.cover(second)

        self.assertFalse(decision.covered)
        self.assertEqual(
            "SEC-2026-001", decision.exemption["approval_source"]
        )
        self.assertEqual("2026-12-31", decision.exemption["expires_on"])

    def test_scope_glob_matches_directory_contents(self):
        policy = self._policy(scope="legacy/*.py")

        decision = policy.cover(self._issue("legacy/module/app.py"))

        self.assertIsNone(decision)

        decision = policy.cover(self._issue("legacy/app.py"))

        self.assertTrue(decision.covered)

    def test_expired_exemption_is_rejected(self):
        self.assertRaises(
            exemptions.ExemptionPolicyError,
            exemptions.ExemptionPolicy,
            {
                "exemptions": [
                    {
                        "id": "OLD",
                        "scope": "legacy",
                        "quota": 1,
                        "approval_source": "SEC",
                        "expires_on": "2026-12-07",
                    }
                ]
            },
            today=datetime.date(2026, 12, 8),
        )
