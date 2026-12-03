# SPDX-License-Identifier: Apache-2.0
import testtools

import bandit
from bandit.core import metrics
from bandit.core import test_properties as test
from bandit.core import tester


@test.checks("File")
@test.test_id("B999")
def single_issue_plugin(context):
    return bandit.Issue(
        severity=bandit.LOW,
        confidence=bandit.MEDIUM,
        text="single",
    )


@test.checks("File")
@test.test_id("B998")
def multiple_issue_plugin(context):
    return [
        bandit.Issue(
            severity=bandit.LOW,
            confidence=bandit.MEDIUM,
            text="first",
            lineno=2,
        ),
        bandit.Issue(
            severity=bandit.MEDIUM,
            confidence=bandit.HIGH,
            text="second",
            lineno=3,
        ),
    ]


class BanditTesterTests(testtools.TestCase):
    def _context(self):
        return {
            "filename": "sample.py",
            "file_data": b"",
            "lineno": 1,
            "linerange": [1],
            "col_offset": 0,
        }

    def _tester(self, plugin):
        testset = type(
            "TestSet",
            (),
            {"get_tests": lambda self, kind: [plugin]},
        )()
        return tester.BanditTester(
            testset, False, {}, metrics.Metrics()
        )

    def test_single_issue_remains_supported(self):
        runner = self._tester(single_issue_plugin)
        runner.run_tests(self._context(), "File")
        self.assertEqual(1, len(runner.results))
        self.assertEqual("single_issue_plugin", runner.results[0].test)

    def test_list_of_issues_is_recorded_individually(self):
        runner = self._tester(multiple_issue_plugin)
        scores = runner.run_tests(self._context(), "File")
        self.assertEqual(2, len(runner.results))
        self.assertEqual(
            ["first", "second"], [issue.text for issue in runner.results]
        )
        self.assertEqual(8, sum(scores["SEVERITY"]))
        self.assertEqual(15, sum(scores["CONFIDENCE"]))
