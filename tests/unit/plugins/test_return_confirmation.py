# SPDX-License-Identifier: Apache-2.0
import io
import textwrap

import testtools

from bandit.plugins import return_confirmation as plugin


CONFIG = {
    "enabled": True,
    "status_writes": {
        "calls": ["*.update_status", "*.save_status"],
        "assignments": ["*.status", "*.state"],
    },
    "completed_returns": {
        "values": ["completed", "done"],
        "calls": ["Result"],
        "dict_keys": ["status", "state"],
    },
    "legacy_returns": {
        "values": ["unchanged"],
        "calls": ["ExistingState"],
    },
    "logging_calls": ["logging.*", "logger.*", "log.*"],
}


class ReturnConfirmationTests(testtools.TestCase):
    def _scan(self, source):
        context = type(
            "Context",
            (),
            {
                "file_data": io.BytesIO(
                    textwrap.dedent(source).lstrip().encode("utf-8")
                )
            },
        )()
        issues = plugin.return_confirmation(context, CONFIG) or []
        return {
            issue.lineno: (issue.confidence, issue.text) for issue in issues
        }

    def test_disabled_by_default(self):
        context = type(
            "Context",
            (),
            {"file_data": io.BytesIO(b"def f():\n    return 'completed'\n")},
        )()
        config = plugin.gen_config("return_confirmation")
        self.assertIsNone(
            plugin.return_confirmation(context, config)
        )

    def test_confirmation_before_return_passes(self):
        issues = self._scan(
            """
def task(store):
    store.update_status('completed')
    return 'completed'
"""
        )
        self.assertEqual({}, issues)

    def test_branching_return_is_located(self):
        issues = self._scan(
            """
def task(store, allowed):
    if allowed:
        store.update_status('completed')
    return 'completed'
"""
        )
        self.assertEqual(1, len(issues))
        self.assertIn(4, issues)
        self.assertIn("missing a confirmation write", issues[4][1])

    def test_finally_confirmation_covers_exception_path(self):
        issues = self._scan(
            """
def task(store):
    try:
        store.work()
    except RuntimeError:
        raise
    finally:
        store.update_status('completed')
    return 'completed'
"""
        )
        self.assertEqual({}, issues)

    def test_handler_return_is_located(self):
        issues = self._scan(
            """
def task(store):
    try:
        store.work()
    except RuntimeError:
        return 'completed'
    store.update_status('completed')
    return 'completed'
"""
        )
        self.assertEqual({5}, set(issues))

    def test_loop_early_return_is_located(self):
        issues = self._scan(
            """
def task(store, items):
    for item in items:
        if item == 'priority':
            return 'completed'
    store.update_status('completed')
    return 'completed'
"""
        )
        self.assertEqual({4}, set(issues))
        self.assertEqual("HIGH", issues[4][0])

    def test_loop_break_path_is_located(self):
        issues = self._scan(
            """
def task(store, items):
    for item in items:
        if item == 'stop':
            break
        store.update_status('completed')
    return 'completed'
"""
        )
        self.assertEqual({6}, set(issues))

    def test_iterator_exception_requires_manual_review(self):
        issues = self._scan(
            """
def task(store):
    for item in store.items():
        store.update_status('completed')
    return 'completed'
"""
        )
        confidence, text = issues[4]
        self.assertEqual("LOW", confidence)
        self.assertIn("iterator exception", text)

    def test_while_condition_exception_requires_manual_review(self):
        issues = self._scan(
            """
def task(store):
    while store.should_continue():
        store.update_status('completed')
    return 'completed'
"""
        )
        confidence, text = issues[4]
        self.assertEqual("LOW", confidence)
        self.assertIn("loop condition exception", text)

    def test_re_raised_exception_does_not_require_confirmation(self):
        issues = self._scan(
            """
def task(store):
    try:
        store.work()
    except RuntimeError:
        raise
    store.update_status('completed')
    return 'completed'
"""
        )
        self.assertEqual({}, issues)

    def test_legacy_return_is_reported_not_passed(self):
        issues = self._scan(
            """
def task(store):
    return 'unchanged'
"""
        )
        self.assertEqual(1, len(issues))
        self.assertIn("configured exception", issues[2][1])

    def test_logging_is_not_a_confirmation_and_value_is_marked(self):
        issues = self._scan(
            """
def task(logger):
    result = 'completed'
    logger.info('result %s', result)
    return result
"""
        )
        self.assertEqual(1, len(issues))
        self.assertIn("only observed in logging calls", issues[4][1])

    def test_unknown_control_flow_is_manual_review(self):
        issues = self._scan(
            """
def task(store, lock):
    with lock:
        store.work()
    return 'completed'
"""
        )
        self.assertEqual(1, len(issues))
        confidence, text = issues[4]
        self.assertEqual("LOW", confidence)
        self.assertIn("manual review", text)
        self.assertIn("context manager", text)

    def test_dict_constructor_completed_return(self):
        issues = self._scan(
            """
def task(store, ticket):
    return {'status': 'completed', 'ticket': ticket}
"""
        )
        self.assertEqual({2}, set(issues))

    def test_assignment_is_status_write(self):
        issues = self._scan(
            """
def task(store):
    store.status = 'completed'
    return 'completed'
"""
        )
        self.assertEqual({}, issues)
