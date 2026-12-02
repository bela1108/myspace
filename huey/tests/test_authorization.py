import datetime
import os

from huey.api import crontab
from huey.api import MemoryHuey
from huey.api import SqliteHuey
from huey.constants import EmptyData
from huey.signals import SIGNAL_COMPLETE
from huey.signals import SIGNAL_ENQUEUED
from huey.signals import SIGNAL_EXECUTING
from huey.signals import SIGNAL_REVOKED
from huey.tests.base import BaseTestCase
from huey.utils import SKIPPED


class AuthorizationTests(object):
    def capture_signals(self, *signals):
        captured = []
        @self.huey.signal(*signals)
        def capture(sig, task, *args):
            captured.append((sig, args))
        return captured

    def test_generation_declared_on_enqueue(self):
        @self.huey.task(authorize=True)
        def task_a(n):
            return n + 1

        r = task_a(1)
        task = self.huey.dequeue()
        # The job declared the current generation when it was enqueued, and
        # the declaration survives serialization.
        self.assertEqual(task.auth_generation, 0)
        self.assertEqual(self.huey.execute(task), 2)
        self.assertEqual(r.get(), 2)

    def test_unauthorized_task_unaffected(self):
        @self.huey.task()
        def task_a(n):
            return n + 1

        r = task_a(1)
        task = self.huey.dequeue()
        self.assertTrue(task.auth_generation is None)
        self.huey.rescind_authorization(task_a.task_class)
        self.assertEqual(self.huey.execute(task), 2)
        self.assertEqual(r.get(), 2)

    def test_rescind_before_execute(self):
        captured = self.capture_signals(SIGNAL_REVOKED)

        @self.huey.task(authorize=True)
        def task_a(n):
            return n + 1

        r = task_a(1)
        self.huey.rescind_authorization(task_a.task_class)
        task = self.huey.dequeue()
        self.assertTrue(self.huey.execute(task) is None)
        self.assertEqual(captured, [(SIGNAL_REVOKED, ('execute',))])
        self.assertFalse(r.is_ready())

    def test_rescind_after_return_before_store(self):
        captured = self.capture_signals()

        @self.huey.task(authorize=True)
        def task_a(n):
            # The approver rescinds authorization while the task function
            # is running, i.e. after it returns but before the result is
            # stored the ownership check will fail.
            self.huey.rescind_authorization(task_a.task_class)
            return n + 1

        r = task_a(1)
        task = self.huey.dequeue()
        self.assertEqual(self.huey.execute(task), 2)  # Function ran.
        self.assertEqual(captured, [
            (SIGNAL_ENQUEUED, ()),
            (SIGNAL_EXECUTING, ()),
            (SIGNAL_REVOKED, ('store',)),
        ])
        # The result API exposes a neutral terminal state, not the revoked
        # task's return value.
        self.assertTrue(r.is_ready())
        self.assertEqual(r.get(), SKIPPED)

    def test_new_generation_runs_normally(self):
        @self.huey.task(authorize=True)
        def task_a(n):
            return n + 1

        r1 = task_a(1)
        self.huey.rescind_authorization(task_a.task_class)
        r2 = task_a(2)  # Declares the new generation.

        t1 = self.huey.dequeue()
        self.assertTrue(self.huey.execute(t1) is None)  # Stale, not run.
        self.assertFalse(r1.is_ready())

        t2 = self.huey.dequeue()
        self.assertEqual(t2.auth_generation, 1)
        self.assertEqual(self.huey.execute(t2), 3)
        self.assertEqual(r2.get(), 3)

    def test_periodic_task_declaration(self):
        captured = self.capture_signals(SIGNAL_REVOKED)

        @self.huey.periodic_task(crontab(minute='*'), authorize=True)
        def task_p():
            return 1

        ts = datetime.datetime(2026, 1, 1, 0, 0)

        # The scheduler enqueues the current job, whose approval comes from
        # the declaration made at enqueue-time.
        job1 = self.huey.read_periodic(ts)[0]
        self.assertTrue(job1.auth_generation is None)
        self.huey.enqueue(job1)
        self.assertEqual(job1.auth_generation, 0)

        self.huey.rescind_authorization(task_p.task_class)

        job2 = self.huey.read_periodic(ts)[0]
        self.huey.enqueue(job2)
        self.assertEqual(job2.auth_generation, 1)

        # The stale job is not executed; the current one runs.
        self.assertTrue(self.huey.execute(job1) is None)
        self.assertEqual(captured, [(SIGNAL_REVOKED, ('execute',))])
        self.assertEqual(self.huey.execute(job2), 1)

    def test_store_none_still_fenced(self):
        self.huey.store_none = True

        @self.huey.task(authorize=True)
        def task_a():
            self.huey.rescind_authorization(task_a.task_class)

        r = task_a()
        task = self.huey.dequeue()
        self.assertTrue(self.huey.execute(task) is None)
        self.assertEqual(r.get(), SKIPPED)


class TestMemoryAuthorization(AuthorizationTests, BaseTestCase):
    def get_huey(self):
        return MemoryHuey(utc=False)


class TestSqliteAuthorization(AuthorizationTests, BaseTestCase):
    filename = 'huey_auth_test.db'

    def get_huey(self):
        return SqliteHuey(filename=self.filename, timeout=3, utc=False)

    def tearDown(self):
        super(TestSqliteAuthorization, self).tearDown()
        self.huey.storage.close()
        if os.path.exists(self.filename):
            os.unlink(self.filename)

    def test_stale_process_late_write(self):
        # A second Huey instance on the same database simulates an old
        # worker process that is late to write back its result.
        other = SqliteHuey(name=self.huey.name, filename=self.filename,
                           timeout=3, utc=False)

        @self.huey.task(authorize=True)
        def task_a(n):
            # While the old process is executing the task, the approver
            # rescinds authorization for the task.
            self.huey.rescind_authorization(task_a.task_class)
            return n + 1

        other._registry.register(task_a.task_class)

        r = task_a(1)
        task = other.dequeue()  # Old process picks up the task.
        try:
            self.assertEqual(other.execute(task), 2)  # Finishes late.
        finally:
            other.storage.close()

        # The late write leaves a neutral terminal state rather than the
        # stale process's return value.
        self.assertEqual(r.get(), SKIPPED)
