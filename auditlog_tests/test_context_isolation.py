"""
Isolation tests for audit-log contexts, middleware and signals.

The modelled scenario: internal archive operations run inside a
disable_auditlog() context, while generating a compliance report triggers
normal, audited business operations inside a nested enable_auditlog()
block. The tests verify nested explicit restoration, async/thread context
switching, recovery after exceptional exits and the re-entrancy guard that
prevents audit logging from recursing into itself.
"""

import asyncio
import threading
import time
import uuid

from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.db import connection
from django.db.models.signals import pre_save
from django.db.utils import OperationalError
from django.http import HttpResponse
from django.test import RequestFactory, TestCase, TransactionTestCase

from test_app.models import SimpleModel

from auditlog import get_logentry_model
from auditlog.context import (
    auditlog_disabled,
    auditlog_enabled,
    disable_auditlog,
    enable_auditlog,
    is_auditlog_enabled,
    set_actor,
)
from auditlog.middleware import AuditlogMiddleware
from auditlog.registry import auditlog
from auditlog.signals import post_log

LogEntry = get_logentry_model()
User = get_user_model()


class NestedContextRestoreTest(TestCase):
    """Nested enable/disable precedence and token-based restoration."""

    def test_enable_inside_disable_records_then_restores_disabled(self):
        tag = uuid.uuid4().hex[:8]

        with disable_auditlog():
            archive = SimpleModel.objects.create(text=f"{tag}-archive")
            self.assertEqual(archive.history.count(), 0)

            with enable_auditlog():
                report = SimpleModel.objects.create(text=f"{tag}-report")
                self.assertTrue(is_auditlog_enabled())

            # The innermost explicit block exited: the enclosing disable
            # context is restored with its original (disabled) value.
            self.assertFalse(is_auditlog_enabled())
            archive_after = SimpleModel.objects.create(text=f"{tag}-archive-after")
            self.assertEqual(archive_after.history.count(), 0)

        # The outer context exited normally: the default state is enabled.
        self.assertTrue(is_auditlog_enabled())
        restored = SimpleModel.objects.create(text=f"{tag}-restored")
        self.assertEqual(restored.history.count(), 1)

        self.assertEqual(archive.history.count(), 0)
        self.assertEqual(archive_after.history.count(), 0)
        self.assertEqual(report.history.count(), 1)
        self.assertEqual(report.history.get().action, LogEntry.Action.CREATE)
        self.assertEqual(restored.history.count(), 1)

    def test_nested_disable_and_enable_follow_innermost_priority(self):
        self.assertIs(auditlog_enabled, enable_auditlog)

        with disable_auditlog():
            self.assertFalse(is_auditlog_enabled())
            with disable_auditlog():
                self.assertFalse(is_auditlog_enabled())
                with enable_auditlog():
                    self.assertTrue(is_auditlog_enabled())
                    with auditlog_enabled():
                        self.assertTrue(is_auditlog_enabled())
                # enable block reset -> innermost disable is active again.
                self.assertFalse(is_auditlog_enabled())
            # Inner disable reset -> outer disable is active again.
            self.assertFalse(is_auditlog_enabled())
        # Outer disable reset -> default enabled.
        self.assertTrue(is_auditlog_enabled())
        self.assertTrue(auditlog_disabled.get() is False)

    def test_exception_in_disable_restores_logging(self):
        tag = uuid.uuid4().hex[:8]

        with self.assertRaises(RuntimeError, msg="archive failure"):
            with disable_auditlog():
                SimpleModel.objects.create(text=f"{tag}-silent")
                raise RuntimeError("archive failure")

        # finally-block token reset ran while the exception unwound.
        self.assertTrue(is_auditlog_enabled())
        recovered = SimpleModel.objects.create(text=f"{tag}-recovered")
        self.assertEqual(recovered.history.count(), 1)

    def test_exception_in_nested_enable_restores_outer_disable(self):
        tag = uuid.uuid4().hex[:8]

        with disable_auditlog():
            with self.assertRaises(RuntimeError):
                with enable_auditlog():
                    report = SimpleModel.objects.create(text=f"{tag}-report-failure")
                    raise RuntimeError("report failure")

            # The exceptional inner exit restored the enclosing disabled
            # state before the exception was caught here.
            self.assertFalse(is_auditlog_enabled())
            silent = SimpleModel.objects.create(text=f"{tag}-still-silent")
            self.assertEqual(silent.history.count(), 0)

        self.assertTrue(is_auditlog_enabled())
        after_outer = SimpleModel.objects.create(text=f"{tag}-after-outer")
        self.assertEqual(after_outer.history.count(), 1)
        self.assertEqual(report.history.count(), 1)

    def test_exception_escaping_outer_disable_restores_default(self):
        with self.assertRaises(ValueError):
            with disable_auditlog():
                raise ValueError("outer archive boom")

        self.assertTrue(is_auditlog_enabled())
        obj = SimpleModel.objects.create(text="after-outer-exception")
        self.assertEqual(obj.history.count(), 1)


class MiddlewareContextIsolationTest(TestCase):
    """Middleware owns a set_extra_data context per request."""

    def setUp(self):
        self.factory = RequestFactory()
        self.actor = User.objects.create_user(
            username="request-actor",
            email="request@example.com",
            password="not-secret",
        )
        self.inner_actor = User.objects.create_user(
            username="nested-actor",
            email="nested@example.com",
            password="not-secret",
        )

    def test_nested_set_actor_restores_enclosing_middleware_context(self):
        request = self.factory.get("/")
        request.user = self.actor
        created = {}

        def view(request):
            with set_actor(
                self.inner_actor, remote_addr="10.20.30.40", remote_port=8443
            ):
                created["inner"] = SimpleModel.objects.create(text="nested-actor-write")
            created["outer"] = SimpleModel.objects.create(text="outer-context-write")
            return HttpResponse("ok")

        response = AuditlogMiddleware(get_response=view)(request)
        self.assertEqual(response.status_code, 200)

        inner_entry = created["inner"].history.get()
        self.assertEqual(inner_entry.actor_id, self.inner_actor.pk)
        self.assertEqual(inner_entry.remote_addr, "10.20.30.40")
        self.assertEqual(inner_entry.remote_port, 8443)

        # The nested context reset auditlog_value and disconnected its own
        # receiver; the enclosing middleware actor/address is active again.
        outer_entry = created["outer"].history.get()
        self.assertEqual(outer_entry.actor_id, self.actor.pk)
        self.assertEqual(outer_entry.remote_addr, "127.0.0.1")
        self.assertIsNone(outer_entry.remote_port)

        # The per-request LogEntry pre_save receiver is gone on exit.
        self.assertFalse(pre_save.has_listeners(LogEntry))

    def test_archive_disable_then_compliance_report_enable_keeps_actor(self):
        """End-to-end narrative: silent archive, audited report in the
        nested enable block, both inside one middleware request."""
        request = self.factory.get("/")
        request.user = self.actor
        recorded = {}

        def view(request):
            with disable_auditlog():
                recorded["archive"] = SimpleModel.objects.create(
                    text="internal-archive"
                )
                with enable_auditlog():
                    recorded["report"] = SimpleModel.objects.create(
                        text="compliance-report"
                    )
            return HttpResponse("ok")

        response = AuditlogMiddleware(get_response=view)(request)
        self.assertEqual(response.status_code, 200)

        self.assertEqual(recorded["archive"].history.count(), 0)
        report_entry = recorded["report"].history.get()
        self.assertEqual(report_entry.action, LogEntry.Action.CREATE)
        self.assertEqual(report_entry.actor_id, self.actor.pk)
        self.assertEqual(report_entry.remote_addr, "127.0.0.1")

        self.assertFalse(pre_save.has_listeners(LogEntry))


class ParallelContextIsolationTest(TransactionTestCase):
    """Two parallel tasks: one disabled-side archive/report workflow and one
    normally recording task. Thread ContextVars keep the two sides apart.
    """

    def test_two_parallel_tasks_disabled_vs_normal(self):
        tag = uuid.uuid4().hex[:10]
        start_barrier = threading.Barrier(2)
        created = []
        unexpected_errors = []
        expected_booms = []
        # The SQLite test database uses a shared-cache in-memory connection
        # string, where concurrent writers can surface "database table is
        # locked". Context isolation is what this test exercises, so serialize
        # the tiny ORM writes with a lock and a short retry instead of
        # stressing SQLite shared-cache locking.
        write_lock = threading.Lock()

        def create_model(text):
            for attempt in range(6):
                try:
                    with write_lock:
                        return SimpleModel.objects.create(text=text)
                except OperationalError as exc:
                    if "locked" not in str(exc).lower() or attempt == 5:
                        raise
                    time.sleep(0.05 * (attempt + 1))

        def disabled_task():
            try:
                start_barrier.wait(timeout=10)
                with disable_auditlog():
                    archive = create_model(f"{tag}-A-archive")
                    created.append(("A-archive", archive.pk, 0))

                    # Compliance report: explicit nested re-enable.
                    with enable_auditlog():
                        report = create_model(f"{tag}-A-report")
                        created.append(("A-report", report.pk, 1))

                    archive_2 = create_model(f"{tag}-A-archive-2")
                    created.append(("A-archive-2", archive_2.pk, 0))

                    # Abnormal exit inside a nested disabled block: the
                    # token reset in finally restores the outer disabled
                    # state before the exception is handled.
                    try:
                        with disable_auditlog():
                            bad = create_model(f"{tag}-A-bad")
                            created.append(("A-bad", bad.pk, 0))
                            raise RuntimeError("archive task boom")
                    except RuntimeError as exc:
                        expected_booms.append(exc)

                    still_disabled = create_model(f"{tag}-A-still-disabled")
                    created.append(("A-still-disabled", still_disabled.pk, 0))

                # The outer disable block exited (normally); the disabled
                # task context is back to the default enabled state.
                recovered = create_model(f"{tag}-A-recovered")
                created.append(("A-recovered", recovered.pk, 1))
            except BaseException as exc:  # capture any real failure
                unexpected_errors.append(exc)
            finally:
                connection.close()

        def normal_task():
            try:
                start_barrier.wait(timeout=10)
                for index in range(2):
                    obj = create_model(f"{tag}-B-normal-{index}")
                    created.append((f"B-normal-{index}", obj.pk, 1))
                with enable_auditlog():
                    enabled_obj = create_model(f"{tag}-B-enabled")
                    created.append(("B-enabled", enabled_obj.pk, 1))
            except BaseException as exc:  # capture any real failure
                unexpected_errors.append(exc)
            finally:
                connection.close()

        disabled_thread = threading.Thread(
            target=disabled_task, name="audit-disabled-task"
        )
        normal_thread = threading.Thread(target=normal_task, name="audit-normal-task")
        disabled_thread.start()
        normal_thread.start()
        disabled_thread.join(timeout=30)
        normal_thread.join(timeout=30)

        self.assertFalse(disabled_thread.is_alive(), "disabled task hung")
        self.assertFalse(normal_thread.is_alive(), "normal task hung")
        self.assertEqual(unexpected_errors, [])
        self.assertEqual(len(expected_booms), 1)

        # Drop the main connection so assertions read rows committed by the
        # worker threads from a fresh snapshot.
        connection.close()

        self.assertTrue(is_auditlog_enabled())
        for label, pk, expected_count in created:
            obj = SimpleModel.objects.get(pk=pk)
            actual_count = obj.history.count()
            self.assertEqual(
                actual_count,
                expected_count,
                msg=f"{label}: expected {expected_count} log(s), "
                f"got {actual_count}",
            )

        # The parallel toggles never touched the main context; writes on the
        # main thread are recorded after both tasks have exited.
        main_obj = SimpleModel.objects.create(text=f"{tag}-main-after")
        self.assertEqual(main_obj.history.count(), 1)


class AsyncContextSwitchTest(TestCase):
    """asyncio tasks copy ContextVars at creation and stay isolated."""

    def test_asyncio_tasks_isolation_and_recovery_after_exception(self):
        async def disabled_task():
            with disable_auditlog():
                self.assertFalse(is_auditlog_enabled())
                await asyncio.sleep(0)
                with enable_auditlog():
                    self.assertTrue(is_auditlog_enabled())
                    await asyncio.sleep(0)
                self.assertFalse(is_auditlog_enabled())
                raise RuntimeError("async disabled boom")

        async def normal_task():
            await asyncio.sleep(0)
            self.assertTrue(is_auditlog_enabled())
            with disable_auditlog():
                self.assertFalse(is_auditlog_enabled())
                await asyncio.sleep(0)
            self.assertTrue(is_auditlog_enabled())

        async def run_parallel():
            return await asyncio.gather(
                disabled_task(), normal_task(), return_exceptions=True
            )

        results = asyncio.run(run_parallel())

        self.assertIsInstance(results[0], RuntimeError)
        self.assertEqual(str(results[0]), "async disabled boom")
        self.assertIsNone(results[1])
        # The test thread context was never modified by the async tasks.
        self.assertTrue(auditlog_disabled.get() is False)
        self.assertTrue(is_auditlog_enabled())


class AuditRecursionGuardTest(TestCase):
    """The audit pipeline must not feed itself infinitely."""

    def test_registered_logentry_model_is_not_self_audited(self):
        # Explicitly register the audit log model: without a re-entrancy
        # guard every LogEntry save would trigger another LogEntry save.
        auditlog.register(LogEntry)
        self.addCleanup(auditlog.unregister, LogEntry)

        obj = SimpleModel.objects.create(text="logentry-self-audit-trigger")

        entries_for_obj = LogEntry.objects.get_for_object(obj)
        self.assertEqual(entries_for_obj.count(), 1)
        self.assertEqual(entries_for_obj.first().action, LogEntry.Action.CREATE)

        logentry_content_type = ContentType.objects.get_for_model(LogEntry)
        self.assertEqual(
            LogEntry.objects.filter(content_type=logentry_content_type).count(),
            0,
        )

    def test_reentrant_post_log_write_is_contained(self):
        def post_log_receiver(sender, instance, action, **kwargs):
            # A signal hook that performs an audited business write while
            # the outer audit pipeline is still finishing.
            SimpleModel.objects.create(text="created-from-post-log-receiver")

        post_log.connect(post_log_receiver)
        self.addCleanup(post_log.disconnect, post_log_receiver)

        trigger = SimpleModel.objects.create(text="post-log-recursion-trigger")

        self.assertEqual(
            SimpleModel.objects.filter(text="created-from-post-log-receiver").count(),
            1,
        )
        self.assertEqual(trigger.history.count(), 1)
