import contextlib
import threading

from django.contrib.auth import get_user_model
from django.contrib.contenttypes.models import ContentType
from django.db import connections
from django.http import HttpResponse
from django.test import (
    RequestFactory,
    SimpleTestCase,
    TestCase,
    TransactionTestCase,
    override_settings,
)
from test_app.models import SimpleModel

from auditlog import get_logentry_model
from auditlog.cid import correlation_id as cid_context
from auditlog.cid import get_delegation as get_cid_delegation
from auditlog.cid import set_cid
from auditlog.context import capture_delegation, set_delegation
from auditlog.delegation import DelegationCredential, cid_delegation_context
from auditlog.middleware import AuditlogMiddleware

LogEntry = get_logentry_model()
User = get_user_model()


class DelegationCredentialCodecTest(SimpleTestCase):
    def tearDown(self):
        cid_delegation_context.set(None)
        cid_context.set(None)

    def test_credential_round_trip_and_role_aliases(self):
        credential = DelegationCredential(
            initiator={"id": 11, "email": "supervisor@example.com"},
            responsible_actor={"id": 22, "email": "employee@example.com"},
            reason="cover a shift",
            metadata={"ticket": "T-1"},
        )

        decoded = DelegationCredential.decode(credential.encode())

        self.assertEqual(decoded.initiator.id, 11)
        self.assertEqual(decoded.initiator.email, "supervisor@example.com")
        self.assertEqual(decoded.responsible_actor.id, 22)
        self.assertEqual(decoded.responsible_actor.email, "employee@example.com")
        self.assertEqual(decoded.reason, "cover a shift")
        self.assertEqual(decoded.metadata["ticket"], "T-1")
        self.assertEqual(decoded.credential_id, credential.credential_id)

    def test_keyword_aliases_keep_roles_separate(self):
        credential = DelegationCredential(
            delegator="supervisor-id",
            delegatee="employee-id",
            scope={"models": ["SimpleModel"]},
        )

        self.assertEqual(credential.initiator.id, "supervisor-id")
        self.assertEqual(credential.responsible_actor.id, "employee-id")
        self.assertEqual(credential.delegated_by.id, "supervisor-id")
        self.assertEqual(credential.on_behalf_of.id, "employee-id")
        self.assertEqual(credential.scope["models"], ["SimpleModel"])

    @override_settings(AUDITLOG_DELEGATION_HEADER="x-test-delegation")
    def test_set_cid_reads_encoded_delegation_input(self):
        credential = DelegationCredential(
            initiator={"id": 31, "email": "boss@example.com"},
            responsible_actor={"id": 42, "email": "staff@example.com"},
        )
        request = RequestFactory().get("/", HTTP_X_TEST_DELEGATION=credential.encode())

        set_cid(request)

        active = get_cid_delegation()
        self.assertEqual(active.initiator.id, 31)
        self.assertEqual(active.responsible_actor.id, 42)


class DelegationContextTest(TestCase):
    def setUp(self):
        self.supervisor = User.objects.create_user(
            username="context-supervisor", email="context-boss@example.com"
        )
        self.employee_a = User.objects.create_user(
            username="context-employee-a", email="context-a@example.com"
        )
        self.employee_b = User.objects.create_user(
            username="context-employee-b", email="context-b@example.com"
        )

    def test_nested_context_restores_previous_credential(self):
        with set_delegation(
            initiator=self.supervisor, responsible_actor=self.employee_a
        ) as first:
            self.assertIs(capture_delegation(), first)

            with set_delegation(
                initiator=self.supervisor, responsible_actor=self.employee_b
            ) as second:
                self.assertIs(capture_delegation(), second)
                self.assertEqual(
                    capture_delegation().responsible_actor.id, self.employee_b.pk
                )

            self.assertEqual(
                capture_delegation().responsible_actor.id, self.employee_a.pk
            )

        self.assertIsNone(capture_delegation())

    def test_manager_accepts_credential_and_legacy_rows_still_queryable(self):
        obj = SimpleModel.objects.create(text="direct delegation object")
        credential = DelegationCredential(
            initiator=self.supervisor,
            responsible_actor=self.employee_b,
        )

        entry = LogEntry.objects.log_create(
            obj,
            action=LogEntry.Action.UPDATE,
            changes={"text": ["direct delegation object", "updated"]},
            delegation=credential,
        )

        self.assertEqual(entry.actor_id, self.supervisor.pk)
        self.assertEqual(entry.initiator_id, self.supervisor.pk)
        self.assertEqual(entry.delegated_actor_id, self.employee_b.pk)
        self.assertEqual(entry.delegated_actor_email, self.employee_b.email)
        self.assertEqual(entry.delegation["credential_id"], credential.credential_id)

        content_type = ContentType.objects.get_for_model(SimpleModel)
        legacy_entry = LogEntry.objects.create(
            content_type=content_type,
            object_pk="legacy-object-pk",
            object_repr="legacy object",
            action=LogEntry.Action.CREATE,
            actor=self.employee_a,
            actor_email=self.employee_a.email,
            cid="legacy-cid",
        )

        self.assertIsNone(legacy_entry.initiator_id)
        self.assertIsNone(legacy_entry.delegated_actor_id)
        self.assertIsNone(legacy_entry.delegation)
        self.assertEqual(
            LogEntry.objects.filter(actor=self.employee_a).get(), legacy_entry
        )
        self.assertEqual(LogEntry.objects.filter(cid="legacy-cid").get(), legacy_entry)
        self.assertEqual(
            LogEntry.objects.filter(object_pk="legacy-object-pk").get(),
            legacy_entry,
        )


class DelegationMiddlewareTest(TestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.supervisor = User.objects.create_user(
            username="middleware-supervisor", email="middleware-boss@example.com"
        )
        self.employee = User.objects.create_user(
            username="middleware-employee", email="middleware-staff@example.com"
        )
        self.addCleanup(cid_delegation_context.set, None)
        self.addCleanup(cid_context.set, None)

    @override_settings(AUDITLOG_DELEGATION_HEADER="x-test-delegation")
    def test_middleware_records_cid_delegation_header(self):
        credential = DelegationCredential(
            initiator=self.supervisor,
            responsible_actor=self.employee,
            reason="header delegation",
        )
        request = self.factory.get(
            "/support/actions/",
            HTTP_X_CORRELATION_ID="middleware-delegation-cid",
            HTTP_X_TEST_DELEGATION=credential.encode(),
        )
        request.user = self.supervisor

        def view(request):
            SimpleModel.objects.create(text="middleware delegated object")
            return HttpResponse("ok")

        response = AuditlogMiddleware(view)(request)

        self.assertEqual(response.status_code, 200)
        entry = LogEntry.objects.get(object_repr="middleware delegated object")
        self.assertEqual(entry.cid, "middleware-delegation-cid")
        self.assertEqual(entry.actor_id, self.supervisor.pk)
        self.assertEqual(entry.initiator_id, self.supervisor.pk)
        self.assertEqual(entry.delegated_actor_id, self.employee.pk)
        self.assertEqual(entry.delegated_actor_email, self.employee.email)
        self.assertEqual(entry.delegation["reason"], "header delegation")


class DelegatedActionScenarioTest(TransactionTestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.supervisor = User.objects.create_user(
            username="scenario-supervisor", email="scenario-boss@example.com"
        )
        self.employee_a = User.objects.create_user(
            username="scenario-employee-a", email="scenario-a@example.com"
        )
        self.employee_b = User.objects.create_user(
            username="scenario-employee-b", email="scenario-b@example.com"
        )
        self.cid = "scenario-three-entries-cid"
        self.worker_ready = threading.Event()
        self.release_worker = threading.Event()
        self.worker_errors = []
        self.background_object_pk = None
        self.background_worker = None

    def test_supervisor_serves_two_employees_then_background_task(self):
        captured_credential = None

        def view(request):
            nonlocal captured_credential

            with set_delegation(
                initiator=self.supervisor,
                responsible_actor=self.employee_a,
                reason="supervisor handles employee A",
            ) as credential_a:
                SimpleModel.objects.create(text="employee A request object")
            captured_credential = credential_a

            with set_delegation(
                initiator=self.supervisor,
                responsible_actor=self.employee_b,
                reason="supervisor handles employee B",
            ):
                SimpleModel.objects.create(text="employee B request object")

            def background_job():
                cid_token = cid_context.set(self.cid)
                try:
                    self.worker_ready.set()
                    if not self.release_worker.wait(timeout=5):
                        raise RuntimeError("background worker was not released")

                    with set_delegation(
                        captured_credential, source="request-to-background"
                    ):
                        background_object = SimpleModel.objects.create(
                            text="employee A background object"
                        )
                        self.background_object_pk = background_object.pk
                except BaseException as exc:  # pragma: no cover - reported by test
                    self.worker_errors.append(exc)
                finally:
                    cid_context.reset(cid_token)
                    with contextlib.suppress(Exception):
                        connections.close_all()

            worker = threading.Thread(
                target=background_job, name="delegation-background-worker", daemon=True
            )
            worker.start()
            self.background_worker = worker
            if not self.worker_ready.wait(timeout=5):
                raise RuntimeError("background worker did not start")
            return HttpResponse("started")

        request = self.factory.post(
            "/support/delegate/", HTTP_X_CORRELATION_ID=self.cid
        )
        request.user = self.supervisor

        response = AuditlogMiddleware(view)(request)
        self.assertEqual(response.status_code, 200)

        self.release_worker.set()
        self.background_worker.join(timeout=10)
        self.assertFalse(self.background_worker.is_alive())
        self.assertEqual(self.worker_errors, [])
        self.assertIsNotNone(self.background_object_pk)

        entries = list(LogEntry.objects.filter(cid=self.cid).order_by("id"))
        self.assertEqual(len(entries), 3)
        entries_by_repr = {entry.object_repr: entry for entry in entries}

        expected_roles = [
            ("employee A request object", self.employee_a),
            ("employee B request object", self.employee_b),
            ("employee A background object", self.employee_a),
        ]
        for object_repr, employee in expected_roles:
            entry = entries_by_repr[object_repr]
            self.assertEqual(entry.actor_id, self.supervisor.pk, object_repr)
            self.assertEqual(entry.initiator_id, self.supervisor.pk, object_repr)
            self.assertEqual(entry.initiator_email, self.supervisor.email)
            self.assertEqual(entry.delegated_actor_id, employee.pk, object_repr)
            self.assertEqual(entry.delegated_actor_email, employee.email)
            self.assertEqual(entry.cid, self.cid)
            self.assertIsNotNone(entry.delegation)
            self.assertEqual(entry.delegation["initiator"]["id"], self.supervisor.pk)
            self.assertEqual(entry.delegation["responsible_actor"]["id"], employee.pk)

            target = SimpleModel.objects.get(pk=entry.object_pk)
            self.assertEqual(str(target), object_repr)

        initiator_entries = LogEntry.objects.filter(initiator=self.supervisor)
        self.assertEqual(initiator_entries.count(), 3)
        self.assertEqual(
            set(initiator_entries.values_list("object_repr", flat=True)),
            {object_repr for object_repr, _ in expected_roles},
        )
        self.assertEqual(LogEntry.objects.filter(actor=self.supervisor).count(), 3)
        self.assertEqual(
            LogEntry.objects.filter(delegated_actor=self.employee_a).count(), 2
        )
        self.assertEqual(
            LogEntry.objects.filter(delegated_actor=self.employee_b).count(), 1
        )

    def test_anonymous_background_task_is_explainable_without_users(self):
        credential = DelegationCredential(
            source="anonymous-worker",
            reason="scheduled anonymous maintenance",
            metadata={"job_name": "cleanup"},
        )
        completed = threading.Event()
        errors = []

        def anonymous_job():
            cid_token = cid_context.set("anonymous-task-cid")
            try:
                with set_delegation(credential):
                    SimpleModel.objects.create(text="anonymous background object")
            except Exception as exc:  # pragma: no cover - reported by test
                errors.append(exc)
            finally:
                cid_context.reset(cid_token)
                with contextlib.suppress(Exception):
                    connections.close_all()
                completed.set()

        worker = threading.Thread(target=anonymous_job, daemon=True)
        worker.start()
        self.assertTrue(completed.wait(timeout=5))
        worker.join(timeout=5)
        self.assertEqual(errors, [])

        entry = LogEntry.objects.get(object_repr="anonymous background object")
        self.assertEqual(entry.cid, "anonymous-task-cid")
        self.assertIsNone(entry.actor_id)
        self.assertIsNone(entry.initiator_id)
        self.assertIsNone(entry.delegated_actor_id)
        self.assertEqual(entry.delegation["source"], "anonymous-worker")
        self.assertEqual(entry.delegation["reason"], "scheduled anonymous maintenance")
        self.assertEqual(entry.delegation["metadata"]["job_name"], "cleanup")
