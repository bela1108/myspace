import asyncio
import contextvars
import threading
from datetime import timedelta

import freezegun
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.core.exceptions import ValidationError
from django.test import TestCase
from django.utils import timezone

from auditlog import get_logentry_model
from auditlog.context import (
    auditlog_value,
    capture_delegation,
    resume_delegation,
    set_actor,
    set_delegation,
    set_extra_data,
)
from auditlog.delegation import (
    Delegation,
    PermissionDeniedDelegation,
    grant_for,
)
from test_app.models import SimpleModel

LogEntry = get_logentry_model()
User = get_user_model()

SIGNOFF_PERMISSION = "auth.add_user"


class DelegationTestBase(TestCase):
    def setUp(self):
        self.proposer = User.objects.create_user(
            username="proposer", email="proposer@example.com"
        )
        self.executor = User.objects.create_user(
            username="executor", email="executor@example.com"
        )
        self.approver = User.objects.create_user(
            username="approver", email="approver@example.com", is_staff=True
        )
        self.approver.user_permissions.add(
            Permission.objects.get(codename="add_user", content_type__app_label="auth")
        )

    def grant(self, duration=timedelta(hours=1), **kwargs):
        return grant_for(
            duration,
            proposer=self.proposer,
            delegate=self.executor,
            role_code=kwargs.pop("role_code", "DUTY_OFFICER"),
            approver=self.approver,
            **kwargs,
        )


class DelegationLifecycleTest(DelegationTestBase):
    def test_approval_requires_signoff_permission(self):
        delegation = Delegation.objects.create(
            proposer=self.proposer,
            delegate=self.executor,
            role_code="DUTY_OFFICER",
        )
        with self.assertRaises(PermissionDeniedDelegation):
            delegation.approve(self.executor, signoff_permission=SIGNOFF_PERMISSION)
        delegation.refresh_from_db()
        self.assertEqual(delegation.status, Delegation.Status.PENDING)

        delegation.approve(self.approver, signoff_permission=SIGNOFF_PERMISSION)
        self.assertEqual(delegation.status, Delegation.Status.ACTIVE)
        self.assertEqual(delegation.approver, self.approver)
        self.assertIsNotNone(delegation.approved_at)

    def test_authorize_only_returns_in_force_delegation(self):
        delegation = self.grant()
        self.assertEqual(
            Delegation.authorize(delegate=self.executor, proposer=self.proposer),
            delegation,
        )

        with freezegun.freeze_time(timezone.now() + timedelta(hours=2)):
            self.assertIsNone(
                Delegation.authorize(
                    delegate=self.executor, proposer=self.proposer
                )
            )

    def test_revoked_delegation_cannot_authorize_but_keeps_history(self):
        delegation = self.grant()
        with set_delegation(delegation):
            submitted = SimpleModel.objects.create(text="submitted before revoke")

        delegation.revoke()
        self.assertFalse(delegation.is_in_force)

        with self.assertRaises(PermissionDeniedDelegation):
            with set_delegation(delegation):
                SimpleModel.objects.create(text="must not be logged")

        entry = submitted.history.get()
        self.assertEqual(entry.actor, self.executor)
        self.assertEqual(entry.proposer, self.proposer)
        self.assertEqual(entry.delegated_by, self.approver)
        self.assertEqual(entry.delegation, delegation)
        self.assertEqual(entry.role_code, "DUTY_OFFICER")

    def test_expired_delegation_blocks_restricted_change_but_allows_cleanup(self):
        delegation = self.grant(duration=timedelta(minutes=5))
        with freezegun.freeze_time(timezone.now() + timedelta(minutes=10)):
            delegation.expire_if_needed()
            self.assertEqual(delegation.status, Delegation.Status.EXPIRED)

            with self.assertRaises(PermissionDeniedDelegation):
                with set_delegation(delegation):
                    SimpleModel.objects.create(text="restricted reassignment")

            # Public cleanup is still allowed to finish the expired task.
            delegation.complete()
            self.assertEqual(delegation.status, Delegation.Status.COMPLETED)
            self.assertIsNotNone(delegation.completed_at)

    def test_completed_old_event_attribution_is_preserved(self):
        delegation = self.grant()
        with set_delegation(delegation):
            instance = SimpleModel.objects.create(text="old event")
        delegation.complete()

        entry = instance.history.get()
        self.assertEqual(entry.proposer, self.proposer)
        self.assertEqual(entry.actor, self.executor)
        self.assertEqual(entry.delegation, delegation)

    def test_cannot_approve_twice_or_self_delegate(self):
        delegation = self.grant()
        with self.assertRaises(ValidationError):
            delegation.approve(self.approver)

        with self.assertRaises(ValidationError):
            Delegation(
                proposer=self.proposer,
                delegate=self.proposer,
                role_code="X",
            ).full_clean()


class DelegationContextTest(DelegationTestBase):
    def test_log_entry_carries_full_responsibility_chain(self):
        delegation = self.grant()
        with set_delegation(delegation):
            instance = SimpleModel.objects.create(text="delegated change")

        entry = instance.history.get()
        self.assertEqual(entry.actor, self.executor)
        self.assertEqual(entry.proposer, self.proposer)
        self.assertEqual(entry.delegated_by, self.approver)
        self.assertEqual(entry.role_code, "DUTY_OFFICER")

        responsibility = entry.responsibility
        self.assertEqual(responsibility["actor"], self.executor)
        self.assertEqual(responsibility["proposer"], self.proposer)
        self.assertEqual(responsibility["approved_by"], self.approver)
        self.assertEqual(responsibility["delegation"], delegation)

    def test_nested_delegation_context_keeps_outer_chain(self):
        outer = self.grant(role_code="OUTER")
        inner_proposer = User.objects.create_user(username="inner_proposer")
        inner = grant_for(
            timedelta(hours=1),
            proposer=inner_proposer,
            delegate=self.executor,
            approver=self.approver,
            role_code="INNER",
        )

        with set_delegation(outer):
            outer_instance = SimpleModel.objects.create(text="outer")
            with set_delegation(inner):
                inner_instance = SimpleModel.objects.create(text="inner")
                inner_entry = inner_instance.history.get()
                self.assertEqual(inner_entry.proposer, inner_proposer)
                self.assertEqual(inner_entry.role_code, "INNER")
                self.assertEqual(
                    auditlog_value.get()["delegation_chain"],
                    (outer.pk, inner.pk),
                )
            # The outer context is restored after the inner block exits.
            restored = SimpleModel.objects.create(text="outer again")
            self.assertEqual(restored.history.latest().proposer, self.proposer)

        outer_entry = outer_instance.history.get()
        self.assertEqual(outer_entry.role_code, "OUTER")
        self.assertEqual(auditlog_value.get("missing"), "missing")

    def test_nested_plain_context_inherits_actor(self):
        delegation = self.grant()
        with set_delegation(delegation):
            with set_extra_data({"remote_addr": "10.0.0.1"}):
                instance = SimpleModel.objects.create(text="nested plain")

        entry = instance.history.get()
        self.assertEqual(entry.actor, self.executor)
        self.assertEqual(entry.proposer, self.proposer)
        self.assertEqual(entry.remote_addr, "10.0.0.1")

    def test_context_is_clean_after_block(self):
        delegation = self.grant()
        with set_delegation(delegation):
            pass
        with self.assertRaises(LookupError):
            auditlog_value.get()


class AsyncDelegationTest(DelegationTestBase):
    def test_snapshot_can_be_resumed_in_worker_thread(self):
        delegation = self.grant()
        captured = {}

        def worker(snapshot, inherited):
            # Only verify ContextVar propagation here; resume_delegation does
            # database I/O which SQLite serializes against the test transaction.
            captured["role"] = inherited["role_code"]
            captured["inherited_actor"] = inherited["actor"].username
            captured["chain"] = inherited["delegation_chain"]

        with set_delegation(delegation):
            snapshot = capture_delegation()
            self.assertEqual(snapshot["delegation_id"], delegation.pk)
            ctx = contextvars.copy_context()
            inherited = ctx.get(auditlog_value)

        thread = threading.Thread(
            target=ctx.run, args=(worker, snapshot, inherited)
        )
        thread.start()
        thread.join()

        self.assertEqual(captured["role"], "DUTY_OFFICER")
        self.assertEqual(captured["inherited_actor"], "executor")
        self.assertEqual(captured["chain"], (delegation.pk,))

    def test_resumed_delegation_writes_responsibility_fields(self):
        delegation = self.grant()
        with set_delegation(delegation):
            snapshot = capture_delegation()

        with resume_delegation(snapshot):
            instance = SimpleModel.objects.create(text="resumed worker change")

        entry = instance.history.get()
        self.assertEqual(entry.actor, self.executor)
        self.assertEqual(entry.proposer, self.proposer)
        self.assertEqual(entry.delegated_by, self.approver)
        self.assertEqual(entry.delegation, delegation)

    def test_resume_rechecks_authorization(self):
        delegation = self.grant(duration=timedelta(minutes=1))
        with set_delegation(delegation):
            snapshot = capture_delegation()

        delegation.revoke()
        with self.assertRaises(PermissionDeniedDelegation):
            with resume_delegation(snapshot):
                SimpleModel.objects.create(text="should fail")

    def test_resume_none_is_a_noop(self):
        with resume_delegation(None) as context:
            self.assertIsNone(context)

    def test_contextvar_propagates_into_asyncio_task(self):
        delegation = self.grant()

        async def read_context():
            return {
                "role_code": auditlog_value.get()["role_code"],
                "delegation_chain": auditlog_value.get()["delegation_chain"],
            }

        with set_delegation(delegation):
            observed = asyncio.new_event_loop().run_until_complete(read_context())

        self.assertEqual(observed["role_code"], "DUTY_OFFICER")
        self.assertEqual(observed["delegation_chain"], (delegation.pk,))


class PublicStreamTest(DelegationTestBase):
    def test_public_stream_only_exposes_role_code(self):
        delegation = self.grant()
        with set_delegation(delegation):
            SimpleModel.objects.create(text="public event")

        public = LogEntry.objects.public_stream().first()
        deferred = public.get_deferred_fields()
        for field_name in ("actor_id", "proposer_id", "delegated_by_id", "delegation_id"):
            self.assertIn(field_name, deferred)

        self.assertEqual(public.public_identity, {"role_code": "DUTY_OFFICER"})
        self.assertEqual(public.role_code, "DUTY_OFFICER")

    def test_reviewer_sees_real_responsibility(self):
        delegation = self.grant()
        with set_delegation(delegation):
            instance = SimpleModel.objects.create(text="reviewable event")

        entry = LogEntry.objects.get(pk=instance.history.get().pk)
        self.assertTrue(self.approver.has_perm(SIGNOFF_PERMISSION))
        self.assertEqual(
            entry.responsibility["proposer"].username, "proposer"
        )
        self.assertEqual(entry.responsibility["actor"].username, "executor")

    def test_non_delegated_entry_falls_back_to_actor(self):
        with set_actor(self.executor):
            instance = SimpleModel.objects.create(text="ordinary change")
        entry = instance.history.get()
        self.assertEqual(entry.responsibility["proposer"], self.executor)
        self.assertIsNone(entry.responsibility["approved_by"])
        self.assertEqual(entry.public_identity, {"role_code": ""})
