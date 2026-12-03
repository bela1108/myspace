from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import connections, transaction
from django.test import TransactionTestCase, override_settings

from auditlog import get_logentry_model
from auditlog.context import disable_auditlog, set_actor
from auditlog.coordinator import (
    commit_coordination,
    recover_pending_commits,
)
from auditlog.models import AuditCommit, AuditlogIdentityError
from test_app.models import SimpleModel

LogEntry = get_logentry_model()


class CommitCoordinationTestCase(TransactionTestCase):
    databases = {"default", "coordination_business"}
    business_alias = "coordination_business"

    def setUp(self):
        super().setUp()
        self.user = get_user_model().objects.create_user(
            username="duty-officer",
            email="duty@example.com",
            password="secret",
        )

    def create_asset(self, text="registered asset"):
        return SimpleModel.objects.using(self.business_alias).create(text=text)

    def reset_business_asset_sequence(self):
        business_connection = connections[self.business_alias]
        with business_connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM sqlite_sequence WHERE name = 'test_app_simplemodel'"
            )

    def test_business_rollback_leaves_no_pending_or_confirmed_record(self):
        with (
            commit_coordination(),
            set_actor(self.user),
            transaction.atomic(using=self.business_alias),
        ):
            asset = self.create_asset()
            self.assertEqual(
                AuditCommit.objects.using(self.business_alias).count(), 1
            )
            transaction.set_rollback(True, using=self.business_alias)

        self.assertFalse(
            SimpleModel.objects.using(self.business_alias)
            .filter(pk=asset.pk)
            .exists()
        )
        self.assertEqual(
            AuditCommit.objects.using(self.business_alias).count(), 0
        )
        self.assertEqual(LogEntry.objects.using("default").count(), 0)

    @override_settings(AUDITLOG_ENABLE_COMMIT_COORDINATION=True)
    def test_setting_enables_commit_coordination_without_context_manager(self):
        asset = self.create_asset(text="configured asset")

        pending = AuditCommit.objects.using(self.business_alias).get()
        self.assertEqual(pending.object_pk, str(asset.pk))
        self.assertEqual(LogEntry.objects.using("default").count(), 1)

    def test_audit_failure_is_recoverable_and_confirmation_is_idempotent(self):
        with commit_coordination(), set_actor(self.user):
            with patch(
                f"{LogEntry.__module__}.{LogEntry.__name__}.save",
                side_effect=RuntimeError("audit down"),
            ):
                with self.assertRaises(RuntimeError):
                    asset = SimpleModel(text="registered asset")
                    asset.save(using=self.business_alias)

            pending = AuditCommit.objects.using(self.business_alias).get()

        failed = AuditCommit.objects.using(self.business_alias).get(pk=pending.pk)
        self.assertEqual(failed.status, AuditCommit.FAILED)
        self.assertEqual(failed.attempts, 1)
        self.assertIn("audit down", failed.last_error)
        self.assertEqual(LogEntry.objects.using("default").count(), 0)

        confirmed = recover_pending_commits(self.business_alias)
        self.assertEqual(len(confirmed), 1)

        recovered = AuditCommit.objects.using(self.business_alias).get(pk=pending.pk)
        self.assertEqual(recovered.status, AuditCommit.CONFIRMED)
        self.assertEqual(recovered.attempts, 2)
        self.assertEqual(recovered.last_error, "")

        log_entry = LogEntry.objects.using("default").get()
        self.assertEqual(log_entry.coordination_key, recovered.pk)
        self.assertEqual(log_entry.object_alias, self.business_alias)
        self.assertEqual(log_entry.object_pk, str(asset.pk))
        self.assertEqual(log_entry.actor_alias, "default")
        self.assertEqual(log_entry.actor_pk, str(self.user.pk))
        self.assertEqual(log_entry.actor_email, self.user.email)

        duplicate = recover_pending_commits(self.business_alias)
        self.assertEqual(duplicate, [])
        self.assertEqual(LogEntry.objects.using("default").count(), 1)
        self.assertEqual(
            LogEntry.objects.db_manager("default")
            .get_for_object(asset, using=self.business_alias)
            .count(),
            1,
        )

    def test_actor_from_business_alias_cannot_identify_default_audit_log(self):
        business_actor = get_user_model().objects.db_manager(
            self.business_alias
        ).create_user(username="business-actor")

        with commit_coordination(), set_actor(business_actor):
            with self.assertRaises(AuditlogIdentityError):
                self.create_asset()

        self.assertEqual(
            AuditCommit.objects.using(self.business_alias).count(), 0
        )

    def test_same_primary_key_from_other_alias_is_not_mixed_with_log(self):
        with disable_auditlog():
            default_asset = SimpleModel.objects.create(text="default asset")
        self.reset_business_asset_sequence()
        with commit_coordination():
            business_asset = self.create_asset(text="business asset")

        self.assertEqual(default_asset.pk, business_asset.pk)
        recover_pending_commits(self.business_alias)

        default_asset.refresh_from_db()
        business_asset.refresh_from_db()
        self.assertEqual(
            LogEntry.objects.db_manager("default")
            .get_for_object(default_asset)
            .count(),
            0,
        )
        self.assertEqual(
            LogEntry.objects.db_manager("default")
            .get_for_object(business_asset, using=self.business_alias)
            .count(),
            1,
        )
