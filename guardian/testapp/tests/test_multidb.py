from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.db import connections
from django.test import TestCase
from django.test.utils import CaptureQueriesContext

from guardian.conf import settings as guardian_settings
from guardian.core import ObjectPermissionChecker, get_db_alias
from guardian.ctypes import get_content_type
from guardian.models import UserObjectPermission
from guardian.shortcuts import assign_perm
from guardian.testapp.models import Approval, Project, ProjectUserObjectPermission

User = get_user_model()

SHARDS = ("approval_a", "approval_b")


class MultiDatabasePermissionTest(TestCase):
    databases = {"default", *SHARDS}

    def setUp(self):
        self.user = User.objects.create(username="audit-user", is_active=True)
        for alias in SHARDS:
            User.objects.using(alias).create(pk=self.user.pk, username=f"audit-user-{alias}", is_active=True)

    def _permission(self, alias, codename):
        return Permission.objects.using(alias).get(content_type__app_label="testapp", codename=codename)

    def _create_approval_pair(self):
        pending = Approval.objects.using("approval_a").create(pk=42, status="pending")
        approved = Approval.objects.using("approval_b").create(pk=42, status="approved")
        return pending, approved

    def _grant(self, obj, codename, alias=None):
        alias = alias or get_db_alias(obj)
        UserObjectPermission.objects.using(alias).create(
            user_id=self.user.pk,
            permission=self._permission(alias, codename),
            content_type=get_content_type(obj, using=alias),
            object_pk=str(obj.pk),
        )

    def test_same_pk_on_two_shards_does_not_cross_contaminate(self):
        pending, approved = self._create_approval_pair()
        self.assertEqual(pending.status, "pending")
        self.assertEqual(approved.status, "approved")
        self.assertEqual(get_db_alias(pending), "approval_a")
        self.assertEqual(get_db_alias(approved), "approval_b")

        self._grant(pending, "change_approval", "approval_a")
        self._grant(approved, "delete_approval", "approval_b")

        checker = ObjectPermissionChecker(self.user)
        self.assertTrue(checker.prefetch_perms([pending, approved]))

        self.assertTrue(checker.has_perm("change_approval", pending))
        self.assertFalse(checker.has_perm("delete_approval", pending))
        self.assertFalse(checker.has_perm("change_approval", approved))
        self.assertTrue(checker.has_perm("delete_approval", approved))

    def test_direct_permission_model_uses_target_alias(self):
        project_a = Project.objects.using("approval_a").create(pk=7, name="project-a")
        project_b = Project.objects.using("approval_b").create(pk=7, name="project-b")
        ProjectUserObjectPermission.objects.using("approval_a").create(
            user_id=self.user.pk,
            permission=self._permission("approval_a", "change_project"),
            content_object_id=project_a.pk,
        )

        checker = ObjectPermissionChecker(self.user)
        self.assertTrue(checker.prefetch_perms([project_a, project_b]))
        self.assertTrue(checker.has_perm("change_project", project_a))
        self.assertFalse(checker.has_perm("change_project", project_b))

    def test_prefetch_query_count_does_not_scale_with_objects(self):
        # Warm the content type caches so the measurement covers the permission
        # prefetch itself, not one-time ContentType discovery.
        self._create_approval_pair()
        get_content_type(Approval, using="approval_a")
        get_content_type(Approval, using="approval_b")

        def query_count(objects):
            checker = ObjectPermissionChecker(self.user)
            with (
                CaptureQueriesContext(connections["approval_a"]) as queries_a,
                CaptureQueriesContext(connections["approval_b"]) as queries_b,
            ):
                checker.prefetch_perms(objects)
            return len(queries_a), len(queries_b)

        one = [
            Approval.objects.using("approval_a").get(pk=42),
            Approval.objects.using("approval_b").get(pk=42),
        ]
        many = list(one)
        for index in range(1, 5):
            many.append(Approval.objects.using("approval_a").create(pk=42 + index, status=f"pending-{index}"))
            many.append(Approval.objects.using("approval_b").create(pk=42 + index, status=f"approved-{index}"))

        one_counts = query_count(one)
        many_counts = query_count(many)
        self.assertEqual(one_counts, many_counts)

    def test_query_log_is_alias_aware(self):
        pending, approved = self._create_approval_pair()
        checker = ObjectPermissionChecker(self.user)
        checker.prefetch_perms([pending, approved])

        log = checker.get_query_log()
        self.assertEqual({record["alias"] for record in log}, {"approval_a", "approval_b"})
        self.assertLessEqual(len(log), 4)

    def test_assign_perm_writes_to_the_object_alias(self):
        pending = Approval.objects.using("approval_a").create(pk=42, status="pending")
        assign_perm("change_approval", self.user, pending)

        self.assertEqual(
            UserObjectPermission.objects.using("approval_a").filter(object_pk="42").count(),
            1,
        )
        self.assertEqual(UserObjectPermission.objects.filter(object_pk="42").count(), 0)

        checker = ObjectPermissionChecker(self.user)
        self.assertTrue(checker.has_perm("change_approval", pending))

    def test_auto_prefetch_keeps_shards_separate_and_cached(self):
        pending, approved = self._create_approval_pair()
        self._grant(pending, "change_approval", "approval_a")
        self._grant(approved, "delete_approval", "approval_b")

        guardian_settings.AUTO_PREFETCH = True
        try:
            checker = ObjectPermissionChecker(self.user)
            self.assertTrue(checker.has_perm("change_approval", pending))
            self.assertTrue(checker.has_perm("delete_approval", approved))

            with (
                CaptureQueriesContext(connections["approval_a"]) as queries_a,
                CaptureQueriesContext(connections["approval_b"]) as queries_b,
            ):
                self.assertFalse(checker.has_perm("change_approval", approved))
                self.assertFalse(checker.has_perm("delete_approval", pending))
            self.assertEqual((len(queries_a), len(queries_b)), (0, 0))
        finally:
            guardian_settings.AUTO_PREFETCH = False
