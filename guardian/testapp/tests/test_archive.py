from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.db import transaction
from django.test import TestCase, TransactionTestCase

from guardian.archive import registry
from guardian.conf import settings as guardian_settings
from guardian.core import ObjectPermissionChecker
from guardian.ctypes import get_content_type
from guardian.models import UserObjectPermission
from guardian.shortcuts import (
    assign_perm,
    get_objects_for_group,
    get_objects_for_user,
)
from guardian.testapp.models import (
    ColdStorageGenericExhibit,
    ColdStorageExhibit,
    Exhibit,
    GenericExhibit,
)

User = get_user_model()


class ArchiveIdentityTestMixin:
    def setUp(self):
        super().setUp()
        self.custodian = User.objects.create_user("custodian", "custodian@example.com", "pw")
        self.group = Group.objects.create(name="custodians")
        self.custodian.groups.add(self.group)
        self.exhibit = Exhibit.objects.create(number="E-001", title="Original evidence")
        self.stub = ColdStorageExhibit.objects.create(number="E-001", title="Archived evidence")

    def assign(self, codename, identity, target):
        assign_perm(f"testapp.{codename}", identity, target)

    def numbers(self, queryset):
        return sorted(queryset.values_list("number", flat=True))


class ArchiveSingleObjectTests(ArchiveIdentityTestMixin, TestCase):
    def test_view_inherited_while_both_records_exist(self):
        self.assign("view_exhibit", self.custodian, self.exhibit)

        self.assertTrue(self.custodian.has_perm("testapp.view_exhibit", self.exhibit))
        self.assertTrue(self.custodian.has_perm("testapp.view_coldstorageexhibit", self.stub))

    def test_change_and_export_need_separate_approval_while_both_exist(self):
        self.assign("view_exhibit", self.custodian, self.exhibit)
        self.assign("change_exhibit", self.custodian, self.exhibit)
        self.assign("export_exhibit", self.custodian, self.exhibit)

        # The same restricted action must be denied on the stub until it has
        # its own grant, even though it is allowed on the archived record.
        self.assertFalse(self.custodian.has_perm("testapp.change_coldstorageexhibit", self.stub))
        self.assertFalse(self.custodian.has_perm("testapp.export_coldstorageexhibit", self.stub))

        self.assign("change_coldstorageexhibit", self.custodian, self.stub)
        self.assertTrue(self.custodian.has_perm("testapp.change_coldstorageexhibit", self.stub))
        self.assertFalse(self.custodian.has_perm("testapp.export_coldstorageexhibit", self.stub))

    def test_restricted_action_consistent_across_checker_and_backend(self):
        self.assign("view_exhibit", self.custodian, self.exhibit)
        checker = ObjectPermissionChecker(self.custodian)

        self.assertEqual(
            checker.has_perm("change_coldstorageexhibit", self.stub),
            self.custodian.has_perm("testapp.change_coldstorageexhibit", self.stub),
        )
        self.assertFalse(checker.has_perm("change_coldstorageexhibit", self.stub))

    def test_group_identity_uses_same_resolution(self):
        self.assign("view_exhibit", self.group, self.exhibit)
        self.assertTrue(self.custodian.has_perm("testapp.view_coldstorageexhibit", self.stub))
        self.assertFalse(self.custodian.has_perm("testapp.change_coldstorageexhibit", self.stub))

    def test_view_only_when_cold_storage_record_remains(self):
        self.assign("view_exhibit", self.custodian, self.exhibit)
        self.exhibit.delete()

        # With the archived row gone there is nothing to inherit from; the
        # preservation view is only available through a direct stub grant.
        self.assertFalse(self.custodian.has_perm("testapp.view_coldstorageexhibit", self.stub))
        self.assign("view_coldstorageexhibit", self.custodian, self.stub)
        self.assertTrue(self.custodian.has_perm("testapp.view_coldstorageexhibit", self.stub))


class ArchiveListTests(ArchiveIdentityTestMixin, TestCase):
    def test_two_lists_and_single_check_agree_on_restricted_action(self):
        self.assign("view_exhibit", self.custodian, self.exhibit)
        self.assign("change_exhibit", self.custodian, self.exhibit)

        live_change = get_objects_for_user(self.custodian, "testapp.change_exhibit", Exhibit, accept_global_perms=False)
        stub_change = get_objects_for_user(
            self.custodian,
            "testapp.change_coldstorageexhibit",
            ColdStorageExhibit,
            accept_global_perms=False,
        )

        # Both lists and the single object evaluation reject the same action
        # on the read-only placeholder until it is approved separately.
        self.assertEqual(self.numbers(live_change), ["E-001"])
        self.assertEqual(self.numbers(stub_change), [])
        self.assertFalse(self.custodian.has_perm("testapp.change_coldstorageexhibit", self.stub))

        self.assign("change_coldstorageexhibit", self.custodian, self.stub)
        stub_change = get_objects_for_user(
            self.custodian,
            "testapp.change_coldstorageexhibit",
            ColdStorageExhibit,
            accept_global_perms=False,
        )
        self.assertEqual(self.numbers(stub_change), ["E-001"])
        self.assertTrue(self.custodian.has_perm("testapp.change_coldstorageexhibit", self.stub))

    def test_preservation_view_appears_in_both_lists(self):
        self.assign("view_exhibit", self.custodian, self.exhibit)

        live_view = get_objects_for_user(self.custodian, "testapp.view_exhibit", Exhibit, accept_global_perms=False)
        stub_view = get_objects_for_user(
            self.custodian,
            "testapp.view_coldstorageexhibit",
            ColdStorageExhibit,
            accept_global_perms=False,
        )
        self.assertEqual(self.numbers(live_view), ["E-001"])
        self.assertEqual(self.numbers(stub_view), ["E-001"])

    def test_export_requires_separate_approval_in_lists(self):
        self.assign("export_exhibit", self.custodian, self.exhibit)
        stub_export = get_objects_for_user(
            self.custodian,
            "testapp.export_coldstorageexhibit",
            ColdStorageExhibit,
            accept_global_perms=False,
        )
        self.assertEqual(self.numbers(stub_export), [])

        self.assign("export_coldstorageexhibit", self.custodian, self.stub)
        stub_export = get_objects_for_user(
            self.custodian,
            "testapp.export_coldstorageexhibit",
            ColdStorageExhibit,
            accept_global_perms=False,
        )
        self.assertEqual(self.numbers(stub_export), ["E-001"])

    def test_group_list_uses_same_resolution(self):
        self.assign("view_exhibit", self.group, self.exhibit)
        stub_view = get_objects_for_group(
            self.group, "testapp.view_coldstorageexhibit", ColdStorageExhibit, accept_global_perms=False
        )
        stub_change = get_objects_for_group(
            self.group,
            "testapp.change_coldstorageexhibit",
            ColdStorageExhibit,
            accept_global_perms=False,
        )
        self.assertEqual(self.numbers(stub_view), ["E-001"])
        self.assertEqual(self.numbers(stub_change), [])

    def test_any_perm_keeps_inheritance_rules(self):
        self.assign("view_exhibit", self.custodian, self.exhibit)
        any_stub = get_objects_for_user(
            self.custodian,
            ["testapp.view_coldstorageexhibit", "testapp.change_coldstorageexhibit"],
            ColdStorageExhibit,
            any_perm=True,
            accept_global_perms=False,
        )
        self.assertEqual(self.numbers(any_stub), ["E-001"])


class ArchiveGenericFkTests(ArchiveIdentityTestMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.generic_live = GenericExhibit.objects.create(number="G-001", title="Generic evidence")
        self.generic_stub = ColdStorageGenericExhibit.objects.create(number="G-001", title="Generic archived evidence")

    def assign_generic(self, codename, target):
        """Grant through the generic foreign key permission table explicitly."""
        permission = Permission.objects.get(
            content_type=get_content_type(target),
            codename=codename,
        )
        UserObjectPermission.objects.create(
            user=self.custodian,
            permission=permission,
            content_type=get_content_type(target),
            object_pk=str(target.pk),
            content_object=target,
        )

    def test_generic_fk_entry_shares_resolution_for_restricted_action(self):
        # Generic foreign key grant on the live record preserves view only.
        self.assign_generic("view_genericexhibit", self.generic_live)
        self.assertTrue(self.custodian.has_perm("testapp.view_coldstoragegenericexhibit", self.generic_stub))
        self.assertFalse(self.custodian.has_perm("testapp.change_coldstoragegenericexhibit", self.generic_stub))

        stub_list = get_objects_for_user(
            self.custodian,
            "testapp.change_coldstoragegenericexhibit",
            ColdStorageGenericExhibit,
            accept_global_perms=False,
        )
        self.assertEqual(self.numbers(stub_list), [])

        # A separate generic grant on the stub itself unlocks the action.
        self.assign_generic("change_coldstoragegenericexhibit", self.generic_stub)
        self.assertTrue(self.custodian.has_perm("testapp.change_coldstoragegenericexhibit", self.generic_stub))
        stub_list = get_objects_for_user(
            self.custodian,
            "testapp.change_coldstoragegenericexhibit",
            ColdStorageGenericExhibit,
            accept_global_perms=False,
        )
        self.assertEqual(self.numbers(stub_list), ["G-001"])


class ArchivePrefetchTests(ArchiveIdentityTestMixin, TestCase):
    def test_prefetch_uses_shared_resolution(self):
        self.assign("view_exhibit", self.custodian, self.exhibit)
        checker = ObjectPermissionChecker(self.custodian)
        checker.prefetch_perms(ColdStorageExhibit.objects.all())

        self.assertTrue(checker.has_perm("view_coldstorageexhibit", self.stub))
        self.assertFalse(checker.has_perm("change_coldstorageexhibit", self.stub))

    def test_prefetch_uses_shared_resolution_for_generic_fk(self):
        generic_live = GenericExhibit.objects.create(number="G-002", title="Generic evidence")
        generic_stub = ColdStorageGenericExhibit.objects.create(number="G-002", title="Generic archived evidence")
        self.assign("view_genericexhibit", self.custodian, generic_live)

        checker = ObjectPermissionChecker(self.custodian)
        checker.prefetch_perms(ColdStorageGenericExhibit.objects.all())

        self.assertTrue(checker.has_perm("view_coldstoragegenericexhibit", generic_stub))
        self.assertFalse(checker.has_perm("change_coldstoragegenericexhibit", generic_stub))

    def test_auto_prefetch_path_matches_direct_path(self):
        self.assign("view_exhibit", self.custodian, self.exhibit)
        guardian_settings.AUTO_PREFETCH = True
        try:
            auto_checker = ObjectPermissionChecker(self.custodian)
            self.assertTrue(auto_checker.has_perm("view_coldstorageexhibit", self.stub))
            self.assertFalse(auto_checker.has_perm("change_coldstorageexhibit", self.stub))
        finally:
            guardian_settings.AUTO_PREFETCH = False


class ArchiveRollbackTests(ArchiveIdentityTestMixin, TransactionTestCase):
    def test_failed_transfer_rolls_back_to_preservation_view(self):
        self.assign("view_exhibit", self.custodian, self.exhibit)
        self.assign("change_coldstorageexhibit", self.custodian, self.stub)

        with self.assertRaises(RuntimeError):
            with transaction.atomic():
                self.exhibit.delete()
                # Separate approval for export is granted inside the transfer
                # but the whole operation fails and must be rolled back.
                self.assign("export_coldstorageexhibit", self.custodian, self.stub)
                raise RuntimeError("cold storage transfer failure")

        self.assertTrue(Exhibit.objects.filter(number="E-001").exists())
        self.assertTrue(ColdStorageExhibit.objects.filter(number="E-001").exists())

        self.assertTrue(self.custodian.has_perm("testapp.view_coldstorageexhibit", self.stub))
        self.assertTrue(self.custodian.has_perm("testapp.change_coldstorageexhibit", self.stub))
        self.assertFalse(self.custodian.has_perm("testapp.export_coldstorageexhibit", self.stub))

        stub_view = get_objects_for_user(
            self.custodian,
            "testapp.view_coldstorageexhibit",
            ColdStorageExhibit,
            accept_global_perms=False,
        )
        stub_export = get_objects_for_user(
            self.custodian,
            "testapp.export_coldstorageexhibit",
            ColdStorageExhibit,
            accept_global_perms=False,
        )
        self.assertEqual(self.numbers(stub_view), ["E-001"])
        self.assertEqual(self.numbers(stub_export), [])


class ArchiveSuperuserTests(TestCase):
    def test_superuser_keeps_full_access_on_stub(self):
        admin = User.objects.create_superuser("admin", "admin@example.com", "pw")
        exhibit = Exhibit.objects.create(number="E-100", title="Evidence")
        stub = ColdStorageExhibit.objects.create(number="E-100", title="Archived")

        self.assertTrue(admin.has_perm("testapp.change_coldstorageexhibit", stub))
        self.assertTrue(admin.has_perm("testapp.export_coldstorageexhibit", stub))
        result = get_objects_for_user(admin, "testapp.change_coldstorageexhibit", ColdStorageExhibit)
        self.assertEqual(list(result), [stub])
        self.assertTrue(Exhibit.objects.filter(pk=exhibit.pk).exists())


class ArchiveRegistryTests(TestCase):
    def test_registry_resolves_binding(self):
        binding = registry.binding_for(ColdStorageExhibit)
        self.assertIsNotNone(binding)
        self.assertIs(binding.live_model, Exhibit)
        self.assertTrue(binding.is_preserved("view"))
        self.assertFalse(binding.is_preserved("change"))
        self.assertFalse(binding.is_preserved("export"))
