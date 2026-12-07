"""Tests for the composed directory/file permission policy.

These tests construct the scenario from the task brief:

* one browsable DocDirectory containing two DocFile instances of different
  classification levels (public vs secret);
* directory grants are inherited by files, while the secret file additionally
  requires a higher-level permission;
* list composition and single-object checks use the same rule;
* explicit denies win over grants (deny-first ordering);
* moving a file into a directory the identity cannot browse must not let the
  caller keep seeing it through a warm batch-prefetch / instance cache.

The ordinary guardian.shortcuts.get_objects_for_user interface is exercised
as a layer-local baseline and is not modified by this feature.
"""

from django.apps import apps
from django.contrib.auth import get_user_model
from django.contrib.auth.management import create_permissions
from django.contrib.auth.models import Group
from django.contrib.contenttypes.models import ContentType
from django.db import connection
from django.test import SimpleTestCase, TestCase
from django.test.utils import CaptureQueriesContext

from guardian.core import ObjectPermissionChecker
from guardian.policy import (
    ALLOW,
    DENY,
    ComposedPolicy,
    LayerResult,
    ObjectDenySource,
    combine_policy_layers,
    get_composed_objects_for_user,
    object_cache_key,
)
from guardian.shortcuts import assign_perm, get_objects_for_user
from guardian.testapp.models import DocAccessDeny, DocDirectory, DocFile

User = get_user_model()


def ensure_testapp_permissions() -> None:
    """Idempotently make sure custom/default permissions exist in the test DB."""
    create_permissions(apps.get_app_config("testapp"), verbosity=0)


def build_doc_policy(*, deny_source=None, **overrides) -> ComposedPolicy:
    """Wire the generic composition engine to the directory/file scenario."""
    options = dict(
        child_model=DocFile,
        container_model=DocDirectory,
        container_perm="testapp.browse_directory",
        parent_field="directory",
        level_field="classification",
        level_permissions={
            DocFile.LEVEL_PUBLIC: None,
            DocFile.LEVEL_INTERNAL: "testapp.view_internal",
            DocFile.LEVEL_SECRET: "testapp.view_secret",
        },
        deny_source=ObjectDenySource(DocAccessDeny),
    )
    if deny_source is not None:
        options["deny_source"] = deny_source
    options.update(overrides)
    return ComposedPolicy(**options)


class CombinePolicyLayersTests(SimpleTestCase):
    """Pure deny-first composition ordering."""

    def test_all_allow_layers_pass(self):
        decision = combine_policy_layers(
            [
                LayerResult("directory", True, ALLOW),
                LayerResult("classification", True, ALLOW),
            ]
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.matched_denies, ())
        self.assertEqual(decision.failed_layers, ())

    def test_failed_allow_layer_denies(self):
        decision = combine_policy_layers(
            [
                LayerResult("directory", True, ALLOW),
                LayerResult("classification", False, ALLOW),
            ]
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.failed_layers, ("classification",))
        self.assertEqual(decision.matched_denies, ())

    def test_matching_deny_takes_precedence_over_failed_allow(self):
        decision = combine_policy_layers(
            [
                LayerResult("directory", False, ALLOW),
                LayerResult("classification", False, ALLOW),
                LayerResult("explicit-deny", True, DENY),
            ]
        )
        self.assertFalse(decision.allowed)
        # Deny-first short-circuits: only the deny is reported.
        self.assertEqual(decision.matched_denies, ("explicit-deny",))
        self.assertEqual(decision.failed_layers, ())

    def test_deny_first_disabled_reports_everything(self):
        decision = combine_policy_layers(
            [
                LayerResult("directory", False, ALLOW),
                LayerResult("explicit-deny", True, DENY),
            ],
            deny_first=False,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.matched_denies, ("explicit-deny",))
        self.assertEqual(decision.failed_layers, ("directory",))


class ComposedDocumentPolicyTests(TestCase):
    """End-to-end scenario: browsable directory with two classified files."""

    @classmethod
    def setUpTestData(cls):
        ensure_testapp_permissions()

    def setUp(self):
        ensure_testapp_permissions()
        self.staff_group = Group.objects.create(name="doc-staff")
        self.alice = User.objects.create_user(username="alice", password="pw-alice")
        self.alice.groups.add(self.staff_group)
        self.carol = User.objects.create_user(username="carol", password="pw-carol")
        self.bob = User.objects.create_user(username="bob", password="pw-bob")

        # One browsable directory for the staff group ...
        self.shared_directory = DocDirectory.objects.create(name="shared-docs")
        # ... and another directory that alice cannot browse.
        self.vault_directory = DocDirectory.objects.create(name="restricted-vault")

        assign_perm("testapp.browse_directory", self.staff_group, self.shared_directory)
        assign_perm("testapp.browse_directory", self.bob, self.vault_directory)

        # Exactly two files of different classification levels in the browsable
        # directory: a public file (directory grant suffices) and a secret
        # file (additionally requires the higher-level file permission).
        self.public_file = DocFile.objects.create(
            name="public.txt",
            directory=self.shared_directory,
            classification=DocFile.LEVEL_PUBLIC,
        )
        self.secret_file = DocFile.objects.create(
            name="secret-report.txt",
            directory=self.shared_directory,
            classification=DocFile.LEVEL_SECRET,
        )
        assign_perm("testapp.view_secret", self.alice, self.secret_file)

        self.policy = build_doc_policy()

    def test_fixture_has_two_different_levels_in_one_browsable_directory(self):
        files = DocFile.objects.filter(directory=self.shared_directory)
        self.assertCountEqual(
            files.values_list("classification", flat=True),
            [DocFile.LEVEL_PUBLIC, DocFile.LEVEL_SECRET],
        )
        checker = ObjectPermissionChecker(self.alice)
        self.assertTrue(checker.has_perm("testapp.browse_directory", self.shared_directory))
        self.assertFalse(checker.has_perm("testapp.browse_directory", self.vault_directory))
        self.assertTrue(checker.has_perm("testapp.view_secret", self.secret_file))

    def test_list_and_single_object_judgment_are_consistent(self):
        list_pks = set(self.policy.filter_queryset(self.alice).values_list("pk", flat=True))
        self.assertEqual(list_pks, {self.public_file.pk, self.secret_file.pk})

        checker = self.policy.checker(self.alice)
        single_decisions = {obj.pk: checker.allows(obj) for obj in DocFile.objects.all()}
        self.assertEqual(
            single_decisions,
            {self.public_file.pk: True, self.secret_file.pk: True},
        )

        single_allowed_pks = {obj.pk for obj in DocFile.objects.all() if checker.allows(obj)}
        self.assertEqual(list_pks, single_allowed_pks)

    def test_directory_grant_is_required_even_when_file_perm_exists(self):
        # Carol holds the secret file's item permission but has no grant on
        # the containing directory; the combination must deny.
        assign_perm("testapp.view_secret", self.carol, self.secret_file)

        self.assertEqual(
            list(self.policy.filter_queryset(self.carol).values_list("name", flat=True)),
            [],
        )
        checker = self.policy.checker(self.carol)
        self.assertFalse(checker.allows(self.secret_file))
        # The layer-local queries individually still succeed, which is exactly
        # why the combination entry is needed for the final list.
        raw = ObjectPermissionChecker(self.carol)
        self.assertTrue(raw.has_perm("testapp.view_secret", self.secret_file))
        self.assertFalse(raw.has_perm("testapp.browse_directory", self.shared_directory))

    def test_higher_classification_file_needs_extra_permission(self):
        internal_file = DocFile.objects.create(
            name="internal-memo.txt",
            directory=self.shared_directory,
            classification=DocFile.LEVEL_INTERNAL,
        )
        checker = self.policy.checker(self.alice)

        # Directory layer passes (staff group) but the internal level gate fails.
        self.assertFalse(checker.allows(internal_file))
        listed = set(self.policy.filter_queryset(self.alice).values_list("pk", flat=True))
        self.assertNotIn(internal_file.pk, listed)

        decision = checker.decide(internal_file)
        self.assertFalse(decision.allowed)
        self.assertIn("allow:classification:testapp.view_internal", decision.failed_layers)

        # Granting the higher-level item permission makes list and single check
        # agree again.  A new request gets a fresh guardian checker (the
        # layer-permission cache of a long-lived checker is intentionally
        # request-scoped, matching ObjectPermissionChecker semantics).
        assign_perm("testapp.view_internal", self.alice, internal_file)
        refreshed_checker = self.policy.checker(self.alice, checker=ObjectPermissionChecker(self.alice))
        self.assertTrue(refreshed_checker.allows(internal_file))
        listed_after = set(self.policy.filter_queryset(self.alice).values_list("pk", flat=True))
        self.assertIn(internal_file.pk, listed_after)

    def test_explicit_file_deny_is_deny_first_and_hides_from_list(self):
        checker = self.policy.checker(self.alice)
        self.assertTrue(checker.allows(self.secret_file))

        DocAccessDeny.objects.create(
            content_type=ContentType.objects.get_for_model(DocFile),
            object_pk=str(self.secret_file.pk),
            user=self.alice,
            reason="embargoed pending review",
        )
        checker.invalidate()

        decision = checker.decide(DocFile.objects.get(pk=self.secret_file.pk))
        self.assertFalse(decision.allowed)
        self.assertIn("deny:object", decision.matched_denies)
        # Deny-first short-circuits before evaluating the allow layers.
        self.assertEqual(decision.failed_layers, ())

        list_pks = set(self.policy.filter_queryset(self.alice).values_list("pk", flat=True))
        self.assertNotIn(self.secret_file.pk, list_pks)
        self.assertIn(self.public_file.pk, list_pks)

    def test_directory_deny_vetoes_every_contained_file(self):
        DocAccessDeny.objects.create(
            content_type=ContentType.objects.get_for_model(DocDirectory),
            object_pk=str(self.shared_directory.pk),
            group=self.staff_group,
            reason="directory lockdown",
        )
        list_pks = set(self.policy.filter_queryset(self.alice).values_list("pk", flat=True))
        self.assertEqual(list_pks, set())

        checker = self.policy.checker(self.alice)
        self.assertFalse(checker.allows(self.public_file))
        self.assertFalse(checker.allows(self.secret_file))

    def test_move_to_restricted_directory_cannot_leak_via_prefetch(self):
        policy = self.policy
        checker = policy.checker(self.alice)
        candidate_queryset = DocFile.objects.all().order_by("pk")

        # Batch prefetch through the existing guardian machinery warms both
        # the file permission cache and the current-directory permission cache.
        checker.prefetch_perms(candidate_queryset)

        before_move = checker.visible_objects(candidate_queryset, prefetch=False)
        self.assertCountEqual(
            [obj.pk for obj in before_move],
            [self.public_file.pk, self.secret_file.pk],
        )
        self.assertTrue(checker.allows(self.secret_file))

        # The composed verdict cache is bound to the current container key:
        # the secret cached allow verdict references the old directory.
        old_binding = (
            object_cache_key(self.secret_file),
            object_cache_key(self.shared_directory),
        )
        self.assertIn(old_binding, checker._decision_cache)

        # Administrator moves the high-classification file into the directory
        # alice has no browse grant on.
        self.secret_file.directory = self.vault_directory
        self.secret_file.save()

        # 1) The list entry builds a fresh queryset from current relationships.
        list_pks = set(policy.filter_queryset(self.alice).values_list("pk", flat=True))
        self.assertEqual(list_pks, {self.public_file.pk})
        self.assertNotIn(self.secret_file.pk, list_pks)

        # 2) Reusing the SAME checker and its warm prefetch cache for the batch
        #    list must not resurrect the moved file.
        after_prefetch = checker.visible_objects(DocFile.objects.all().order_by("pk"), prefetch=False)
        self.assertEqual([obj.pk for obj in after_prefetch], [self.public_file.pk])

        # The new binding gets its own (denied) cached verdict; the old allow
        # verdict key is never consulted for the moved file.
        moved_secret = DocFile.objects.get(pk=self.secret_file.pk)
        new_binding = (
            object_cache_key(moved_secret),
            object_cache_key(self.vault_directory),
        )
        self.assertIn(new_binding, checker._decision_cache)
        self.assertFalse(checker._decision_cache[new_binding].allowed)

        # 3) Single-object judgment on the moved instance and on a freshly
        #    loaded instance both agree with the list.
        self.assertFalse(checker.allows(self.secret_file))
        self.assertFalse(checker.allows(moved_secret))
        fresh_checker = policy.checker(self.alice)
        self.assertFalse(fresh_checker.allows(moved_secret))

        # 4) The file-level grant itself was never revoked and is still served
        #    by the layer-local cache/DB; the composition denies because the
        #    inherited container layer changed.
        raw_checker = ObjectPermissionChecker(self.alice)
        self.assertIn("view_secret", raw_checker.get_perms(moved_secret))
        self.assertTrue(raw_checker.has_perm("testapp.browse_directory", self.shared_directory))
        self.assertFalse(raw_checker.has_perm("testapp.browse_directory", self.vault_directory))

    def test_external_move_via_queryset_update_is_reflected_by_list(self):
        # Move the file without touching the in-memory fixture instance, as
        # an admin bulk operation would.
        DocFile.objects.filter(pk=self.secret_file.pk).update(directory=self.vault_directory)
        list_pks = set(self.policy.filter_queryset(self.alice).values_list("pk", flat=True))
        self.assertEqual(list_pks, {self.public_file.pk})

        # A brand-new checker deciding a freshly fetched object agrees.
        moved = DocFile.objects.get(pk=self.secret_file.pk)
        self.assertFalse(self.policy.checker(self.alice).allows(moved))

    def test_prefetch_populates_instance_cache_and_second_pass_is_free(self):
        policy = build_doc_policy(deny_source=None)
        checker = policy.checker(self.alice)
        files = list(DocFile.objects.all())

        checker.prefetch_perms(files)

        first_pass = [checker.allows(obj) for obj in files]
        with CaptureQueriesContext(connection) as queries:
            second_pass = [checker.allows(obj) for obj in files]

        self.assertEqual(first_pass, [True, True])
        self.assertEqual(second_pass, first_pass)
        # Every layer permission and every composed verdict is cached, so the
        # repeated instance decisions issue no SQL.
        self.assertEqual(queries.captured_queries, [])

    def test_functional_entry_matches_policy_object(self):
        functional_pks = set(
            get_composed_objects_for_user(
                self.alice,
                child_model=DocFile,
                container_model=DocDirectory,
                container_perm="testapp.browse_directory",
                parent_field="directory",
                level_field="classification",
                level_permissions={
                    DocFile.LEVEL_PUBLIC: None,
                    DocFile.LEVEL_SECRET: "testapp.view_secret",
                },
                deny_source=ObjectDenySource(DocAccessDeny),
            ).values_list("pk", flat=True)
        )
        policy_pks = set(self.policy.filter_queryset(self.alice).values_list("pk", flat=True))
        self.assertEqual(functional_pks, policy_pks)
        self.assertEqual(functional_pks, {self.public_file.pk, self.secret_file.pk})

    def test_ordinary_get_objects_for_user_keeps_layer_local_semantics(self):
        # The legacy interface is untouched: the directory layer returns the
        # browsable directory (via the staff group) ...
        directories = list(
            get_objects_for_user(self.alice, "testapp.browse_directory", DocDirectory).values_list("name", flat=True)
        )
        self.assertEqual(directories, ["shared-docs"])

        # ... and the file layer returns the directly granted secret file,
        # with no inheritance/composition applied.
        secret_files = list(
            get_objects_for_user(self.alice, "testapp.view_secret", DocFile).values_list("name", flat=True)
        )
        self.assertEqual(secret_files, ["secret-report.txt"])

    def test_superuser_composed_list_includes_everything_without_denies(self):
        admin = User.objects.create_superuser(username="root", password="pw-root")
        list_pks = set(self.policy.filter_queryset(admin).values_list("pk", flat=True))
        self.assertEqual(list_pks, {self.public_file.pk, self.secret_file.pk})
        checker = self.policy.checker(admin)
        self.assertTrue(checker.allows(self.public_file))
        self.assertTrue(checker.allows(self.secret_file))

    def test_callable_deny_source_is_supported(self):
        file_ct_id = ContentType.objects.get_for_model(DocFile).id

        def deny_only_secret(identity):
            return [(file_ct_id, str(self.secret_file.pk))]

        policy = build_doc_policy(deny_source=deny_only_secret)
        list_pks = set(policy.filter_queryset(self.alice).values_list("pk", flat=True))
        self.assertEqual(list_pks, {self.public_file.pk})
        self.assertFalse(policy.checker(self.alice).allows(self.secret_file))
