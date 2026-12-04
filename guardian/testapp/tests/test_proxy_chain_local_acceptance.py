"""Tests for explicit proxy chains (temporary duty-post delegation).

These tests encode the acceptance scenario: two proxy chains converge on a
single substitute user; revoking one leaves single-object checks, the batch
object list and the explanation all driven by the surviving chain.  They also
cover the three distinguishable inactive reasons (revoked / expired /
agent post change) and ensure legacy direct permissions keep their rules.
"""

from datetime import timedelta

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.contrib.contenttypes.models import ContentType
from django.test import TestCase
from django.utils import timezone

from guardian.core import ObjectPermissionChecker
from guardian.delegation import (
    REASON_AGENT_POST_CHANGED,
    REASON_EXPIRED,
    REASON_REVOKED,
    create_proxy_chain,
    explain_permission,
    revoke_proxy_chain,
)
from guardian.models import ProxyChain
from guardian.shortcuts import assign_perm, get_objects_for_user, get_perms
from guardian.testapp.models import Post

User = get_user_model()


class ProxyChainTestCase(TestCase):
    def setUp(self):
        self.doc = Post.objects.create(title="duty-shift-log")
        self.ctype = ContentType.objects.get_for_model(Post)
        self.change_perm = Permission.objects.get(content_type=self.ctype, codename="change_post")
        self.delete_perm = Permission.objects.get(content_type=self.ctype, codename="delete_post")

        self.duty_a = User.objects.create_user(username="duty-a")
        self.duty_b = User.objects.create_user(username="duty-b")
        self.relief = User.objects.create_user(username="relief")

        self.post_a_group = Group.objects.create(name="security-duty-a")
        self.post_b_group = Group.objects.create(name="security-duty-b")

        # The two duty posts hold the legacy direct permission on the object.
        assign_perm("change_post", self.duty_a, self.doc)
        assign_perm("change_post", self.duty_b, self.doc)

        self.future = timezone.now() + timedelta(hours=8)

    def make_converging_chains(self):
        chain_a = create_proxy_chain(
            "change_post", self.doc, self.relief, grantor=self.duty_a, valid_until=self.future
        )
        chain_b = create_proxy_chain(
            self.change_perm, self.doc, self.relief, grantor=self.duty_b, valid_until=self.future
        )
        return chain_a, chain_b


class ProxyChainConvergenceTests(ProxyChainTestCase):
    def test_two_chains_converge_on_one_person(self):
        chain_a, chain_b = self.make_converging_chains()

        # Single-object checker and the Django backend both grant via chains.
        checker = ObjectPermissionChecker(self.relief)
        self.assertTrue(checker.has_perm("change_post", self.doc))
        self.assertTrue(self.relief.has_perm("change_post", self.doc))
        self.assertIn("change_post", get_perms(self.relief, self.doc))

        # Batch list query includes the object.
        objects = get_objects_for_user(self.relief, "testapp.change_post")
        self.assertIn(self.doc, list(objects))

        # Explanation reports both effective chains.
        explanation = explain_permission(self.relief, self.doc, "change_post")
        self.assertTrue(explanation.allowed)
        self.assertTrue(explanation["allowed"])
        self.assertEqual({info.id for info in explanation.chains}, {chain_a.pk, chain_b.pk})
        self.assertEqual(len(explanation.active_chains), 2)
        self.assertEqual(explanation.inactive_chains, [])
        chain_sources = [s for s in explanation.sources if s["source"] == "proxy_chain"]
        self.assertEqual({s["chain_id"] for s in chain_sources}, {chain_a.pk, chain_b.pk})

        # The checker exposes the same explanation surface.
        checker_explanation = checker.explain_perm("change_post", self.doc)
        self.assertTrue(checker_explanation.allowed)
        self.assertEqual(len(checker_explanation.chains), 2)

    def test_revoking_one_chain_keeps_the_other_effective_everywhere(self):
        chain_a, chain_b = self.make_converging_chains()

        revoke_proxy_chain(chain_a, reason="shift handed over")

        # Single check (fresh checker + backend) still succeeds via chain_b.
        self.assertTrue(ObjectPermissionChecker(self.relief).has_perm("change_post", self.doc))
        self.assertTrue(self.relief.has_perm("change_post", self.doc))
        self.assertIn("change_post", get_perms(self.relief, self.doc))

        # Batch object list still adopts the surviving chain.
        objects = list(get_objects_for_user(self.relief, "testapp.change_post"))
        self.assertEqual(objects, [self.doc])

        # Explanation distinguishes the revoked chain and points at the survivor.
        explanation = explain_permission(self.relief, self.doc, "change_post")
        self.assertTrue(explanation.allowed)
        self.assertTrue(explanation.proxy_allowed)
        self.assertEqual(len(explanation.active_chains), 1)
        self.assertEqual(explanation.active_chains[0].id, chain_b.pk)
        self.assertEqual(len(explanation.inactive_chains), 1)
        revoked_info = explanation.inactive_chains[0]
        self.assertEqual(revoked_info.id, chain_a.pk)
        self.assertFalse(revoked_info.valid)
        self.assertEqual(revoked_info.reason, REASON_REVOKED)
        self.assertEqual(revoked_info.reason_code, "revoked")
        self.assertIn("撤回", revoked_info.reason_label)
        self.assertEqual(explanation.reasons, ["revoked"])

        source_ids = {s["chain_id"] for s in explanation.sources if s["source"] == "proxy_chain"}
        self.assertEqual(source_ids, {chain_b.pk})

        # Mapping/dict access and the checker method agree.
        self.assertEqual(explanation["active_chains"][0]["chain_id"], chain_b.pk)
        self.assertEqual(
            ObjectPermissionChecker(self.relief).explain_perm("change_post", self.doc)
            .active_chains[0].id,
            chain_b.pk,
        )

        # Revoking the survivor too removes all chain-based access.
        chain_b.revoke()
        self.assertFalse(ObjectPermissionChecker(self.relief).has_perm("change_post", self.doc))
        self.assertFalse(self.relief.has_perm("change_post", self.doc))
        self.assertEqual(list(get_objects_for_user(self.relief, "testapp.change_post")), [])
        final = explain_permission(self.relief, self.doc, "change_post")
        self.assertFalse(final.allowed)
        self.assertEqual(len(final.inactive_chains), 2)
        self.assertEqual(set(final.reasons), {"revoked"})


class ProxyChainReasonTests(ProxyChainTestCase):
    def test_revoked_reason(self):
        chain = create_proxy_chain("change_post", self.doc, self.relief, grantor=self.duty_a)
        chain.revoke()

        info = explain_permission(self.relief, self.doc, "change_post").inactive_chains[0]
        self.assertEqual(info.reason, "revoked")
        self.assertEqual(info.reason_code, REASON_REVOKED)
        self.assertFalse(ObjectPermissionChecker(self.relief).has_perm("change_post", self.doc))
        self.assertEqual(list(get_objects_for_user(self.relief, "testapp.change_post")), [])

    def test_expired_reason(self):
        chain = create_proxy_chain(
            "change_post",
            self.doc,
            self.relief,
            grantor=self.duty_a,
            valid_until=timezone.now() - timedelta(hours=1),
        )
        status = chain.evaluate()
        self.assertFalse(status.valid)
        self.assertEqual(status.code, REASON_EXPIRED)

        explanation = explain_permission(self.relief, self.doc, "change_post")
        self.assertFalse(explanation.allowed)
        self.assertEqual(explanation.inactive_chains[0].reason, "expired")
        self.assertEqual(explanation.reasons, ["expired"])
        self.assertFalse(ObjectPermissionChecker(self.relief).has_perm("change_post", self.doc))
        self.assertEqual(list(get_objects_for_user(self.relief, "testapp.change_post")), [])

    def test_not_started_reason(self):
        chain = create_proxy_chain(
            "change_post",
            self.doc,
            self.relief,
            grantor=self.duty_a,
            valid_from=timezone.now() + timedelta(hours=2),
        )
        self.assertEqual(chain.evaluate().code, "not_started")
        explanation = explain_permission(self.relief, self.doc, "change_post")
        self.assertEqual(explanation.inactive_chains[0].reason, "not_started")
        self.assertFalse(explanation.allowed)

    def test_agent_post_change_reason(self):
        self.relief.groups.add(self.post_a_group)
        chain = create_proxy_chain(
            "change_post",
            self.doc,
            self.relief,
            grantor=self.duty_a,
            duty_post=self.post_a_group,
            valid_until=self.future,
        )

        # While the agent occupies the duty post the chain is effective.
        self.assertTrue(chain.evaluate().valid)
        self.assertTrue(ObjectPermissionChecker(self.relief).has_perm("change_post", self.doc))
        self.assertIn(self.doc, list(get_objects_for_user(self.relief, "testapp.change_post")))

        # 代理人换岗: the substitute leaves the duty-post group.
        self.relief.groups.remove(self.post_a_group)

        status = chain.evaluate()
        self.assertFalse(status.valid)
        self.assertEqual(status.code, REASON_AGENT_POST_CHANGED)

        explanation = explain_permission(self.relief, self.doc, "change_post")
        self.assertFalse(explanation.allowed)
        info = explanation.inactive_chains[0]
        self.assertEqual(info.reason, REASON_AGENT_POST_CHANGED)
        # Reason codes tolerate common alternative naming.
        self.assertEqual(info.reason, "agent_changed")
        self.assertEqual(info.reason, "post_changed")
        self.assertIn("换岗", info.reason_label)

        self.assertFalse(ObjectPermissionChecker(self.relief).has_perm("change_post", self.doc))
        self.assertEqual(list(get_objects_for_user(self.relief, "testapp.change_post")), [])

    def test_reasons_are_distinguishable_in_one_explanation(self):
        revoked = create_proxy_chain("change_post", self.doc, self.relief, grantor=self.duty_a)
        revoked.revoke()
        expired = create_proxy_chain(
            "change_post",
            self.doc,
            User.objects.create_user(username="expired-relief"),
            grantor=self.duty_b,
            valid_until=timezone.now() - timedelta(days=1),
        )
        rotated_agent = User.objects.create_user(username="rotated-relief")
        rotated_agent.groups.add(self.post_b_group)
        rotated = create_proxy_chain(
            "change_post",
            self.doc,
            rotated_agent,
            grantor=self.duty_b,
            duty_post=self.post_b_group,
        )
        rotated_agent.groups.remove(self.post_b_group)

        relief_explanation = explain_permission(self.relief, self.doc, "change_post")
        self.assertEqual(relief_explanation.reasons, ["revoked"])

        expired_explanation = explain_permission(
            expired.agent, self.doc, "change_post"
        )
        self.assertEqual(expired_explanation.reasons, ["expired"])

        rotated_explanation = explain_permission(rotated_agent, self.doc, "change_post")
        self.assertEqual(rotated_explanation.reasons, ["agent_post_changed"])


class ProxyChainSemanticsTests(ProxyChainTestCase):
    def test_direct_permissions_still_follow_original_rules(self):
        # Direct assignment without any chain behaves exactly as before.
        direct_user = User.objects.create_user(username="direct-user")
        assign_perm("change_post", direct_user, self.doc)

        checker = ObjectPermissionChecker(direct_user)
        self.assertTrue(checker.has_perm("change_post", self.doc))
        self.assertEqual(list(get_objects_for_user(direct_user, "testapp.change_post")), [self.doc])

        # get_user_perms remains direct-only even when chains exist for the user.
        create_proxy_chain("change_post", self.doc, direct_user, grantor=self.duty_a)
        self.assertEqual(set(checker.get_user_perms(self.doc)), {"change_post"})
        self.assertTrue(checker.has_perm("change_post", self.doc))

        # A chain for a different permission does not grant this one.
        other = Post.objects.create(title="other")
        create_proxy_chain("delete_post", other, direct_user, grantor=self.duty_a)
        self.assertFalse(checker.has_perm("delete_post", self.doc))
        self.assertTrue(checker.has_perm("delete_post", other))

    def test_group_direct_permissions_still_work_alongside_chains(self):
        group_user = User.objects.create_user(username="group-user")
        self.post_a_group.user_set.add(group_user)
        assign_perm("change_post", self.post_a_group, self.doc)

        self.assertTrue(ObjectPermissionChecker(group_user).has_perm("change_post", self.doc))
        self.assertIn(self.doc, list(get_objects_for_user(group_user, "testapp.change_post")))

        create_proxy_chain("delete_post", self.doc, group_user, grantor=self.duty_a)
        self.assertTrue(ObjectPermissionChecker(group_user).has_perm("delete_post", self.doc))

    def test_multi_permission_all_and_any_semantics(self):
        chain_change = create_proxy_chain("change_post", self.doc, self.relief, grantor=self.duty_a)

        # Only change_post is delegated: the all-of-two query excludes the doc.
        all_objects = get_objects_for_user(
            self.relief, ["testapp.change_post", "testapp.delete_post"]
        )
        self.assertNotIn(self.doc, list(all_objects))

        any_objects = get_objects_for_user(
            self.relief,
            ["testapp.change_post", "testapp.delete_post"],
            any_perm=True,
        )
        self.assertIn(self.doc, list(any_objects))

        # A second converging chain supplies delete_post -> all-perms matches.
        chain_delete = create_proxy_chain("delete_post", self.doc, self.relief, grantor=self.duty_b)
        all_objects = get_objects_for_user(
            self.relief, ["testapp.change_post", "testapp.delete_post"]
        )
        self.assertIn(self.doc, list(all_objects))

        # Revoking the change chain breaks the all-of-two result again even
        # though the delete chain survives.
        revoke_proxy_chain(chain_change)
        all_objects = get_objects_for_user(
            self.relief, ["testapp.change_post", "testapp.delete_post"]
        )
        self.assertNotIn(self.doc, list(all_objects))
        self.assertIn(
            self.doc,
            list(
                get_objects_for_user(
                    self.relief,
                    ["testapp.change_post", "testapp.delete_post"],
                    any_perm=True,
                )
            ),
        )
        self.assertTrue(chain_delete.is_active)

    def test_chains_do_not_affect_other_objects(self):
        other = Post.objects.create(title="another-shift-log")
        create_proxy_chain("change_post", self.doc, self.relief, grantor=self.duty_a)
        self.assertTrue(ObjectPermissionChecker(self.relief).has_perm("change_post", self.doc))
        self.assertFalse(ObjectPermissionChecker(self.relief).has_perm("change_post", other))
        self.assertEqual(list(get_objects_for_user(self.relief, "testapp.change_post")), [self.doc])


class ProxyChainApiCompatibilityTests(TestCase):
    def test_model_aliases_point_to_same_model(self):
        from guardian.models import (
            Delegation,
            DelegationChain,
            DelegatedPermission,
            PermissionDelegation,
            ProxyGrant,
            ProxyDelegation,
        )

        for alias in (
            DelegationChain,
            PermissionDelegation,
            Delegation,
            ProxyGrant,
            DelegatedPermission,
            ProxyDelegation,
        ):
            self.assertIs(alias, ProxyChain)

    def test_proxy_facade_imports(self):
        from guardian.proxy import (
            ProxyChain as FacadeProxyChain,
            create_proxy_chain as facade_create,
            explain_permission as facade_explain,
            revoke_proxy_chain as facade_revoke,
        )

        self.assertIs(FacadeProxyChain, ProxyChain)
        self.assertIs(facade_create, create_proxy_chain)
        self.assertIs(facade_explain, explain_permission)
        self.assertIs(facade_revoke, revoke_proxy_chain)

    def test_constructor_alias_keywords_are_mapped(self):
        doc = Post.objects.create(title="alias-doc")
        ctype = ContentType.objects.get_for_model(Post)
        perm = Permission.objects.get(content_type=ctype, codename="change_post")
        agent = User.objects.create_user(username="alias-agent")
        granter = User.objects.create_user(username="alias-granter")
        expires = timezone.now() + timedelta(days=1)

        chain = ProxyChain.objects.create(
            permission=perm,
            content_type=ctype,
            object_pk=str(doc.pk),
            agent=agent,
            granter=granter,
            expires_at=expires,
        )
        self.assertEqual(chain.grantor, granter)
        self.assertEqual(chain.valid_until, expires)
        self.assertEqual(chain.granter, granter)
        self.assertEqual(chain.expires_at, expires)
        self.assertFalse(chain.revoked)

        chain.revoked = True
        chain.save()
        chain.refresh_from_db()
        self.assertTrue(chain.is_revoked)


class ProxyChainExtraCompatibilityTests(ProxyChainTestCase):
    def test_model_importable_from_delegation_module(self):
        import guardian.delegation as delegation_module

        self.assertIs(delegation_module.ProxyChain, ProxyChain)
        self.assertIs(delegation_module.DelegationChain, ProxyChain)

    def test_shortcuts_reexport_management_api(self):
        import guardian.shortcuts as shortcuts

        self.assertIs(shortcuts.create_proxy_chain, create_proxy_chain)
        self.assertIs(shortcuts.revoke_proxy_chain, revoke_proxy_chain)
        self.assertIs(shortcuts.ProxyChain, ProxyChain)

    def test_alias_lookups_are_remapped(self):
        chain_a, chain_b = self.make_converging_chains()
        chain_a.revoke()

        self.assertEqual(set(ProxyChain.objects.filter(revoked=True)), {chain_a})
        self.assertEqual(set(ProxyChain.objects.filter(is_revoked=True)), {chain_a})
        future_chains = ProxyChain.objects.filter(expires_at__gte=timezone.now())
        self.assertEqual(set(future_chains), {chain_a, chain_b})
        self.assertEqual(ProxyChain.objects.filter(user=self.relief).count(), 2)
        self.assertEqual(ProxyChain.objects.filter(granter=self.duty_a).count(), 1)

    def test_model_status_properties(self):
        chain, _ = self.make_converging_chains()
        self.assertTrue(chain.is_active)
        self.assertTrue(chain.is_valid)
        self.assertEqual(chain.reason_code, "active")
        self.assertEqual(chain.reason, "active")
        self.assertTrue(chain.get_status().valid)

        chain.revoke()
        chain.refresh_from_db()
        self.assertFalse(chain.is_active)
        self.assertEqual(chain.reason_code, "revoked")

    def test_checker_explain_accepts_perm_first_order(self):
        chain_a, chain_b = self.make_converging_chains()
        revoke_proxy_chain(chain_a)
        checker = ObjectPermissionChecker(self.relief)

        single = checker.explain("change_post", self.doc)
        self.assertTrue(single.allowed)
        self.assertEqual(single.active_chains[0].id, chain_b.pk)

        mapping = checker.explain(self.doc, ["change_post"])
        self.assertIn("change_post", mapping)
        self.assertTrue(mapping["change_post"].allowed)

    def test_explain_permission_accepts_perm_second_order(self):
        chain_a, chain_b = self.make_converging_chains()
        result = explain_permission(self.relief, "change_post", self.doc)
        self.assertTrue(result.allowed)
        self.assertEqual({c.id for c in result.chains}, {chain_a.pk, chain_b.pk})

    def test_explain_perm_shortcut_signature(self):
        from guardian.shortcuts import explain_perm as shortcut_explain_perm

        self.make_converging_chains()
        result = shortcut_explain_perm(self.relief, "change_post", self.doc)
        self.assertTrue(result.allowed)
