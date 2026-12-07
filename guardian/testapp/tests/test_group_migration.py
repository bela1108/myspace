import json
from types import SimpleNamespace

import pytest

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group

from guardian.group_migration import (
    CONTINUED,
    CANCELED,
    DIRECT_PRESERVED,
    PENDING,
    CircularGroupDependencyError,
    GroupSplitMigrator,
    GroupSplitPlan,
    build_preview,
    find_dependency_cycles,
    member_user_ids,
)
from guardian.models import GroupObjectPermission, UserObjectPermission
from guardian.shortcuts import assign_perm, get_perms
from guardian.testapp.models import Post

pytestmark = pytest.mark.django_db


@pytest.fixture
def scenario(db):
    user_model = get_user_model()
    alice = user_model.objects.create_user(username="alice", password="test-pass")
    bob = user_model.objects.create_user(username="bob", password="test-pass")
    carol = user_model.objects.create_user(username="carol", password="test-pass")

    old_group = Group.objects.create(name="dept-old")
    team_alpha = Group.objects.create(name="team-alpha")
    team_beta = Group.objects.create(name="team-beta")

    alice.groups.add(old_group, team_alpha)
    bob.groups.add(old_group, team_beta)
    carol.groups.add(old_group)

    alpha = Post.objects.create(title="Alpha resource")
    beta = Post.objects.create(title="Beta resource")

    assign_perm("change_post", alice, alpha)

    assign_perm("change_post", old_group, alpha)
    assign_perm("view_post", old_group, alpha)
    assign_perm("view_post", old_group, beta)
    assign_perm("delete_post", old_group, beta)
    assign_perm("change_post", old_group, beta)

    plan = GroupSplitPlan(
        old_group,
        [team_alpha, team_beta],
        {
            (alpha, "change_post"): team_alpha,
            (alpha, "view_post"): team_alpha,
            (beta, "view_post"): team_beta,
            (beta, "delete_post"): None,
        },
        name="department-split",
    )

    return SimpleNamespace(
        user_model=user_model,
        alice=alice,
        bob=bob,
        carol=carol,
        old_group=old_group,
        team_alpha=team_alpha,
        team_beta=team_beta,
        alpha=alpha,
        beta=beta,
        plan=plan,
    )


def row_index(preview):
    return {
        (
            row.object_ref.object_pk,
            row.permission,
            row.status,
            row.source.source_id if row.source else None,
        ): row
        for row in preview.rows
    }


def test_preview_groups_reconciliation_by_object_and_source(scenario):
    preview = build_preview(scenario.plan)
    rows = row_index(preview)

    assert UserObjectPermission.objects.count() == 1
    assert preview.summary()[DIRECT_PRESERVED] == 1
    assert preview.summary()[CONTINUED] == 3
    assert preview.summary()[CANCELED] == 1
    assert preview.summary()[PENDING] == 1

    direct_row = rows[(str(scenario.alpha.pk), "change_post", DIRECT_PRESERVED, scenario.alice.pk)]
    assert direct_row.source.kind == "direct_user"
    assert direct_row.actions == []

    continued_change_alpha = rows[(str(scenario.alpha.pk), "change_post", CONTINUED, scenario.old_group.pk)]
    assert len(continued_change_alpha.actions) == 1
    assert continued_change_alpha.actions[0].kind == "create_group_grant"
    assert continued_change_alpha.actions[0].group_id == scenario.team_alpha.pk

    continued_view_beta = rows[(str(scenario.beta.pk), "view_post", CONTINUED, scenario.old_group.pk)]
    assert continued_view_beta.actions[0].group_id == scenario.team_beta.pk

    canceled_delete_beta = rows[(str(scenario.beta.pk), "delete_post", CANCELED, scenario.old_group.pk)]
    assert canceled_delete_beta.actions[0].kind == "delete_group_grant"
    assert canceled_delete_beta.actions[0].grant_id is not None

    pending_change_beta = rows[(str(scenario.beta.pk), "change_post", PENDING, scenario.old_group.pk)]
    assert pending_change_beta.actions == []

    assert set(preview.by_object()) == {
        f"testapp.post:{scenario.alpha.pk}",
        f"testapp.post:{scenario.beta.pk}",
    }
    serialized = json.dumps(preview.to_dict(), ensure_ascii=False)
    assert "department-split" in serialized
    assert preview.fingerprint


def test_direct_grant_survives_old_group_withdrawal_and_old_source_access_disappears(scenario):
    migrator = GroupSplitMigrator(scenario.plan)
    preview = migrator.preview()

    alice_change_sources = [
        detail for detail in migrator.explain(scenario.alice, scenario.alpha) if detail.permission == "change_post"
    ]
    assert any(detail.source.kind == "direct_user" for detail in alice_change_sources)
    assert any(detail.source.source_id == scenario.old_group.pk for detail in alice_change_sources)

    applied = migrator.apply(preview=preview)
    assert applied.recomputed is False
    assert applied.attempts == 1

    assert GroupObjectPermission.objects.filter(
        group=scenario.team_alpha,
        object_pk=str(scenario.alpha.pk),
        permission__codename="change_post",
    ).exists()
    assert GroupObjectPermission.objects.filter(
        group=scenario.team_beta,
        object_pk=str(scenario.beta.pk),
        permission__codename="view_post",
    ).exists()
    assert not GroupObjectPermission.objects.filter(
        group=scenario.old_group,
        object_pk=str(scenario.beta.pk),
        permission__codename="delete_post",
    ).exists()

    fresh_preview = migrator.preview()
    idempotent = migrator.apply(preview=fresh_preview)
    assert idempotent.journal.entries == []

    retired = migrator.retire_old_sources()
    assert retired.recomputed is False
    assert not GroupObjectPermission.objects.filter(group=scenario.old_group).exists()

    assert UserObjectPermission.objects.count() == 1
    direct_grant = UserObjectPermission.objects.get()
    assert direct_grant.user_id == scenario.alice.pk
    assert direct_grant.permission.codename == "change_post"
    assert direct_grant.object_pk == str(scenario.alpha.pk)

    assert scenario.alice.has_perm("change_post", scenario.alpha) is True
    assert scenario.alice.has_perm("view_post", scenario.alpha) is True
    assert scenario.bob.has_perm("view_post", scenario.beta) is True
    assert scenario.bob.has_perm("change_post", scenario.beta) is False
    assert scenario.bob.has_perm("delete_post", scenario.beta) is False
    assert scenario.carol.has_perm("delete_post", scenario.beta) is False
    assert scenario.carol.has_perm("change_post", scenario.beta) is False

    assert get_perms(scenario.old_group, scenario.alpha) == []
    assert get_perms(scenario.old_group, scenario.beta) == []

    final_alice_change_sources = {
        detail.source.key
        for detail in migrator.explain(scenario.alice, scenario.alpha)
        if detail.permission == "change_post"
    }
    assert ("direct_user", scenario.alice.pk) in final_alice_change_sources
    assert ("group", scenario.team_alpha.pk) in final_alice_change_sources
    assert ("group", scenario.old_group.pk) not in final_alice_change_sources

    bob_beta_view_sources = {
        detail.source.key
        for detail in migrator.explain(scenario.bob, scenario.beta)
        if detail.permission == "view_post"
    }
    assert bob_beta_view_sources == {("group", scenario.team_beta.pk)}


def test_rollback_compensates_journal_and_recomputes_preview(scenario):
    migrator = GroupSplitMigrator(scenario.plan)
    result = migrator.apply()

    assert len(result.journal.created_grant_ids) == 3
    assert len(result.journal.deleted_records) == 1

    externally_removed_grant_id = result.journal.created_grant_ids[0]
    GroupObjectPermission.objects.filter(pk=externally_removed_grant_id).delete()

    rollback = migrator.rollback(result.journal)

    assert externally_removed_grant_id not in rollback.removed_created_grant_ids
    assert len(rollback.removed_created_grant_ids) == 2
    assert len(rollback.restored_records) == 1
    assert rollback.preview is not None
    assert len(rollback.preview.canceled_rows) == 1

    assert GroupObjectPermission.objects.filter(
        group=scenario.old_group,
        object_pk=str(scenario.beta.pk),
        permission__codename="delete_post",
    ).exists()
    assert not GroupObjectPermission.objects.filter(
        group=scenario.team_alpha,
        object_pk=str(scenario.alpha.pk),
        permission__codename="change_post",
    ).exists()
    assert not GroupObjectPermission.objects.filter(
        group=scenario.team_beta,
        object_pk=str(scenario.beta.pk),
        permission__codename="view_post",
    ).exists()
    assert GroupObjectPermission.objects.filter(group=scenario.old_group).count() == 5

    assert scenario.carol.has_perm("delete_post", scenario.beta) is True
    assert scenario.alice.has_perm("change_post", scenario.alpha) is True
    assert UserObjectPermission.objects.count() == 1


def test_circular_member_dependency_blocks_apply_then_recomputes_after_fix(scenario):
    cyclic_edges = {
        scenario.old_group.pk: {scenario.team_alpha.pk},
        scenario.team_alpha.pk: {scenario.old_group.pk},
    }
    assert find_dependency_cycles(cyclic_edges)

    cyclic_plan = GroupSplitPlan(
        scenario.old_group,
        [scenario.team_alpha, scenario.team_beta],
        {
            (scenario.alpha, "change_post"): scenario.team_alpha,
            (scenario.beta, "view_post"): scenario.team_beta,
        },
        dependency_edges=cyclic_edges,
        name="cyclic-split",
    )
    cyclic_preview = build_preview(cyclic_plan)
    assert cyclic_preview.cycles
    assert any("Circular group dependency" in warning for warning in cyclic_preview.warnings)

    dave = scenario.user_model.objects.create_user(username="dave", password="test-pass")
    dave.groups.add(scenario.team_alpha)
    assert scenario.team_alpha.pk in member_user_ids(scenario.old_group, cyclic_edges)
    assert dave.pk in member_user_ids(scenario.old_group, cyclic_edges)

    with pytest.raises(CircularGroupDependencyError):
        GroupSplitMigrator(cyclic_plan).apply()

    fixed_edges = {scenario.old_group.pk: {scenario.team_alpha.pk, scenario.team_beta.pk}}
    fixed_plan = GroupSplitPlan(
        scenario.old_group,
        [scenario.team_alpha, scenario.team_beta],
        {
            (scenario.alpha, "change_post"): scenario.team_alpha,
            (scenario.beta, "view_post"): scenario.team_beta,
        },
        dependency_edges=fixed_edges,
        name="fixed-split",
    )
    fixed_preview = build_preview(fixed_plan)
    assert fixed_preview.cycles == ()
    assert dave.pk in member_user_ids(scenario.old_group, fixed_edges)

    result = GroupSplitMigrator(fixed_plan).apply()
    assert result.recomputed is False
    assert GroupObjectPermission.objects.filter(
        group=scenario.team_alpha,
        object_pk=str(scenario.alpha.pk),
        permission__codename="change_post",
    ).exists()


def test_concurrent_grant_after_preview_is_recomputed_instead_of_stale_apply(scenario):
    migrator = GroupSplitMigrator(scenario.plan)
    stale_preview = migrator.preview()

    assign_perm("add_post", scenario.old_group, scenario.alpha)

    result = migrator.apply(preview=stale_preview)
    assert result.recomputed is True
    assert result.attempts == 2
    assert result.preview.fingerprint != stale_preview.fingerprint
    assert any(
        row.status == PENDING and row.permission == "add_post" and row.source.source_id == scenario.old_group.pk
        for row in result.preview.rows
    )

    assert GroupObjectPermission.objects.filter(
        group=scenario.old_group,
        object_pk=str(scenario.alpha.pk),
        permission__codename="add_post",
    ).exists()
    assert GroupObjectPermission.objects.filter(
        group=scenario.team_alpha,
        object_pk=str(scenario.alpha.pk),
        permission__codename="change_post",
    ).exists()
    assert not GroupObjectPermission.objects.filter(
        group=scenario.old_group,
        object_pk=str(scenario.beta.pk),
        permission__codename="delete_post",
    ).exists()
