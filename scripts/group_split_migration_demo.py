#!/usr/bin/env python
"""Run the dual-group split migration scenario against a local SQLite database.

The script creates two ``Post`` objects and exactly one direct user grant, then
replays old-group grants, previews source-level decisions, applies and rolls
back the migration, re-applies it, and finally withdraws the old-group source.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "guardian.testapp.testsettings")


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def format_source(source) -> str:
    return f"{source.kind}:{source.source_id}({source.name or 'unnamed'})"


def print_preview_rows(preview) -> None:
    for row in preview.rows:
        source = format_source(row.source) if row.source else "<missing-source>"
        targets = ", ".join(format_source(target) for target in row.target_sources) or "-"
        actions = ", ".join(action.kind for action in row.actions) or "none"
        print(
            f"  {row.status:<26} {row.object_ref.key:<24} {row.permission:<18} "
            f"source={source:<28} targets={targets:<28} actions={actions}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--db-path",
        default=str(Path(tempfile.gettempdir()) / "group_split_migration_demo.sqlite3"),
        help="SQLite database path (default: %(default)s)",
    )
    args = parser.parse_args()

    db_path = Path(args.db_path).expanduser().resolve()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        Path(str(db_path) + suffix).unlink(missing_ok=True)

    import django

    django.setup()

    from django.conf import settings

    settings.DATABASES["default"]["ENGINE"] = "django.db.backends.sqlite3"
    settings.DATABASES["default"]["NAME"] = str(db_path)

    from django.core.management import call_command
    from django.db import connections

    connections.close_all()
    call_command("migrate", interactive=False, verbosity=0)

    from django.contrib.auth import get_user_model
    from django.contrib.auth.models import Group

    from guardian.group_migration import (
        GroupSplitMigrator,
        GroupSplitPlan,
        find_dependency_cycles,
    )
    from guardian.models import GroupObjectPermission, UserObjectPermission
    from guardian.shortcuts import assign_perm, get_perms
    from guardian.testapp.models import Post

    user_model = get_user_model()
    alice = user_model.objects.create_user(username="alice", password="demo-pass")
    bob = user_model.objects.create_user(username="bob", password="demo-pass")
    carol = user_model.objects.create_user(username="carol", password="demo-pass")

    old_group = Group.objects.create(name="dept-old")
    team_alpha = Group.objects.create(name="team-alpha")
    team_beta = Group.objects.create(name="team-beta")
    alice.groups.add(old_group, team_alpha)
    bob.groups.add(old_group, team_beta)
    carol.groups.add(old_group)

    alpha = Post.objects.create(title="季度报告 A")
    beta = Post.objects.create(title="客户数据 B")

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
        name="department-split-demo",
    )
    migrator = GroupSplitMigrator(plan)

    print("=" * 96)
    print("Guardian 双组迁移演示")
    print(f"SQLite 数据库: {db_path}")
    print(f"对象: {alpha!r} (pk={alpha.pk}), {beta!r} (pk={beta.pk})")
    print(f"唯一直授: {UserObjectPermission.objects.count()} 条")
    print("=" * 96)

    preview = migrator.preview()
    print("\n[1] 迁移前差异预览（按对象 + 授权来源）")
    print(f"摘要: {json.dumps(preview.summary(), ensure_ascii=False)}")
    print_preview_rows(preview)

    cyclic_edges = {
        old_group.pk: {team_alpha.pk},
        team_alpha.pk: {old_group.pk},
    }
    cycles = find_dependency_cycles(cyclic_edges)
    print(f"\n[2] 循环成员依赖检测: {cycles or '未发现循环'}")
    expect(bool(cycles), "演示需要检测到构造出的循环依赖")

    applied = migrator.apply()
    print(
        "\n[3] 执行计划: "
        f"attempts={applied.attempts}, journal_entries={len(applied.journal.entries)}, "
        f"recomputed={applied.recomputed}"
    )

    rollback = migrator.rollback(applied.journal)
    print(
        "[4] 回滚补偿: "
        f"deleted_new_grants={len(rollback.removed_created_grant_ids)}, "
        f"restored_old_grants={len(rollback.restored_records)}"
    )
    expect(GroupObjectPermission.objects.filter(group=old_group).count() == 5, "回滚后应恢复 5 条旧组授权")
    expect(
        not GroupObjectPermission.objects.filter(group=team_alpha).exists(),
        "回滚后应删除新建的 alpha 组授权",
    )

    reapplied = migrator.apply()
    expect(len(reapplied.journal.created_grant_ids) == 3, "重新迁移应创建 3 条续接授权")
    expect(len(reapplied.journal.deleted_records) == 1, "重新迁移应取消 1 条旧组授权")

    print("\n[5] 拆组后、撤回旧组来源前，Alice 对 Alpha 的授权来源")
    for detail in migrator.explain(alice, alpha):
        print(f"  {detail.permission:<14} grant_id={detail.grant_id:<3} source={format_source(detail.source)}")

    retired = migrator.retire_old_sources()
    print(
        f"\n[6] 撤回旧组来源: deleted_old_rows={len(retired.journal.deleted_records)}, recomputed={retired.recomputed}"
    )
    expect(not GroupObjectPermission.objects.filter(group=old_group).exists(), "旧组来源应全部撤回")

    final_preview = migrator.preview()
    print(f"\n[7] 撤回后预览摘要: {json.dumps(final_preview.summary(), ensure_ascii=False)}")

    checks = [
        (alice, alpha, "change_post", True, "Alice 的直授仍可解释且有效"),
        (alice, alpha, "view_post", True, "Alice 通过 team-alpha 续接 view"),
        (bob, beta, "view_post", True, "Bob 通过 team-beta 续接 view"),
        (bob, beta, "change_post", False, "Bob 的未迁移旧组 change 已随旧组撤回消失"),
        (bob, beta, "delete_post", False, "Bob 的已取消 delete 不应恢复"),
        (carol, beta, "delete_post", False, "Carol 的旧组 delete 已取消"),
        (carol, beta, "change_post", False, "Carol 的旧组 change 已随撤回消失"),
    ]
    print("\n[8] Guardian 实际权限复核")
    for user, obj, permission, expected, label in checks:
        actual = user.has_perm(permission, obj)
        print(f"  {user.username:<6} {permission:<14} {obj.title:<16} has_perm={actual!s:<5} - {label}")
        expect(actual is expected, f"{label}: expected {expected}, got {actual}")

    direct_sources = {
        detail.source.key for detail in migrator.explain(alice, alpha) if detail.permission == "change_post"
    }
    expect(("direct_user", alice.pk) in direct_sources, "Alice 的直授来源必须仍可解释")
    expect(("group", old_group.pk) not in direct_sources, "Alice 的 change 不应再来自旧组")
    expect(UserObjectPermission.objects.count() == 1, "全库应仍只有一条直授")
    expect(get_perms(old_group, alpha) == [], "旧组对 Alpha 应无对象权限")
    expect(get_perms(old_group, beta) == [], "旧组对 Beta 应无对象权限")

    print("\n[OK] 两个对象、一条直授；直授保留可解释，旧组来源撤回后实际访问消失。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
