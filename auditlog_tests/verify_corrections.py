#!/usr/bin/env python
"""
End-to-end verifier for append-only Auditlog label corrections.

Run from the repository root with the project virtualenv:

    ./.venv/bin/python auditlog_tests/verify_corrections.py

It builds an isolated sqlite database under the worker temp directory and
reproduces the task story:

1. Ten objects share one correction batch; two items fail the object-identity
   / original-log-version scope check and are isolated in per-item
   transactions. The batch ends as PARTIAL (never approved-and-completed)
   with eight effective corrections.
2. Three local label corrections are submitted together; the third approval is
   written inside a nested transaction and then rolled back through a
   savepoint. The audit page keeps the original labels plus the two effective
   corrections; the rolled-back record shows only the original evidence and a
   pending-completion status.
3. The rolled-back correction is resubmitted in a fresh transaction and becomes
   effective; the batch then completes.

The script prints PASS/FAIL lines and exits with code 1 if any invariant fails.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(TESTS_DIR))

DB_PATH = Path(tempfile.gettempdir()) / "audit_correction_verify.sqlite3"
if DB_PATH.exists():
    DB_PATH.unlink()
os.environ["TEST_DB_BACKEND"] = "sqlite3"
os.environ["TEST_DB_NAME"] = str(DB_PATH)
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "test_settings")

import django  # noqa: E402

django.setup()

from django.conf import settings as django_settings  # noqa: E402

django_settings.ALLOWED_HOSTS = ["*"]

from django.contrib.auth import get_user_model  # noqa: E402
from django.core.management import call_command  # noqa: E402
from django.db import transaction  # noqa: E402
from django.template.loader import render_to_string  # noqa: E402
from django.test import Client  # noqa: E402
from django.urls import reverse  # noqa: E402
from test_app.models import SimpleIncludeModel  # noqa: E402

from auditlog import get_logentry_model  # noqa: E402
from auditlog.corrections import (  # noqa: E402
    CorrectionBatchStatus,
    CorrectionStatus,
    LogCorrection,
    approve_correction,
    create_batch,
    get_label_view,
    process_batch,
    resubmit_correction,
)

LogEntry = get_logentry_model()
User = get_user_model()

failures: list[str] = []
check_count = 0


def check(condition: bool, message: str) -> None:
    global check_count
    check_count += 1
    print(f"  [{'PASS' if condition else 'FAIL'}] {message}")
    if not condition:
        failures.append(message)


def step(title: str) -> None:
    print(f"\n=== {title} ===")


def make_label_record(
    index: int, initial: str | None = None, recorded: str | None = None
):
    initial = initial or f"初始标签{index}"
    recorded = recorded or f"错误标签{index}"
    obj = SimpleIncludeModel.objects.create(label=initial, text=f"seed {index}")
    obj.label = recorded
    obj.save()
    entry = obj.history.filter(action=LogEntry.Action.UPDATE).order_by("-pk").first()
    return obj, entry, initial, recorded


class RollbackDemo(Exception):
    pass


def main() -> int:
    call_command("migrate", verbosity=0, interactive=False, run_syncdb=True)
    reviewer = User.objects.create_superuser(
        username="verify_reviewer",
        email="verify@example.com",
        password="verify-pass",
    )
    client = Client()
    client.force_login(reviewer)

    # ------------------------------------------------------------------
    # Scenario 1: ten objects, one batch, partial failure isolation.
    # ------------------------------------------------------------------
    step("场景一：十个对象同一次更正，部分失败不得整体写成已批准并完成")
    ten_records = [make_label_record(i) for i in range(10)]
    ten_items = [
        {
            "original_log": entry,
            "corrected_label": f"批次更正标签{i}",
            "reason": f"十对象同批纠错原因 {i}：原标签与操作凭证不符",
        }
        for i, (_, entry, _, _) in enumerate(ten_records)
    ]
    batch = create_batch(ten_items, reviewer=reviewer, note="十个对象同一次更正验证")
    check(batch.total_count == 10, "批次包含 10 条更正记录（对象身份+原日志版本）")
    check(LogCorrection.objects.count() == 10, "数据库中追加了 10 条 LogCorrection")

    bad_pks = list(batch.corrections.order_by("pk").values_list("pk", flat=True))[-2:]
    LogCorrection.objects.filter(pk__in=bad_pks).update(object_pk="scope-mismatch")

    result = process_batch(batch, reviewer=reviewer)
    check(
        result.total == 10 and len(result.succeeded) == 8 and len(result.failed) == 2,
        "逐条保存点隔离：8 条批准生效，2 条失败保留待完成",
    )
    check(not result.all_succeeded, "BatchResult.all_succeeded 为 False")

    batch.refresh_from_db()
    check(
        batch.status == CorrectionBatchStatus.PARTIAL,
        f"批次聚合状态为 partial（实际 {batch.status}），不是 completed",
    )
    check(
        (batch.approved_count, batch.pending_count, batch.failed_count) == (8, 2, 2),
        "批次计数为 approved=8 / pending=2 / failed=2",
    )
    check(
        not batch.is_completed and batch.completed_at is None,
        "失败时批次不标记完成且不写 completed_at",
    )
    for pk in bad_pks:
        correction = LogCorrection.objects.get(pk=pk)
        view = get_label_view(correction.original_log)
        check(
            correction.status == CorrectionStatus.PENDING
            and "CorrectionScopeError" in correction.last_error,
            f"失败记录 #{pk} 仍为 pending 并记录作用域错误",
        )
        check(
            view["effective_corrections"] == []
            and view["current_label"] == correction.original_label,
            f"失败记录 #{pk} 的审计视图无生效更正，仍显示原标签",
        )

    # ------------------------------------------------------------------
    # Scenario 2: three local corrections, one nested rollback.
    # ------------------------------------------------------------------
    step("场景二：本地更正三条记录，其中一条在嵌套事务内回退")
    three_specs = [
        (
            "初始-A",
            "错误标签A",
            "更正标签A",
            "复核确认 A 类标签录入错误，依据更新日志凭证更正",
        ),
        (
            "初始-B",
            "错误标签B",
            "更正标签B",
            "复核确认 B 类标签录入错误，依据更新日志凭证更正",
        ),
        (
            "初始-C",
            "错误标签C",
            "更正标签C",
            "复核确认 C 类标签录入错误，事务内回退待重新提交",
        ),
    ]
    three = []
    for index, (initial, recorded, corrected, reason) in enumerate(three_specs):
        obj, entry, _, _ = make_label_record(
            100 + index, initial=initial, recorded=recorded
        )
        three.append(
            {
                "obj": obj,
                "entry": entry,
                "initial": initial,
                "original": recorded,
                "corrected": corrected,
                "reason": reason,
            }
        )

    with transaction.atomic():
        local_batch = create_batch(
            [
                {
                    "original_log": record["entry"],
                    "corrected_label": record["corrected"],
                    "reason": record["reason"],
                }
                for record in three
            ],
            reviewer=reviewer,
            note="本地三条纠错，第三条事务内回退",
        )
        corrections = list(local_batch.corrections.order_by("pk"))
        first, second, third = corrections

        approve_correction(first, reviewer=reviewer)
        approve_correction(second, reviewer=reviewer)

        status_inside = None
        try:
            with transaction.atomic():
                approve_correction(third, reviewer=reviewer)
                status_inside = LogCorrection.objects.get(pk=third.pk).status
                raise RollbackDemo("approval write followed by a simulated failure")
        except RollbackDemo:
            pass

        check(
            status_inside == CorrectionStatus.APPROVED,
            "回退前嵌套事务内第三条已写入 approved（证明写入确实发生）",
        )
        third.refresh_from_db()
        check(
            third.status == CorrectionStatus.PENDING and third.approved_at is None,
            "保存点回滚后第三条恢复为 pending，approved_at 为空",
        )
        third.last_error = "nested savepoint rolled back the approval"
        third.save(update_fields=["last_error", "updated_at"])
        local_batch.recount()

    local_batch.refresh_from_db()
    check(
        local_batch.status == CorrectionBatchStatus.PARTIAL
        and (local_batch.approved_count, local_batch.pending_count) == (2, 1),
        "外层事务提交后批次为 partial：两条生效、一条待完成",
    )
    check(
        LogCorrection.objects.filter(status=CorrectionStatus.APPROVED).count() >= 10,
        "前一场景的 8 条与本场景的 2 条生效更正均已持久化",
    )

    for index in (0, 1):
        view = get_label_view(three[index]["entry"])
        check(
            view["original_label"] == three[index]["original"]
            and len(view["effective_corrections"]) == 1
            and view["current_label"] == three[index]["corrected"]
            and view["effective_corrections"][0].reason == three[index]["reason"],
            f"审计页保留原标签 {three[index]['original']} 与生效更正 "
            f"{three[index]['corrected']}（含改动原因）",
        )

    rolled_view = get_label_view(three[2]["entry"])
    check(
        rolled_view["original_label"] == "错误标签C"
        and rolled_view["effective_corrections"] == []
        and len(rolled_view["pending_corrections"]) == 1
        and rolled_view["current_label"] == "错误标签C",
        "回退那条只见原证据（错误标签C）与待完成状态，无生效更正",
    )

    html_two = render_to_string(
        "auditlog/entry_detail.html", {"entry": three[0]["entry"]}
    )
    check(
        "错误标签A" in html_two
        and "更正标签A" in html_two
        and "audit-correction-approved" in html_two
        and three[0]["reason"] in html_two,
        "审计历史模板同时渲染原标签、生效更正与原因",
    )
    html_rolled = render_to_string(
        "auditlog/entry_detail.html", {"entry": three[2]["entry"]}
    )
    check(
        "错误标签C" in html_rolled
        and "Pending completion" in html_rolled
        and "audit-badge-pending" in html_rolled
        and "audit-correction-approved" not in html_rolled,
        "回退记录的审计模板只显示原证据与 pending 徽标",
    )

    admin_resp_two = client.get(
        reverse("admin:auditlog_logentry_change", args=[three[0]["entry"].pk])
    )
    admin_resp_rolled = client.get(
        reverse("admin:auditlog_logentry_change", args=[three[2]["entry"].pk])
    )
    check(admin_resp_two.status_code == 200, "LogEntry 审计管理页（生效条目）返回 200")
    check(
        "更正标签A" in admin_resp_two.content.decode("utf-8")
        and "Approved and effective" in admin_resp_two.content.decode("utf-8"),
        "管理页展示生效更正标签与 Approved and effective 状态",
    )
    check(
        admin_resp_rolled.status_code == 200, "LogEntry 审计管理页（回退条目）返回 200"
    )
    check(
        "错误标签C" in admin_resp_rolled.content.decode("utf-8")
        and "Pending completion" in admin_resp_rolled.content.decode("utf-8")
        and three[2]["reason"] in admin_resp_rolled.content.decode("utf-8"),
        "管理页回退条目显示原证据、Pending completion 与改动原因",
    )
    check(
        client.get(reverse("admin:auditlog_logcorrection_changelist")).status_code
        == 200
        and client.get(reverse("admin:auditlog_correctionbatch_changelist")).status_code
        == 200,
        "更正记录与批次管理列表页均可访问",
    )

    # ------------------------------------------------------------------
    # Scenario 3: resubmit the rolled-back item in a fresh transaction.
    # ------------------------------------------------------------------
    step("场景三：回退记录在新事务中重新提交并生效")
    third_refreshed = LogCorrection.objects.get(pk=third.pk)
    resubmit_correction(
        third_refreshed,
        corrected_label="更正标签C-重新提交",
        reviewer=reviewer,
    )
    third_refreshed.refresh_from_db()
    local_batch.refresh_from_db()
    local_batch.recount()
    local_batch.refresh_from_db()
    final_view = get_label_view(three[2]["entry"])
    check(
        third_refreshed.status == CorrectionStatus.APPROVED
        and third_refreshed.approved_at is not None,
        "重新提交后第三条更正为 approved 并记录批准时间",
    )
    check(
        local_batch.status == CorrectionBatchStatus.COMPLETED
        and local_batch.approved_count == 3,
        "三条全部生效后本地批次聚合为 completed",
    )
    check(
        final_view["current_label"] == "更正标签C-重新提交"
        and len(final_view["effective_corrections"]) == 1,
        "审计查询现在返回第三条的生效更正（原证据仍保留）",
    )
    html_final = render_to_string(
        "auditlog/entry_detail.html", {"entry": three[2]["entry"]}
    )
    check("audit-correction-approved" in html_final, "审计模板在重新提交后显示生效徽标")

    print(f"\n数据库文件（可复查）: {DB_PATH}")
    print(f"\n共执行 {check_count} 项断言，失败 {len(failures)} 项。")
    if failures:
        print("\nFAILED CHECKS:")
        for message in failures:
            print(f"  - {message}")
        return 1
    print("\nALL VERIFICATION CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
