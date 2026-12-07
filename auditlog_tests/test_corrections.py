"""
Tests for append-only Auditlog label corrections.

These tests encode the task invariants:

* correction records retain the original operation evidence and the reason;
* scope is bound by object identity plus the original log version;
* a ten-object batch with a partial failure is never written as completed;
* a local three-record round rolls one item back inside a nested transaction,
  leaving two effective corrections and one pending item on the audit page;
* the rolled-back correction can be resubmitted and becomes effective;
* the admin audit page and the batch approval action work.
"""

from django.contrib.auth import get_user_model
from django.db import transaction
from django.template.loader import render_to_string
from django.test import TestCase, TransactionTestCase
from django.urls import reverse
from test_app.models import SimpleIncludeModel

from auditlog import get_logentry_model
from auditlog.corrections import (
    CorrectionBatchStatus,
    CorrectionScopeError,
    CorrectionStatus,
    CorrectionValidationError,
    LogCorrection,
    approve_correction,
    create_batch,
    create_correction,
    get_label_view,
    process_batch,
    resubmit_correction,
    submit_batch,
)

LogEntry = get_logentry_model()
User = get_user_model()
LOGENTRY_CHANGE_URL_NAME = (
    f"admin:{LogEntry._meta.app_label}_{LogEntry._meta.model_name}_change"
)


def create_label_record(*, initial="初始标签", recorded="审计标签"):
    """Create a tracked object and return (object, label UPDATE LogEntry)."""
    obj = SimpleIncludeModel.objects.create(label=initial, text="seed text")
    obj.label = recorded
    obj.save()
    entry = obj.history.filter(action=LogEntry.Action.UPDATE).order_by("-pk").first()
    return obj, entry


def build_three_records():
    specs = [
        ("初始-A", "错误标签A", "更正标签A"),
        ("初始-B", "错误标签B", "更正标签B"),
        ("初始-C", "错误标签C", "更正标签C"),
    ]
    records = []
    for initial, recorded, corrected in specs:
        obj, entry = create_label_record(initial=initial, recorded=recorded)
        records.append(
            {
                "obj": obj,
                "entry": entry,
                "initial": initial,
                "original": recorded,
                "corrected": corrected,
                "reason": f"复核发现 {recorded} 与原始操作凭证不符，应更正为 {corrected}",
            }
        )
    return records


class _RollbackDemo(Exception):
    """Raised inside a nested transaction to force a savepoint rollback."""


class CorrectionRecordScopeTest(TestCase):
    def setUp(self):
        self.reviewer = User.objects.create_user(
            username="reviewer", email="reviewer@example.com"
        )
        self.obj = SimpleIncludeModel.objects.create(
            label="初始标签", text="scope test"
        )
        self.obj.label = "版本二标签"
        self.obj.save()
        self.entry_v2 = (
            self.obj.history.filter(action=LogEntry.Action.UPDATE)
            .order_by("pk")
            .first()
        )
        self.obj.label = "版本三标签"
        self.obj.save()
        self.entry_v3 = (
            self.obj.history.filter(action=LogEntry.Action.UPDATE)
            .order_by("-pk")
            .first()
        )

    def test_record_snapshots_evidence_and_reason(self):
        correction = create_correction(
            original_log=self.entry_v2,
            corrected_label="纠错标签二",
            reason="复核确认标签录入错误，原因必须留存",
        )
        self.assertEqual(correction.status, CorrectionStatus.PENDING)
        self.assertEqual(correction.original_label, "版本二标签")
        self.assertEqual(
            correction.original_changes["label"], ["初始标签", "版本二标签"]
        )
        self.assertEqual(correction.content_type_id, self.entry_v2.content_type_id)
        self.assertEqual(correction.object_pk, self.entry_v2.object_pk)
        self.assertEqual(correction.object_id, self.entry_v2.object_id)
        self.assertEqual(correction.original_log_id, self.entry_v2.pk)
        self.assertEqual(
            correction.scope_key,
            (correction.content_type_id, correction.object_pk, self.entry_v2.pk),
        )

    def test_scope_is_bound_to_object_identity_and_log_version(self):
        correction_v2 = create_correction(
            original_log=self.entry_v2, corrected_label="C2", reason="reason v2"
        )
        correction_v3 = create_correction(
            original_log=self.entry_v3, corrected_label="C3", reason="reason v3"
        )

        view_v2 = get_label_view(self.entry_v2)
        view_v3 = get_label_view(self.entry_v3)

        self.assertEqual(
            [item.pk for item in view_v2["corrections"]], [correction_v2.pk]
        )
        self.assertEqual(
            [item.pk for item in view_v3["corrections"]], [correction_v3.pk]
        )
        self.assertEqual(view_v2["original_label"], "版本二标签")
        self.assertEqual(view_v3["original_label"], "版本三标签")

    def test_identity_mismatch_and_missing_version_rejected(self):
        with self.assertRaises(CorrectionScopeError):
            create_correction(
                original_log=self.entry_v2,
                corrected_label="X",
                reason="r",
                object_pk="99999999",
            )
        with self.assertRaises(CorrectionScopeError):
            create_correction(original_log_pk=99999999, corrected_label="X", reason="r")

    def test_reason_and_corrected_label_are_required(self):
        with self.assertRaises(CorrectionValidationError):
            create_correction(
                original_log=self.entry_v2, corrected_label="X", reason="   "
            )
        with self.assertRaises(CorrectionValidationError):
            create_correction(
                original_log=self.entry_v2, corrected_label="   ", reason="r"
            )

    def test_original_log_evidence_is_never_modified(self):
        before = LogEntry.objects.get(pk=self.entry_v2.pk)
        changes_before = before.changes
        timestamp_before = before.timestamp
        correction = create_correction(
            original_log=self.entry_v2, corrected_label="X", reason="r"
        )
        approve_correction(correction, reviewer=self.reviewer)

        after = LogEntry.objects.get(pk=self.entry_v2.pk)
        self.assertEqual(after.changes, changes_before)
        self.assertEqual(after.timestamp, timestamp_before)


class BatchPartialFailureTest(TestCase):
    def setUp(self):
        self.reviewer = User.objects.create_user(
            username="batch_reviewer", email="batch@example.com", is_staff=True
        )
        self.records = [
            create_label_record(initial=f"初始{i}", recorded=f"错误标签{i}")
            for i in range(10)
        ]
        self.entries = [entry for _, entry in self.records]
        self.items = [
            {
                "original_log": entry,
                "corrected_label": f"更正标签{i}",
                "reason": f"十对象同批纠错原因 {i}",
            }
            for i, (_, entry) in enumerate(self.records)
        ]

    def test_ten_objects_partial_failure_is_never_completed(self):
        batch = create_batch(
            self.items, reviewer=self.reviewer, note="十个对象同一次更正"
        )
        self.assertEqual(batch.total_count, 10)
        self.assertEqual(LogCorrection.objects.count(), 10)
        self.assertEqual(batch.status, CorrectionBatchStatus.PENDING)
        self.assertEqual(batch.approved_count, 0)

        failed_pks = list(
            batch.corrections.order_by("pk").values_list("pk", flat=True)
        )[-2:]
        LogCorrection.objects.filter(pk__in=failed_pks).update(
            object_pk="identity-mismatch"
        )

        result = process_batch(batch, reviewer=self.reviewer)

        self.assertEqual(result.total, 10)
        self.assertEqual(len(result.succeeded), 8)
        self.assertEqual(len(result.failed), 2)
        self.assertFalse(result.all_succeeded)
        self.assertEqual(
            [result_item.ok for result_item in result.results].count(True), 8
        )

        batch.refresh_from_db()
        self.assertEqual(batch.status, CorrectionBatchStatus.PARTIAL)
        self.assertEqual(batch.approved_count, 8)
        self.assertEqual(batch.pending_count, 2)
        self.assertEqual(batch.failed_count, 2)
        self.assertFalse(batch.is_completed)
        self.assertIsNone(batch.completed_at)

        failed_corrections = LogCorrection.objects.filter(pk__in=failed_pks)
        self.assertEqual(
            set(failed_corrections.values_list("status", flat=True)),
            {CorrectionStatus.PENDING},
        )
        self.assertTrue(all(correction.last_error for correction in failed_corrections))
        self.assertTrue(
            all(
                "CorrectionScopeError" in correction.last_error
                for correction in failed_corrections
            )
        )

        approved = LogCorrection.objects.filter(status=CorrectionStatus.APPROVED)
        self.assertEqual(approved.count(), 8)
        self.assertTrue(
            all(correction.reviewer_id == self.reviewer.pk for correction in approved)
        )

        for pk in failed_pks:
            correction = LogCorrection.objects.get(pk=pk)
            view = get_label_view(correction.original_log)
            self.assertEqual(view["effective_corrections"], [])
            self.assertEqual(view["current_label"], correction.original_label)

        persisted_batch = type(batch).objects.get(pk=batch.pk)
        self.assertNotEqual(persisted_batch.status, CorrectionBatchStatus.COMPLETED)

    def test_submit_batch_all_success_marks_completed(self):
        result = submit_batch(self.items, reviewer=self.reviewer)
        self.assertTrue(result.all_succeeded)
        self.assertEqual(result.batch.status, CorrectionBatchStatus.COMPLETED)
        self.assertEqual(result.batch.approved_count, 10)
        self.assertEqual(result.batch.pending_count, 0)
        self.assertIsNotNone(result.batch.completed_at)
        self.assertEqual(
            LogCorrection.objects.filter(status=CorrectionStatus.APPROVED).count(), 10
        )


class NestedRollbackAndResubmitTest(TransactionTestCase):
    """Real commit/savepoint semantics for the three-record local scenario."""

    def setUp(self):
        self.reviewer = User.objects.create_superuser(
            username="auditor", email="auditor@example.com", password="pass"
        )
        self.records = build_three_records()
        self.entries = [record["entry"] for record in self.records]

    def test_three_records_one_rolls_back_then_resubmits(self):
        with transaction.atomic():
            batch = create_batch(
                [
                    {
                        "original_log": record["entry"],
                        "corrected_label": record["corrected"],
                        "reason": record["reason"],
                    }
                    for record in self.records
                ],
                reviewer=self.reviewer,
                note="本地三条纠错，第三条在嵌套事务内回退",
            )
            corrections = list(batch.corrections.order_by("pk"))
            first, second, third = corrections

            approve_correction(first, reviewer=self.reviewer)
            approve_correction(second, reviewer=self.reviewer)

            status_inside_savepoint = None
            with self.assertRaises(_RollbackDemo):
                with transaction.atomic():
                    approve_correction(third, reviewer=self.reviewer)
                    status_inside_savepoint = LogCorrection.objects.get(
                        pk=third.pk
                    ).status
                    self.assertEqual(status_inside_savepoint, CorrectionStatus.APPROVED)
                    raise _RollbackDemo("failure detected after approval write")

            third.refresh_from_db()
            self.assertEqual(third.status, CorrectionStatus.PENDING)
            self.assertIsNone(third.approved_at)
            third.last_error = "nested savepoint rolled back the approval"
            third.save(update_fields=["last_error", "updated_at"])
            batch.recount()

        # The outer transaction committed: two effective corrections, one pending.
        batch.refresh_from_db()
        self.assertEqual(batch.status, CorrectionBatchStatus.PARTIAL)
        self.assertEqual(batch.total_count, 3)
        self.assertEqual(batch.approved_count, 2)
        self.assertEqual(batch.pending_count, 1)
        self.assertFalse(batch.is_completed)

        first.refresh_from_db()
        second.refresh_from_db()
        third.refresh_from_db()
        self.assertEqual(first.status, CorrectionStatus.APPROVED)
        self.assertEqual(second.status, CorrectionStatus.APPROVED)
        self.assertEqual(third.status, CorrectionStatus.PENDING)
        self.assertEqual(
            LogCorrection.objects.filter(status=CorrectionStatus.APPROVED).count(), 2
        )

        # Original operation evidence for all three versions is intact.
        for record in self.records:
            fresh_entry = LogEntry.objects.get(pk=record["entry"].pk)
            self.assertEqual(
                fresh_entry.changes["label"],
                [record["initial"], record["original"]],
            )

        # Audit query view: the first two keep original + one effective correction.
        for index in (0, 1):
            view = get_label_view(self.entries[index])
            self.assertEqual(view["original_label"], self.records[index]["original"])
            self.assertEqual(len(view["effective_corrections"]), 1)
            self.assertEqual(view["current_label"], self.records[index]["corrected"])
            self.assertEqual(
                view["effective_corrections"][0].reason, self.records[index]["reason"]
            )

        # The rolled-back record shows only original evidence + pending state.
        rolled_view = get_label_view(self.entries[2])
        self.assertEqual(rolled_view["original_label"], "错误标签C")
        self.assertEqual(rolled_view["effective_corrections"], [])
        self.assertEqual(len(rolled_view["pending_corrections"]), 1)
        self.assertEqual(rolled_view["current_label"], "错误标签C")
        self.assertEqual(
            rolled_view["pending_corrections"][0].reason, self.records[2]["reason"]
        )

        # The audit history template renders original + effective for records 1/2.
        html_first = render_to_string(
            "auditlog/entry_detail.html", {"entry": self.entries[0]}
        )
        self.assertIn("错误标签A", html_first)
        self.assertIn("更正标签A", html_first)
        self.assertIn("audit-correction-approved", html_first)
        self.assertIn(self.records[0]["reason"], html_first)

        # The rolled-back entry renders the pending marker, not an effective row.
        html_third = render_to_string(
            "auditlog/entry_detail.html", {"entry": self.entries[2]}
        )
        self.assertIn("错误标签C", html_third)
        self.assertIn("Pending completion", html_third)
        self.assertIn("audit-badge-pending", html_third)
        self.assertIn(self.records[2]["reason"], html_third)
        self.assertNotIn("audit-correction-approved", html_third)

        # The real admin audit page shows the same merged view.
        self.client.force_login(self.reviewer)
        response_first = self.client.get(
            reverse(LOGENTRY_CHANGE_URL_NAME, args=[self.entries[0].pk])
        )
        self.assertEqual(response_first.status_code, 200)
        self.assertIn("更正标签A", response_first.rendered_content)
        self.assertIn("Approved and effective", response_first.rendered_content)

        response_third = self.client.get(
            reverse(LOGENTRY_CHANGE_URL_NAME, args=[self.entries[2].pk])
        )
        self.assertEqual(response_third.status_code, 200)
        self.assertIn("错误标签C", response_third.rendered_content)
        self.assertIn("Pending completion", response_third.rendered_content)
        self.assertIn(self.records[2]["reason"], response_third.rendered_content)

        self.assertEqual(
            self.client.get(
                reverse("admin:auditlog_logcorrection_changelist")
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.get(
                reverse("admin:auditlog_correctionbatch_changelist")
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.get(
                reverse("admin:auditlog_correctionbatch_change", args=[batch.pk])
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.get(
                reverse("admin:auditlog_logcorrection_change", args=[third.pk])
            ).status_code,
            200,
        )

        # Resubmission in a fresh transaction makes the pending item effective.
        resubmit_correction(
            third,
            corrected_label="更正标签C-重新提交",
            reviewer=self.reviewer,
        )
        third.refresh_from_db()
        self.assertEqual(third.status, CorrectionStatus.APPROVED)
        self.assertIsNotNone(third.approved_at)

        batch.refresh_from_db()
        batch.recount()
        batch.refresh_from_db()
        self.assertEqual(batch.status, CorrectionBatchStatus.COMPLETED)
        self.assertEqual(batch.approved_count, 3)

        final_view = get_label_view(self.entries[2])
        self.assertEqual(final_view["current_label"], "更正标签C-重新提交")
        self.assertEqual(len(final_view["effective_corrections"]), 1)
        html_final = render_to_string(
            "auditlog/entry_detail.html", {"entry": self.entries[2]}
        )
        self.assertIn("audit-correction-approved", html_final)

    def test_approving_already_approved_is_idempotent(self):
        records = build_three_records()
        batch = create_batch(
            [
                {
                    "original_log": record["entry"],
                    "corrected_label": record["corrected"],
                    "reason": record["reason"],
                }
                for record in records
            ],
            reviewer=self.reviewer,
        )
        correction = batch.corrections.order_by("pk").first()
        approve_correction(correction, reviewer=self.reviewer)
        second_result = approve_correction(correction, reviewer=self.reviewer)
        self.assertEqual(second_result.status, CorrectionStatus.APPROVED)
        self.assertEqual(LogCorrection.objects.get(pk=correction.pk).attempt_count, 1)


class CorrectionAdminActionTest(TestCase):
    def setUp(self):
        self.admin_user = User.objects.create_superuser(
            username="admin", email="admin@example.com", password="pass"
        )
        self.records = [create_label_record() for _ in range(3)]
        self.batch = create_batch(
            [
                {
                    "original_log": entry,
                    "corrected_label": f"管理端更正{i}",
                    "reason": f"管理端批量批准原因 {i}",
                }
                for i, (_, entry) in enumerate(self.records)
            ],
            reviewer=self.admin_user,
        )
        self.corrections = list(self.batch.corrections.order_by("pk"))
        LogCorrection.objects.filter(pk=self.corrections[2].pk).update(
            object_pk="admin-scope-mismatch"
        )

    def test_admin_action_approves_items_with_savepoint_isolation(self):
        self.client.force_login(self.admin_user)
        response = self.client.post(
            reverse("admin:auditlog_logcorrection_changelist"),
            {
                "action": "approve_selected_corrections",
                "_selected_action": [str(item.pk) for item in self.corrections],
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            LogCorrection.objects.filter(status=CorrectionStatus.APPROVED).count(), 2
        )
        self.assertEqual(
            LogCorrection.objects.filter(status=CorrectionStatus.PENDING).count(), 1
        )
        self.batch.refresh_from_db()
        self.assertEqual(self.batch.status, CorrectionBatchStatus.PARTIAL)
