from threading import Thread

from django.contrib.auth import get_user_model
from django.test import TestCase, TransactionTestCase
from test_app.models import SimpleModel

from auditlog.batch import (
    AuditBatch,
    AuditBatchLogEntry,
    AuditBatchOperation,
    AuditBatchOperationAlreadyRunningError,
    batch_operation,
    create_batch_operation,
    create_batch_operation_context,
    get_batch_operation_for_log_entry,
    get_current_batch_operation,
    get_log_entries_for_batch_operation,
    get_or_create_batch,
    resume_batch_operation,
    resume_batch_operation_context,
)
from auditlog.cid import correlation_id, get_cid, set_correlation_id
from auditlog.context import auditlog_value, set_actor


class BatchOperationTest(TestCase):
    def setUp(self):
        self.duty_user_one = get_user_model().objects.create_user(
            username="duty-one"
        )
        self.duty_user_two = get_user_model().objects.create_user(
            username="duty-two"
        )

    def test_interleaved_operations_keep_distinct_approval_and_submission(self):
        first_operation = create_batch_operation(
            correlation_id="batch-one",
            actor=self.duty_user_one,
            operation_id="operation-one",
        )
        second_operation = create_batch_operation(
            correlation_id="batch-two",
            actor=self.duty_user_two,
            operation_id="operation-two",
        )

        with batch_operation(first_operation):
            first_object = SimpleModel.objects.create(text="first operation")

            with batch_operation(second_operation):
                second_object = SimpleModel.objects.create(text="second operation")

            third_object = SimpleModel.objects.create(text="first operation again")

        first_operation.mark_completed(submitted_by=self.duty_user_one)
        second_operation.mark_completed(submitted_by=self.duty_user_two)

        first_log = first_object.history.get()
        second_log = second_object.history.get()
        third_log = third_object.history.get()

        self.assertEqual(
            get_batch_operation_for_log_entry(first_log), first_operation
        )
        self.assertEqual(
            get_batch_operation_for_log_entry(second_log), second_operation
        )
        self.assertEqual(
            get_batch_operation_for_log_entry(third_log), first_operation
        )
        self.assertEqual(
            AuditBatchOperation.objects.for_log_entry(first_log).first(),
            first_operation,
        )
        self.assertEqual(
            AuditBatchLogEntry.objects.for_log_entry(second_log).count(),
            1,
        )

        self.assertEqual(AuditBatch.objects.count(), 2)
        self.assertEqual(AuditBatchLogEntry.objects.count(), 3)
        self.assertEqual(
            first_operation.batch.actor,
            self.duty_user_one,
        )
        self.assertEqual(first_operation.approved_by, self.duty_user_one)
        self.assertEqual(first_operation.submitted_by, self.duty_user_one)
        self.assertEqual(second_operation.approved_by, self.duty_user_two)
        self.assertEqual(second_operation.submitted_by, self.duty_user_two)
        operation_log_entries = get_log_entries_for_batch_operation(
            first_operation
        )
        self.assertEqual(
            set(operation_log_entries.values_list("pk", flat=True)),
            {first_log.pk, third_log.pk},
        )

    def test_operation_records_distinct_approval_and_submission_actors(self):
        approver = get_user_model().objects.create_user(username="approver")
        submitter = get_user_model().objects.create_user(username="submitter")
        operation = create_batch_operation(
            correlation_id="delegated-batch",
            actor=self.duty_user_one,
            operation_id="delegated-operation",
            approved_by=approver,
        )

        with batch_operation(operation):
            obj = SimpleModel.objects.create(text="delegated work")
        operation.mark_completed(submitted_by=submitter)

        log_entry = obj.history.get()
        linked_operation = get_batch_operation_for_log_entry(log_entry)

        self.assertEqual(linked_operation.batch.actor, self.duty_user_one)
        self.assertEqual(linked_operation.approved_by, approver)
        self.assertEqual(linked_operation.submitted_by, submitter)


class ResumedBatchOperationTest(TransactionTestCase):
    def setUp(self):
        self.duty_user_one = get_user_model().objects.create_user(
            username="duty-one"
        )

    def test_resumed_background_task_does_not_rely_on_thread_context(self):
        operation = create_batch_operation(
            correlation_id="resumable-batch",
            actor=self.duty_user_one,
            operation_id="resumable-operation",
        )

        with batch_operation(operation):
            first_object = SimpleModel.objects.create(text="before resume")

        self.assertIsNone(get_current_batch_operation())

        resumed_operation = resume_batch_operation(
            operation.operation_id,
            assume_stale_running=True,
        )
        result = {}

        def background_work():
            with batch_operation(resumed_operation):
                result["operation"] = get_current_batch_operation()
                result["object"] = SimpleModel.objects.create(text="after resume")

        thread = Thread(target=background_work)
        thread.start()
        thread.join()

        self.assertIsNone(get_current_batch_operation())
        self.assertEqual(result["operation"], resumed_operation)

        resumed_operation.mark_completed()
        operation.refresh_from_db()

        first_operation = get_batch_operation_for_log_entry(
            first_object.history.get()
        )
        second_operation = get_batch_operation_for_log_entry(
            result["object"].history.get()
        )

        self.assertEqual(first_operation, operation)
        self.assertEqual(second_operation, operation)
        self.assertEqual(second_operation.state, AuditBatchOperation.State.COMPLETED)
        self.assertEqual(second_operation.approved_by, self.duty_user_one)
        self.assertEqual(second_operation.submitted_by, self.duty_user_one)

    def test_resume_context_restores_correlation_and_actor(self):
        operation = create_batch_operation(
            correlation_id="original-correlation",
            actor=self.duty_user_one,
            operation_id="context-operation",
        )

        with resume_batch_operation_context(operation.operation_id) as resumed:
            self.assertEqual(get_cid(), "original-correlation")
            obj = SimpleModel.objects.create(text="restored context")

        log_entry = obj.history.get()
        linked_operation = get_batch_operation_for_log_entry(log_entry)

        self.assertEqual(resumed, operation)
        self.assertEqual(log_entry.cid, "original-correlation")
        self.assertEqual(log_entry.actor, self.duty_user_one)
        self.assertEqual(
            linked_operation.batch.correlation_id, "original-correlation"
        )
        self.assertIsNone(correlation_id.get())

    def test_same_actor_and_correlation_share_one_recoverable_batch(self):
        first = create_batch_operation(
            correlation_id="shared-batch",
            actor=self.duty_user_one,
            operation_id="shared-operation-one",
        )
        second = create_batch_operation(
            correlation_id="shared-batch",
            actor=self.duty_user_one,
            operation_id="shared-operation-two",
        )

        self.assertEqual(first.batch, second.batch)
        self.assertEqual(
            get_or_create_batch(
                correlation_id="shared-batch", actor=self.duty_user_one
            ),
            first.batch,
        )

    def test_same_actor_can_interleave_two_distinct_batches(self):
        first_operation = create_batch_operation(
            correlation_id="duty-batch-one",
            actor=self.duty_user_one,
            operation_id="duty-operation-one",
        )
        second_operation = create_batch_operation(
            correlation_id="duty-batch-two",
            actor=self.duty_user_one,
            operation_id="duty-operation-two",
        )

        with batch_operation(first_operation):
            first_object = SimpleModel.objects.create(text="first duty batch")
            with batch_operation(second_operation):
                second_object = SimpleModel.objects.create(
                    text="second duty batch"
                )
            third_object = SimpleModel.objects.create(
                text="back to first duty batch"
            )

        first_logs = get_log_entries_for_batch_operation(first_operation)
        second_logs = get_log_entries_for_batch_operation(second_operation)

        self.assertNotEqual(first_operation.batch, second_operation.batch)
        self.assertEqual(
            set(first_logs.values_list("pk", flat=True)),
            {
                first_object.history.get().pk,
                third_object.history.get().pk,
            },
        )
        self.assertEqual(
            set(second_logs.values_list("pk", flat=True)),
            {second_object.history.get().pk},
        )

    def test_log_entries_without_batch_context_are_not_linked(self):
        obj = SimpleModel.objects.create(text="unlinked")

        self.assertIsNone(get_batch_operation_for_log_entry(obj.history.get()))
        self.assertEqual(AuditBatchLogEntry.objects.count(), 0)


class FailedBatchOperationTest(TestCase):
    def test_failed_operation_can_be_resumed_after_failure(self):
        user = get_user_model().objects.create_user(username="duty-failure")
        operation = create_batch_operation(
            correlation_id="failure-batch",
            actor=user,
            operation_id="failure-operation",
        )

        with batch_operation(operation):
            SimpleModel.objects.create(text="attempt")
            operation.mark_failed()

        resumed_operation = resume_batch_operation(operation.operation_id)

        self.assertEqual(resumed_operation.pk, operation.pk)
        self.assertEqual(resumed_operation.state, AuditBatchOperation.State.RUNNING)
        with self.assertRaises(AuditBatchOperationAlreadyRunningError):
            resume_batch_operation(operation.operation_id)

        stale_resume = resume_batch_operation(
            operation.operation_id,
            assume_stale_running=True,
        )
        self.assertEqual(stale_resume.state, AuditBatchOperation.State.RUNNING)

    def test_context_marks_failed_when_work_raises(self):
        user = get_user_model().objects.create_user(username="duty-raise")
        operation = create_batch_operation(
            correlation_id="raised-batch",
            actor=user,
            operation_id="raised-operation",
        )

        with self.assertRaises(RuntimeError):
            with batch_operation(operation):
                raise RuntimeError("background work failed")

        operation.refresh_from_db()
        self.assertEqual(operation.state, AuditBatchOperation.State.FAILED)


class ContextRestorationTest(TestCase):
    def test_nested_correlation_context_restores_outer_context(self):
        with set_correlation_id("outer"):
            with set_correlation_id("inner"):
                self.assertEqual(get_cid(), "inner")
            self.assertEqual(get_cid(), "outer")
        self.assertIsNone(get_cid())

    def test_nested_actor_context_restores_outer_context(self):
        first_user = get_user_model().objects.create_user(username="first-duty")
        second_user = get_user_model().objects.create_user(username="second-duty")

        with set_actor(first_user):
            outer_context = auditlog_value.get()
            with set_actor(second_user):
                self.assertNotEqual(auditlog_value.get(), outer_context)
            self.assertEqual(auditlog_value.get(), outer_context)


class CreateBatchOperationContextTest(TestCase):
    def test_context_sets_correlation_actor_and_operation(self):
        user = get_user_model().objects.create_user(username="duty-create")

        with create_batch_operation_context(
            correlation_id="new-batch",
            actor=user,
            operation_id="new-operation",
        ) as operation:
            obj = SimpleModel.objects.create(text="new batch work")

        log_entry = obj.history.get()
        linked_operation = get_batch_operation_for_log_entry(log_entry)

        self.assertEqual(linked_operation, operation)
        self.assertEqual(log_entry.cid, "new-batch")
        self.assertEqual(log_entry.actor, user)
        self.assertEqual(linked_operation.batch.actor, user)
