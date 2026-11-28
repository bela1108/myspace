from django.db import transaction
from django.test import TransactionTestCase
from test_app.models import WorkOrder

from auditlog import get_logentry_model
from auditlog.transaction import (
    TRANSACTION_STATE_COMMITTED,
    TRANSACTION_STATE_PENDING,
    audit_savepoint,
    audit_transaction,
)

LogEntry = get_logentry_model()


class TransactionAuditViewTest(TransactionTestCase):
    def test_outer_commit_keeps_nested_savepoint_observations(self):
        with audit_transaction() as audited_transaction:
            order = WorkOrder.objects.create(reference="WO-100", state="draft")

            with audit_savepoint("step-1"):
                order.state = "submitted"
                order.save()

            with audit_savepoint("step-2"):
                order.state = "approved"
                order.save()
                order.state = "settled"
                order.save()

        view = audited_transaction.view
        self.assertEqual(view.confirmed_entries.count(), 4)
        self.assertEqual(view.rolled_back_entries.count(), 0)
        self.assertEqual(view.pending_entries.count(), 0)
        self.assertEqual(set(view.savepoints), {"root", "step-1", "step-2"})
        self.assertEqual(order.history.confirmed().count(), 4)

    def test_rolled_back_observation_is_visible_before_outer_commit(self):
        with audit_transaction() as audited_transaction:
            order = WorkOrder.objects.create(reference="WO-107", state="draft")
            with self.assertRaises(RuntimeError):
                with audit_savepoint("step-1"):
                    order.state = "submitted"
                    order.save()
                    raise RuntimeError("step failed")

            view = audited_transaction.view
            self.assertEqual(view.entries.count(), 2)
            self.assertEqual(view.pending_entries.count(), 1)
            self.assertEqual(view.rolled_back_entries.count(), 1)

        view = audited_transaction.view
        self.assertEqual(view.confirmed_entries.count(), 1)
        self.assertEqual(view.rolled_back_entries.count(), 1)

    def test_failed_second_step_is_visible_but_not_confirmed(self):
        with audit_transaction() as audited_transaction:
            order = WorkOrder.objects.create(reference="WO-101", state="draft")

            with audit_savepoint("step-1"):
                order.state = "submitted"
                order.save()

            with self.assertRaises(RuntimeError):
                with audit_savepoint("step-2"):
                    order.state = "approved"
                    order.save()
                    raise RuntimeError("second step failed")

        order.refresh_from_db()
        self.assertEqual(order.state, "submitted")

        view = audited_transaction.view
        self.assertEqual(view.confirmed_entries.count(), 2)
        self.assertEqual(view.rolled_back_entries.count(), 1)

        confirmed = view.confirmed_facts()
        self.assertEqual(len(confirmed), 2)
        self.assertEqual(confirmed[0].action, LogEntry.Action.CREATE)
        self.assertEqual(confirmed[1].changes, {"state": ["draft", "submitted"]})

        rolled_back = view.rolled_back_entries.get()
        self.assertEqual(rolled_back.transaction_savepoint, "step-2")
        self.assertEqual(rolled_back.changes, {"state": ["submitted", "approved"]})
        self.assertTrue(rolled_back.is_rolled_back)
        self.assertFalse(rolled_back.is_posted)

    def test_rolled_back_first_update_does_not_hide_later_updates(self):
        with audit_transaction() as audited_transaction:
            order = WorkOrder.objects.create(reference="WO-106", state="draft")

            with self.assertRaises(RuntimeError):
                with audit_savepoint("step-1"):
                    order.state = "submitted"
                    order.save()
                    raise RuntimeError("first step failed")

            with audit_savepoint("step-2"):
                order.state = "approved"
                order.save()

            with audit_savepoint("step-3"):
                order.state = "settled"
                order.save()

        order.refresh_from_db()
        self.assertEqual(order.state, "settled")

        view = audited_transaction.view
        self.assertEqual(view.entries.count(), 4)
        self.assertEqual(view.confirmed_entries.count(), 3)
        first = view.rolled_back_entries.get()
        self.assertEqual(first.transaction_savepoint, "step-1")
        self.assertEqual(first.changes, {"state": ["draft", "submitted"]})
        self.assertEqual(
            list(view.savepoints),
            ["root", "step-1", "step-2", "step-3"],
        )

    def test_outer_rollback_keeps_all_observations_as_rolled_back(self):
        with self.assertRaises(RuntimeError):
            with audit_transaction() as audited_transaction:
                order = WorkOrder.objects.create(
                    reference="WO-102", state="draft"
                )
                order.state = "submitted"
                order.save()
                raise RuntimeError("outer transaction failed")

        self.assertFalse(WorkOrder.objects.filter(reference="WO-102").exists())

        view = audited_transaction.view
        self.assertEqual(view.entries.count(), 2)
        self.assertEqual(view.confirmed_entries.count(), 0)
        self.assertEqual(view.rolled_back_entries.count(), 2)
        self.assertFalse(any(entry.is_posted for entry in view.entries))

    def test_entries_are_pending_until_the_audit_transaction_exits(self):
        with audit_transaction() as audited_transaction:
            WorkOrder.objects.create(reference="WO-103", state="draft")
            entry = LogEntry.objects.get(
                transaction_id=audited_transaction.transaction_id
            )
            self.assertEqual(entry.transaction_state, TRANSACTION_STATE_PENDING)
            self.assertFalse(entry.is_posted)

        entry.refresh_from_db()
        self.assertEqual(entry.transaction_state, TRANSACTION_STATE_COMMITTED)
        self.assertTrue(entry.is_posted)

    def test_plain_entries_remain_committed_without_a_transaction_context(self):
        WorkOrder.objects.create(reference="WO-104", state="draft")
        entry = LogEntry.objects.latest("timestamp")
        self.assertEqual(entry.transaction_state, TRANSACTION_STATE_COMMITTED)
        self.assertTrue(entry.is_posted)
        self.assertIsNone(entry.transaction_id)

    def test_standard_nested_atomic_blocks_are_observed(self):
        with audit_transaction() as audited_transaction:
            order = WorkOrder.objects.create(reference="WO-105", state="draft")
            with transaction.atomic():
                with transaction.atomic():
                    order.state = "submitted"
                    order.save()

        view = audited_transaction.view
        self.assertEqual(view.confirmed_entries.count(), 2)
        labels = list(
            view.entries.values_list("transaction_savepoint", "transaction_depth")
        )
        self.assertEqual(labels[-1][0], "sp1/sp2")
        self.assertEqual(labels[-1][1], 2)

    def test_ancestor_savepoint_rollback_marks_nested_observations(self):
        with audit_transaction() as audited_transaction:
            order = WorkOrder.objects.create(reference="WO-108", state="draft")
            with self.assertRaises(RuntimeError):
                with audit_savepoint("outer"):
                    order.state = "submitted"
                    order.save()
                    with audit_savepoint("inner"):
                        order.state = "approved"
                        order.save()
                    raise RuntimeError("outer savepoint failed")

            with audit_savepoint("final"):
                order.state = "settled"
                order.save()

        view = audited_transaction.view
        self.assertEqual(view.entries.count(), 4)
        self.assertEqual(view.confirmed_entries.count(), 2)
        self.assertEqual(view.rolled_back_entries.count(), 2)
        self.assertEqual(
            list(view.rolled_back_entries.values_list("transaction_savepoint", flat=True)),
            ["outer", "outer/inner"],
        )
