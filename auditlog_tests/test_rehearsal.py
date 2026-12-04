"""
Tests for the explicit Auditlog rehearsal (dry-run) scope.

The scenarios mirror the archiving workflow in the task brief:

- in SQLite, the same tracked object gets one real commit and one rehearsal;
- the report separates signal-layer candidates, transaction confirmation and
  the entries the export cursor can actually walk;
- create / update / delete and many-to-many operation types are compatible;
- every candidate carries a source and the receipt keeps the proposed field
  changes so it can be serialized and re-judged later.
"""

from unittest import skipUnless

from django.db import connection
from django.test import TestCase, TransactionTestCase

from auditlog import (
    AuditExportCursor,
    RehearsalReceipt,
    get_logentry_model,
    get_active_rehearsal,
    is_rehearsing,
    export_cursor as package_export_cursor,
)
from auditlog.rehearsal import RehearsalScope, rehearsal
from auditlog.signals import pre_log
from test_app.models import ManyRelatedModel, ManyRelatedOtherModel, SimpleModel

LogEntry = get_logentry_model()


def _values(changes, field):
    """Return a change pair as plain lists (diff may store tuples)."""
    value = changes[field]
    return [list(item) if isinstance(item, tuple) else item for item in value]


@skipUnless(
    connection.vendor == "sqlite", "The commit/rehearsal scenario targets SQLite"
)
class SQLiteCommitAndRehearsalTests(TransactionTestCase):
    """Same object: one committed mutation and one rolled-back rehearsal."""

    def test_commit_then_rehearsal_for_same_object(self):
        self.assertEqual(connection.vendor, "sqlite")

        # --- Path A: a real, committed mutation for the same object --------
        obj = SimpleModel.objects.create(text="archive-v1", integer=1)
        real_create = LogEntry.objects.get_for_object(obj).get(
            action=LogEntry.Action.CREATE
        )
        self.assertIsNotNone(real_create.pk)
        real_pks = set(LogEntry.objects.values_list("pk", flat=True))
        self.assertEqual(real_pks, {real_create.pk})

        # The export cursor walks only the real committed entries.
        with LogEntry.objects.export_cursor(chunk_size=1) as cursor:
            self.assertIsInstance(cursor, AuditExportCursor)
            walked_before = list(cursor)
        self.assertEqual([entry.pk for entry in walked_before], sorted(real_pks))
        self.assertEqual(
            [entry.pk for entry in package_export_cursor()], sorted(real_pks)
        )

        # --- Path B: an explicit rehearsal of an update on the same object --
        with rehearsal(label="archive-preview") as report:
            self.assertIs(get_active_rehearsal(), report)
            self.assertTrue(is_rehearsing())

            obj.text = "archive-v2-proposed"
            obj.integer = 7
            obj.save(update_fields=["text", "integer"])

            candidates = report.candidates
            self.assertEqual(len(candidates), 1)
            candidate = candidates[0]

            # Layer 1: what the signal layer received, with a source.
            self.assertEqual(candidate.action, LogEntry.Action.UPDATE)
            self.assertEqual(candidate.action_name, "update")
            self.assertEqual(candidate.sender, "test_app.SimpleModel")
            self.assertTrue(candidate.source)
            self.assertIn("auditlog.signals.pre_log", candidate.provenance)
            self.assertIn("auditlog.signals.post_log", candidate.provenance)
            self.assertTrue(
                candidate.source.startswith("auditlog.receivers.log_update")
            )
            self.assertEqual(set(candidate.changed_fields), {"integer", "text"})
            self.assertEqual(
                _values(candidate.changes, "text"),
                ["archive-v1", "archive-v2-proposed"],
            )
            self.assertEqual(
                [str(item) for item in _values(candidate.changes, "integer")],
                ["1", "7"],
            )
            self.assertIsNotNone(candidate.entry_pk)
            self.assertEqual(candidate.outcome, "created")

            # Layer 2: the transaction accepted the candidate's LogEntry.
            self.assertEqual(len(report.confirmations), 1)
            confirmation = report.confirmations[0]
            self.assertTrue(confirmation.persisted)
            self.assertEqual(confirmation.entry_pk, candidate.entry_pk)
            self.assertIs(candidate.confirmation, confirmation)

        # --- Scope exited: the rehearsal transaction was rolled back -------
        self.assertFalse(is_rehearsing())
        self.assertTrue(report.receipt.rolled_back)
        self.assertTrue(all(item.rolled_back for item in report.confirmations))
        self.assertEqual(report.confirmed, [])

        # The audited object itself is unchanged in SQLite.
        obj.refresh_from_db()
        self.assertEqual(obj.text, "archive-v1")
        self.assertEqual(obj.integer, 1)

        # No speculative audit row is exportable.
        self.assertEqual(set(LogEntry.objects.values_list("pk", flat=True)), real_pks)
        self.assertNotIn(candidate.entry_pk, real_pks)
        rollback_check = report.verify_rollback()
        self.assertTrue(rollback_check["rollback_verified"])
        self.assertEqual(rollback_check["leaked_entry_pks"], [])

        # Layer 3: the cursor still walks exactly the real entries.
        walked_after = list(LogEntry.objects.export_cursor())
        self.assertEqual({entry.pk for entry in walked_after}, real_pks)
        self.assertEqual({entry.pk for entry in report.exportable_entries()}, real_pks)
        create_only = list(
            LogEntry.objects.export_cursor(actions=LogEntry.Action.CREATE)
        )
        self.assertEqual([entry.pk for entry in create_only], [real_create.pk])
        update_only = list(
            LogEntry.objects.export_cursor(actions=[LogEntry.Action.UPDATE])
        )
        self.assertEqual(update_only, [])

        # The manager method patch was restored after the scope.
        self.assertNotIn("log_create", LogEntry.objects.__dict__)
        self.assertNotIn("log_m2m_changes", LogEntry.objects.__dict__)

        # Cursor aliases, live entries and the scope/receipt facade.
        self.assertIsInstance(LogEntry.objects.audit_cursor(), AuditExportCursor)
        self.assertIsInstance(LogEntry.objects.cursor(), AuditExportCursor)
        self.assertEqual([entry.pk for entry in report.entries], [candidate.entry_pk])
        self.assertEqual(report.receipt_id, report.receipt.receipt_id)
        self.assertEqual(report.changed_fields, ["integer", "text"])

        # --- The receipt still lets the archivist re-check proposed fields -
        receipt = report.receipt
        self.assertIsInstance(receipt, RehearsalReceipt)
        self.assertEqual(receipt.label, "archive-preview")
        self.assertEqual(receipt.vendor, "sqlite")
        self.assertEqual(
            receipt.candidates_for_object(obj)[0].candidate_id,
            candidate.candidate_id,
        )
        planned = receipt.candidates[0].changes
        self.assertEqual(
            _values(planned, "text"), ["archive-v1", "archive-v2-proposed"]
        )
        self.assertEqual(receipt.changed_fields, ["integer", "text"])
        self.assertTrue(all(item.source for item in receipt.candidates))

        # The report is a source-backed JSON document that can be re-judged.
        payload = receipt.to_json()
        restored = RehearsalReceipt.from_json(payload)
        self.assertEqual(
            _values(restored.candidates[0].changes, "text"),
            ["archive-v1", "archive-v2-proposed"],
        )
        judgement = receipt.rejudge()
        self.assertEqual(len(judgement.judgements), 1)
        verdict = judgement.judgements[0]
        self.assertTrue(verdict.would_export)
        self.assertEqual(verdict.verdict, "would_record")
        self.assertEqual(verdict.changed_fields, ["integer", "text"])
        self.assertEqual(verdict.source, candidate.source)
        # Re-judging the restored, serialized receipt gives the same verdict.
        restored_judgement = restored.reevaluate()
        self.assertEqual(
            [item.verdict for item in restored_judgement.judgements],
            ["would_record"],
        )
        report_dict = receipt.to_dict()
        self.assertEqual(report_dict["layers"]["signal_candidates"], 1)
        self.assertEqual(report_dict["layers"]["transaction_confirmations"], 1)
        self.assertEqual(report_dict["layers"]["rolled_back_confirmations"], 1)


@skipUnless(connection.vendor == "sqlite", "SQLite scenario")
class RehearsalActionTypeTests(TransactionTestCase):
    """Create, update and delete are all compatible with the rehearsal scope."""

    def test_create_update_delete_each_produce_source_backed_candidates(self):
        # CREATE rehearsal: the object and its candidate are rolled back.
        with rehearsal() as report:
            SimpleModel.objects.create(text="rehearsed-create")
            create_candidates = report.candidates
        self.assertEqual(len(create_candidates), 1)
        create_candidate = create_candidates[0]
        self.assertEqual(create_candidate.action, LogEntry.Action.CREATE)
        self.assertEqual(create_candidate.action_name, "create")
        self.assertIn("text", create_candidate.changes)
        self.assertEqual(
            _values(create_candidate.changes, "text")[1], "rehearsed-create"
        )
        self.assertFalse(
            SimpleModel.objects.filter(pk=create_candidate.object_pk).exists()
        )
        self.assertTrue(report.receipt.rolled_back)

        # A real committed object serves the update/delete rehearsals.
        obj = SimpleModel.objects.create(text="stable-text")
        stable_pk = obj.pk
        real_history_before = set(
            LogEntry.objects.get_for_object(obj).values_list("pk", flat=True)
        )

        # UPDATE rehearsal.
        with rehearsal() as report:
            obj.text = "rehearsed-update"
            obj.save()
        update_candidate = report.candidates[0]
        self.assertEqual(update_candidate.action, LogEntry.Action.UPDATE)
        self.assertEqual(
            _values(update_candidate.changes, "text"),
            ["stable-text", "rehearsed-update"],
        )
        obj.refresh_from_db()
        self.assertEqual(obj.text, "stable-text")

        # DELETE rehearsal: the row (and its real history links) are restored.
        with rehearsal() as report:
            obj.delete()
        delete_candidate = report.candidates[0]
        self.assertEqual(delete_candidate.action, LogEntry.Action.DELETE)
        self.assertEqual(delete_candidate.action_name, "delete")
        self.assertIn("text", delete_candidate.changes)
        self.assertEqual(_values(delete_candidate.changes, "text")[0], "stable-text")
        self.assertTrue(SimpleModel.objects.filter(pk=stable_pk).exists())
        self.assertEqual(
            set(
                LogEntry.objects.get_for_object(
                    SimpleModel.objects.get(pk=stable_pk)
                ).values_list("pk", flat=True)
            ),
            real_history_before,
        )
        # Every candidate across the runs keeps its provenance source.
        for candidate in (create_candidate, update_candidate, delete_candidate):
            self.assertTrue(candidate.source)
            self.assertTrue(candidate.provenance)
            self.assertTrue(candidate.to_dict()["source"])

    def test_m2m_add_and_remove_are_captured_with_operation_type(self):
        target = ManyRelatedOtherModel.objects.create()
        related = ManyRelatedModel.objects.create()

        # A committed association gives the remove rehearsal a real baseline.
        related.related.add(target)
        real_m2m_entries = LogEntry.objects.filter(
            action=LogEntry.Action.UPDATE,
            changes__related__type="m2m",
        ).count()
        self.assertGreaterEqual(real_m2m_entries, 1)

        # Rehearse an add on a fresh relation side.
        other_target = ManyRelatedOtherModel.objects.create()
        with rehearsal() as report:
            related.related.add(other_target)
        add_candidates = [
            candidate for candidate in report.candidates if candidate.operation == "add"
        ]
        self.assertEqual(len(add_candidates), 1)
        add_candidate = add_candidates[0]
        self.assertEqual(add_candidate.action, LogEntry.Action.UPDATE)
        self.assertEqual(add_candidate.changes["related"]["type"], "m2m")
        self.assertEqual(add_candidate.changes["related"]["operation"], "add")
        self.assertEqual(len(add_candidate.changes["related"]["objects"]), 1)
        self.assertTrue(
            any(
                "LogEntryManager.log_m2m_changes" in item
                for item in add_candidate.provenance
            )
        )
        self.assertIn("log_m2m_changes", add_candidate.source)
        self.assertFalse(related.related.filter(pk=other_target.pk).exists())
        self.assertTrue(report.receipt.rejudge().judgements[0].would_export)

        # Rehearse a remove of the committed association; rollback restores it.
        with rehearsal() as report:
            related.related.remove(target)
        remove_candidates = [
            candidate
            for candidate in report.candidates
            if candidate.operation == "delete"
        ]
        self.assertEqual(len(remove_candidates), 1)
        remove_candidate = remove_candidates[0]
        self.assertEqual(remove_candidate.changes["related"]["operation"], "delete")
        self.assertTrue(related.related.filter(pk=target.pk).exists())


class RehearsalScopeTestCaseTests(TestCase):
    """The scope also works inside Django TestCase's outer transaction."""

    def test_savepoint_rollback_keeps_outer_transaction_usable(self):
        obj = SimpleModel.objects.create(text="testcase-stable")
        before_pks = set(LogEntry.objects.values_list("pk", flat=True))

        with rehearsal() as report:
            obj.text = "testcase-proposed"
            obj.save()
            self.assertEqual(len(report.candidates), 1)

        obj.refresh_from_db()
        self.assertEqual(obj.text, "testcase-stable")
        self.assertEqual(set(LogEntry.objects.values_list("pk", flat=True)), before_pks)
        self.assertTrue(report.receipt.rolled_back)
        self.assertTrue(report.verify_rollback()["rollback_verified"])

        # The outer test transaction remains usable for a real logged update.
        obj.text = "testcase-real-update"
        obj.save()
        update_entries = LogEntry.objects.get_for_object(obj).filter(
            action=LogEntry.Action.UPDATE
        )
        self.assertEqual(update_entries.count(), 1)
        self.assertEqual(
            update_entries.first().changes_dict["text"],
            ["testcase-stable", "testcase-real-update"],
        )

    def test_pre_log_opt_out_keeps_candidate_out_of_confirmation_layer(self):
        def block_pre_log(sender, instance, action, **kwargs):
            return False

        pre_log.connect(
            block_pre_log,
            dispatch_uid="test-rehearsal-pre-opt-out",
            weak=False,
        )
        try:
            with rehearsal() as report:
                SimpleModel.objects.create(text="blocked-by-pre-log")
        finally:
            pre_log.disconnect(
                receiver=block_pre_log,
                dispatch_uid="test-rehearsal-pre-opt-out",
            )

        self.assertEqual(len(report.candidates), 1)
        candidate = report.candidates[0]
        self.assertEqual(candidate.outcome, "pre_signal_only")
        self.assertEqual(report.confirmations, [])
        self.assertEqual(report.confirmed, [])
        verdict = report.rejudge().judgements[0]
        self.assertEqual(verdict.verdict, "would_not_record")
        self.assertFalse(SimpleModel.objects.filter(text="blocked-by-pre-log").exists())

    def test_public_aliases_resolve_to_same_scope(self):
        import auditlog
        from auditlog.dry_run import dry_run as dry_run_factory
        from auditlog.dryrun import dryrun as dryrun_factory
        from auditlog.rehearsal import (
            AuditRehearsal,
            Rehearsal,
            RehearsalContext,
            RehearsalReport,
            dry_run as module_dry_run,
            rehearse,
        )

        self.assertIs(rehearse, rehearsal)
        self.assertIs(module_dry_run, rehearsal)
        self.assertIs(dry_run_factory, rehearsal)
        self.assertIs(dryrun_factory, rehearsal)
        self.assertIs(auditlog.dry_run.dry_run, rehearsal)
        self.assertIs(auditlog.dryrun.dryrun, rehearsal)
        for alias in (
            RehearsalScope,
            RehearsalReport,
            Rehearsal,
            AuditRehearsal,
            RehearsalContext,
        ):
            self.assertIs(alias, RehearsalScope)
        self.assertIsInstance(RehearsalScope(label="alias-check"), RehearsalScope)
