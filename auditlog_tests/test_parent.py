from threading import Thread

from django.test import TestCase

from auditlog import get_logentry_model
from auditlog.cid import correlation_id
from auditlog.context import disable_auditlog, get_parent, set_parent
from test_app.models import SimpleModel

LogEntry = get_logentry_model()


class ParentLogEntryTest(TestCase):
    def setUp(self):
        self.origin = SimpleModel.objects.create(text="origin")
        self.origin_log = self.origin.history.latest()

    def test_log_created_in_parent_context_links_to_parent(self):
        with set_parent(self.origin_log):
            repair = SimpleModel.objects.create(text="repair")

        repair_log = repair.history.latest()
        self.assertEqual(repair_log.parent, self.origin_log)
        self.assertIn(repair_log, self.origin_log.children.all())
        self.assertEqual(LogEntry.objects.get_children(self.origin_log).get(), repair_log)

    def test_log_outside_context_has_no_parent(self):
        repair = SimpleModel.objects.create(text="unrelated repair")
        self.assertIsNone(repair.history.latest().parent)
        self.assertIsNone(get_parent())

    def test_nested_context_restores_outer_parent(self):
        repair = SimpleModel.objects.create(text="nested").history.latest()

        with set_parent(self.origin_log):
            first = SimpleModel.objects.create(text="first child").history.latest()
            with set_parent(repair):
                second = SimpleModel.objects.create(text="second child").history.latest()
                self.assertEqual(second.parent, repair)
            third = SimpleModel.objects.create(text="third child").history.latest()

        self.assertEqual(first.parent, self.origin_log)
        self.assertEqual(third.parent, self.origin_log)

    def test_explicit_none_prevents_parent_inheritance(self):
        with set_parent(self.origin_log):
            with set_parent(None):
                repair = SimpleModel.objects.create(text="detached repair")

        self.assertIsNone(repair.history.latest().parent)

    def test_audited_instance_resolves_to_its_latest_event(self):
        with set_parent(self.origin):
            repair = SimpleModel.objects.create(text="model parent")

        self.assertEqual(repair.history.latest().parent, self.origin_log)

    def test_direct_log_entry_creation_inherits_parent(self):
        with set_parent(self.origin_log):
            log = LogEntry.objects.create(
                content_type=self.origin_log.content_type,
                object_pk=self.origin_log.object_pk,
                object_repr="direct repair",
                action=LogEntry.Action.UPDATE,
                changes={},
            )

        self.assertEqual(log.parent, self.origin_log)

    def test_explicit_parent_kwarg_wins_over_context(self):
        other = SimpleModel.objects.create(text="other origin")
        other_log = other.history.latest()
        instance = SimpleModel.objects.create(text="direct")

        with set_parent(self.origin_log):
            log = LogEntry.objects.log_create(
                instance,
                action=LogEntry.Action.UPDATE,
                changes={"text": ["direct", "direct"]},
                parent=other_log,
            )

        self.assertEqual(log.parent, other_log)

    def test_disabled_auditlog_does_not_create_child_records(self):
        with set_parent(self.origin_log), disable_auditlog():
            repair = SimpleModel.objects.create(text="silent repair")

        self.assertEqual(repair.history.count(), 0)

    def test_parent_context_is_isolated_between_threads(self):
        seen = {}

        def record_parent(name):
            seen[name] = get_parent()

        with set_parent(self.origin_log):
            thread_without_parent = Thread(target=record_parent, args=("outside",))
            thread_without_parent.start()
            thread_without_parent.join()

            self.assertEqual(get_parent(), self.origin_log)

        self.assertIsNone(seen["outside"])

    def test_same_cid_entries_keep_distinct_parents(self):
        second_origin = SimpleModel.objects.create(text="second origin")
        second_origin_log = second_origin.history.latest()

        correlation_id.set("shared-correlation-id")
        with set_parent(self.origin_log):
            first = SimpleModel.objects.create(text="first worker").history.latest()
        with set_parent(second_origin_log):
            second = SimpleModel.objects.create(text="second worker").history.latest()

        self.assertEqual(first.cid, second.cid)
        self.assertEqual(first.parent, self.origin_log)
        self.assertEqual(second.parent, second_origin_log)
        self.assertNotEqual(first.parent_id, second.parent_id)
