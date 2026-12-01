from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings

from auditlog import get_logentry_model
from auditlog.compensation import compensate
from test_app.models import ManyRelatedModel, ManyRelatedOtherModel, SimpleModel

LogEntry = get_logentry_model()


class CompensationTest(TestCase):
    def setUp(self):
        self.actor = get_user_model().objects.create_user("supervisor", "s@example.com")

    def make_original(self):
        obj = SimpleModel.objects.create(text="original", boolean=False, integer=None)
        obj.text = "batch-permission"
        obj.boolean = True
        obj.integer = 1
        obj.save()
        return obj, obj.history.get(action=LogEntry.Action.UPDATE)

    def test_partial_restoration_is_split_over_multiple_requests(self):
        obj, original = self.make_original()

        first = compensate(
            original,
            fields=["text", "boolean"],
            request_id="signoff-1",
            actor=self.actor,
            reason="supervisor approval",
        )
        self.assertEqual(first.status, LogEntry.CompensationStatus.PARTIAL)
        self.assertEqual(first.restored_fields, ("text", "boolean"))
        self.assertEqual(first.remaining_responsibility, 1)
        self.assertEqual(first.remaining_fields, ("integer",))

        obj.refresh_from_db()
        self.assertEqual(obj.text, "original")
        self.assertFalse(obj.boolean)
        self.assertEqual(obj.integer, 1)
        self.assertEqual(original.compensations.count(), 1)
        self.assertEqual(original.compensations.get().actor, self.actor)

        second = compensate(
            original,
            fields="integer",
            request_id="signoff-2",
            actor=self.actor,
        )
        self.assertEqual(second.status, LogEntry.CompensationStatus.APPLIED)
        self.assertEqual(second.remaining_responsibility, 0)
        obj.refresh_from_db()
        self.assertIsNone(obj.integer)

        # The original entry and every compensation stay in the timeline.
        self.assertEqual(original.changes_dict["text"], ["original", "batch-permission"])
        self.assertEqual(original.compensations.count(), 2)
        self.assertTrue(original.is_compensation is False)
        self.assertEqual(
            original.compensation_summary["restored_fields"],
            ["text", "boolean", "integer"],
        )

    def test_repeated_request_does_not_apply_twice(self):
        obj, original = self.make_original()
        first = compensate(
            original, fields=["text"], request_id="retry-1", actor=self.actor
        )
        second = compensate(
            original, fields=["text"], request_id="retry-1", actor=self.actor
        )
        self.assertTrue(second.already_applied)
        self.assertEqual(second.log_entry.pk, first.log_entry.pk)
        self.assertEqual(original.compensations.count(), 1)
        self.assertEqual(original.remaining_responsibility, 2)

        # A retry without an explicit key is also a no-op once the field is
        # already restored; it must not create duplicate compensation events.
        third = compensate(original, fields=["text"], actor=self.actor)
        self.assertEqual(third.status, LogEntry.CompensationStatus.NOOP)
        self.assertIsNone(third.log_entry)
        self.assertEqual(original.compensations.count(), 1)

    def test_later_independent_edit_blocks_the_field_even_if_value_matches(self):
        obj, original = self.make_original()

        # An independent legitimate edit returns the field to its original
        # value.  The final state equals the pre-batch state, but this is a
        # second real change and must not be treated as compensation.
        obj.boolean = False
        obj.save(update_fields=["boolean"])
        independent = obj.history.filter(action=LogEntry.Action.UPDATE).latest("timestamp")
        self.assertEqual(independent.changes_dict["boolean"], ["True", "False"])

        blocked = compensate(
            original, fields=["boolean"], request_id="signoff-blocked", actor=self.actor
        )
        self.assertEqual(blocked.status, LogEntry.CompensationStatus.BLOCKED)
        self.assertEqual(blocked.restored_fields, ())
        self.assertEqual(blocked.blocked_fields, ("boolean",))
        self.assertEqual(blocked.remaining_responsibility, 3)
        self.assertIsNotNone(blocked.log_entry)
        self.assertEqual(blocked.log_entry.changes_dict, {})
        self.assertEqual(blocked.log_entry.actor, self.actor)
        obj.refresh_from_db()
        self.assertFalse(obj.boolean)

        retry = compensate(original, fields=["boolean"], actor=self.actor)
        self.assertTrue(retry.already_applied)
        self.assertEqual(retry.log_entry.pk, blocked.log_entry.pk)
        self.assertEqual(original.compensations.count(), 1)

    def test_partial_and_blocked_in_one_request_recomputes_remaining(self):
        obj, original = self.make_original()
        obj.integer = 99
        obj.save(update_fields=["integer"])

        result = compensate(
            original,
            fields=["text", "boolean", "integer"],
            request_id="signoff-partial-blocked",
            actor=self.actor,
        )
        self.assertEqual(result.status, LogEntry.CompensationStatus.PARTIAL)
        self.assertEqual(result.restored_fields, ("text", "boolean"))
        self.assertEqual(result.blocked_fields, ("integer",))
        self.assertEqual(result.remaining_fields, ("integer",))
        self.assertEqual(result.remaining_responsibility, 1)
        obj.refresh_from_db()
        self.assertEqual(obj.text, "original")
        self.assertFalse(obj.boolean)
        self.assertEqual(obj.integer, 99)

    def test_independent_edit_of_another_field_does_not_block_restoration(self):
        obj, original = self.make_original()
        obj.char = "independent"
        obj.save(update_fields=["char"])

        result = compensate(
            original, fields=["text"], request_id="signoff-other-field", actor=self.actor
        )
        self.assertEqual(result.status, LogEntry.CompensationStatus.PARTIAL)
        self.assertEqual(result.restored_fields, ("text",))
        obj.refresh_from_db()
        self.assertEqual(obj.text, "original")
        self.assertEqual(obj.char, "independent")

    def test_request_keys_are_scoped_to_the_original_entry(self):
        _, first = self.make_original()
        compensate(first, request_id="shared-key", actor=self.actor)
        _, second = self.make_original()

        other = compensate(second, request_id="shared-key", actor=self.actor)
        self.assertNotEqual(other.log_entry.pk, first.compensations.get().pk)
        self.assertEqual(other.log_entry.compensates_id, second.pk)

    @override_settings(AUDITLOG_STORE_JSON_CHANGES=True)
    def test_compensation_with_json_native_changes(self):
        obj, original = self.make_original()
        result = compensate(original, fields=["boolean"], request_id="json-native")
        self.assertEqual(result.status, LogEntry.CompensationStatus.PARTIAL)
        obj.refresh_from_db()
        self.assertFalse(obj.boolean)
        self.assertEqual(result.log_entry.changes_dict["boolean"], [True, False])

    def test_many_to_many_compensation_restores_object_set(self):
        obj = ManyRelatedModel.objects.create()
        other = ManyRelatedOtherModel.objects.create()
        obj.related.add(other)
        original = obj.history.get(
            action=LogEntry.Action.UPDATE,
            object_pk=str(obj.pk),
        )

        result = compensate(original, fields=["related"], request_id="m2m-restore")
        self.assertEqual(result.status, LogEntry.CompensationStatus.APPLIED)
        self.assertFalse(obj.related.filter(pk=other.pk).exists())
