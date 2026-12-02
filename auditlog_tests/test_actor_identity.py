import datetime
from datetime import timezone

from django.contrib.auth import get_user_model
from django.test import TestCase

from auditlog import get_logentry_model
from auditlog.identity import (
    ActorIdentityResolver,
    EvidencePriority,
    IdentityResolutionStatus,
    IdentityRevision,
    resolve_actor_identity,
    resolve_log_entry_actor,
)

LogEntry = get_logentry_model()
User = get_user_model()


class ActorIdentityResolutionTest(TestCase):
    def setUp(self):
        self.corrected_at = datetime.datetime(2025, 6, 1, tzinfo=timezone.utc)
        self.before_correction = datetime.datetime(2025, 5, 31, tzinfo=timezone.utc)
        self.after_correction = datetime.datetime(2025, 6, 2, tzinfo=timezone.utc)
        self.wrong_actor = User.objects.create_user(
            username="li-wen-wrong",
            email="li.wen.a@example.com",
            first_name="Li Wen",
        )
        self.correct_actor = User.objects.create_user(
            username="li-wen-correct",
            email="li.wen.b@example.com",
            first_name="Li Wen",
        )
        self.log_entry = LogEntry.objects.create(
            content_type_id=1,
            object_pk="case-1",
            object_repr="Case 1",
            action=LogEntry.Action.UPDATE,
            actor=self.wrong_actor,
            actor_email=self.wrong_actor.email,
            timestamp=self.before_correction,
            additional_data={
                "employee_id": "E-100",
                "actor_name": "Li Wen",
                "actor_user_id": self.wrong_actor.pk,
            },
        )
        self.revisions = [
            {
                "user_id": self.wrong_actor.pk,
                "employee_id": "E-100",
                "display_name": "Li Wen",
                "email": self.wrong_actor.email,
                "valid_from": "2025-01-01T00:00:00Z",
                "valid_to": "2025-06-01T00:00:00Z",
                "notes": "Incorrect temporary binding.",
            },
            {
                "user_id": self.correct_actor.pk,
                "employee_id": "E-100",
                "display_name": "Li Wen",
                "email": self.correct_actor.email,
                "valid_from": "2025-06-01T00:00:00Z",
                "valid_to": None,
                "notes": "Corrected employee number binding.",
            },
        ]

    def test_same_case_before_and_after_correction(self):
        before = resolve_log_entry_actor(
            self.log_entry, self.revisions, self.before_correction, "E-100"
        )
        after = resolve_log_entry_actor(
            self.log_entry, self.revisions, self.after_correction, "E-100"
        )

        self.assertEqual(before.status, IdentityResolutionStatus.RESOLVED)
        self.assertEqual(before.identity.user_id, self.wrong_actor.pk)
        self.assertEqual(after.status, IdentityResolutionStatus.CONFLICTING)
        self.assertEqual(after.identity.user_id, self.correct_actor.pk)
        self.assertEqual(
            after.identity.evidence[0].evidence_type,
            EvidencePriority.IDENTITY_REVISION.name,
        )

    def test_actor_foreign_key_is_preserved_as_lower_priority_conflict_evidence(self):
        result = resolve_log_entry_actor(
            self.log_entry, self.revisions, self.after_correction, "E-100"
        )

        self.assertEqual(result.status, IdentityResolutionStatus.CONFLICTING)
        self.assertEqual(result.identity.user_id, self.correct_actor.pk)
        self.assertEqual(len(result.candidates), 2)
        self.assertEqual(len(result.conflicts), 2)
        self.assertEqual(
            [candidate.user_id for candidate in result.candidates],
            [self.correct_actor.pk, self.wrong_actor.pk],
        )
        self.assertIn(
            EvidencePriority.IDENTITY_REVISION.name,
            [evidence.evidence_type for evidence in result.identity.evidence],
        )
        self.assertIn(
            EvidencePriority.ACTOR_FOREIGN_KEY.name,
            [evidence.evidence_type for evidence in result.candidates[1].evidence],
        )

    def test_deleted_actor_remains_resolvable_from_revision_and_stored_fk(self):
        deleted_pk = self.wrong_actor.pk
        self.wrong_actor.delete()
        self.log_entry.refresh_from_db()

        result = LogEntry.objects.resolve_actor_identity(
            self.log_entry, self.revisions, self.before_correction, "E-100"
        )

        self.assertIsNone(self.log_entry.actor)
        self.assertEqual(result.status, IdentityResolutionStatus.RESOLVED)
        self.assertEqual(result.identity.user_id, deleted_pk)
        evidence_types = [evidence.evidence_type for evidence in result.evidence]
        self.assertIn(EvidencePriority.ACTOR_EMAIL.name, evidence_types)
        self.assertIn(EvidencePriority.LOG_METADATA_NAME.name, evidence_types)

    def test_deleted_actor_remains_conflict_evidence_after_correction(self):
        deleted_pk = self.wrong_actor.pk
        self.wrong_actor.delete()
        self.log_entry.refresh_from_db()

        result = resolve_log_entry_actor(
            self.log_entry, self.revisions, self.after_correction, "E-100"
        )

        self.assertEqual(result.status, IdentityResolutionStatus.CONFLICTING)
        self.assertEqual(result.identity.user_id, self.correct_actor.pk)
        self.assertEqual(
            [candidate.user_id for candidate in result.candidates],
            [self.correct_actor.pk, deleted_pk],
        )

    def test_legacy_log_without_metadata_is_unresolved_when_actor_is_unknown(self):
        self.log_entry.actor = None
        self.log_entry.actor_email = None
        self.log_entry.additional_data = None
        self.log_entry.changes = None
        self.log_entry.save()

        result = resolve_log_entry_actor(
            self.log_entry, self.revisions, self.before_correction
        )

        self.assertEqual(result.status, IdentityResolutionStatus.UNRESOLVED)
        self.assertIsNone(result.identity)
        self.assertEqual(result.candidates, ())

    def test_legacy_text_log_can_support_employee_identifier(self):
        self.log_entry.actor = None
        self.log_entry.actor_email = None
        self.log_entry.additional_data = None
        self.log_entry.changes = None
        self.log_entry.changes_text = "employee_id: None → E-100"
        self.log_entry.save()

        result = resolve_log_entry_actor(
            self.log_entry, self.revisions, self.before_correction, "E-100"
        )

        self.assertEqual(result.status, IdentityResolutionStatus.RESOLVED)
        self.assertEqual(result.identity.user_id, self.wrong_actor.pk)
        self.assertIn(
            EvidencePriority.LOG_METADATA_EMPLOYEE_ID.name,
            [evidence.evidence_type for evidence in result.evidence],
        )

    def test_legacy_text_log_supports_ascii_arrow(self):
        self.log_entry.actor = None
        self.log_entry.actor_email = None
        self.log_entry.additional_data = None
        self.log_entry.changes = None
        self.log_entry.changes_text = "employee_id: None -> E-100"
        self.log_entry.save()

        result = resolve_log_entry_actor(
            self.log_entry, self.revisions, self.before_correction, "E-100"
        )

        self.assertEqual(result.status, IdentityResolutionStatus.RESOLVED)
        self.assertEqual(result.identity.user_id, self.wrong_actor.pk)

    def test_query_accepts_date_and_iso_string(self):
        by_date = resolve_log_entry_actor(
            self.log_entry,
            self.revisions,
            datetime.date(2025, 6, 2),
            "E-100",
        )
        by_string = resolve_log_entry_actor(
            self.log_entry,
            self.revisions,
            "2025-06-02T00:00:00+00:00",
            "E-100",
        )

        self.assertEqual(by_date.identity.user_id, self.correct_actor.pk)
        self.assertEqual(by_string.identity.user_id, self.correct_actor.pk)

    def test_resolve_actor_identity_alias(self):
        result = resolve_actor_identity(
            self.log_entry, self.revisions, self.before_correction, "E-100"
        )

        self.assertEqual(result.identity.user_id, self.wrong_actor.pk)

    def test_identifier_without_log_metadata_still_uses_active_revision(self):
        self.log_entry.actor = None
        self.log_entry.actor_email = None
        self.log_entry.additional_data = None
        self.log_entry.changes = None
        self.log_entry.save()

        result = resolve_log_entry_actor(
            self.log_entry, self.revisions, self.after_correction, "E-100"
        )

        self.assertEqual(result.status, IdentityResolutionStatus.RESOLVED)
        self.assertEqual(result.identity.user_id, self.correct_actor.pk)
        self.assertEqual(result.conflicts, ())

    def test_employee_identifier_does_not_match_email_or_display_name(self):
        self.log_entry.actor = None
        self.log_entry.actor_email = None
        self.log_entry.additional_data = None
        self.log_entry.changes = None
        self.log_entry.save()

        result = resolve_log_entry_actor(
            self.log_entry,
            self.revisions,
            self.after_correction,
            self.correct_actor.email,
        )

        self.assertEqual(result.status, IdentityResolutionStatus.UNRESOLVED)
        self.assertIsNone(result.identity)

    def test_adjacent_validity_periods_have_a_deterministic_boundary(self):
        result = resolve_log_entry_actor(
            self.log_entry, self.revisions, self.corrected_at, "E-100"
        )

        self.assertEqual(result.status, IdentityResolutionStatus.CONFLICTING)
        self.assertEqual(result.identity.user_id, self.correct_actor.pk)
        self.assertEqual(len(result.conflicts), 2)

    def test_overlapping_validity_periods_are_ambiguous(self):
        revisions = [
            IdentityRevision(
                user_id=self.wrong_actor.pk,
                employee_id="E-100",
                display_name="Li Wen",
                valid_from=self.before_correction,
                valid_to=self.after_correction,
            ),
            IdentityRevision(
                user_id=self.correct_actor.pk,
                employee_id="E-100",
                display_name="Li Wen",
                valid_from=self.before_correction,
                valid_to=self.after_correction,
            ),
        ]
        resolver = ActorIdentityResolver(
            revisions=revisions,
            query_at=self.corrected_at,
            identifier="E-100",
        )

        result = resolver.resolve(self.log_entry)

        self.assertEqual(result.status, IdentityResolutionStatus.AMBIGUOUS)
        self.assertIsNone(result.identity)
        self.assertEqual(len(result.candidates), 2)
        self.assertEqual(result.confidence, "low")

    def test_original_log_entry_and_actor_are_not_modified(self):
        original_actor_id = self.log_entry.actor_id
        original_actor_email = self.log_entry.actor_email
        original_additional_data = self.log_entry.additional_data

        resolve_log_entry_actor(
            self.log_entry, self.revisions, self.after_correction, "E-100"
        )
        self.log_entry.refresh_from_db()

        self.assertEqual(self.log_entry.actor_id, original_actor_id)
        self.assertEqual(self.log_entry.actor_email, original_actor_email)
        self.assertEqual(self.log_entry.additional_data, original_additional_data)
