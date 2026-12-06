from datetime import datetime, timedelta, timezone

import freezegun
from django.contrib.auth import get_user_model
from django.db.models.signals import pre_save
from django.http import HttpResponse
from django.test import RequestFactory, TestCase, override_settings

from auditlog.attribution import (
    REASON_AUTHORIZED_REPRESENTATIVE,
    REASON_EXPIRED_SEAT,
    REASON_INDEPENDENT_REAL_NAME,
    SeatCredential,
    attribution_from_source,
)
from auditlog.context import (
    apply_active_attribution_to_kwargs,
    get_active_attribution,
    set_actor,
    set_seat_context,
)
from auditlog.middleware import AuditlogMiddleware
from auditlog import get_logentry_model
from test_app.models import SimpleModel

LogEntry = get_logentry_model()


UTC = timezone.utc
HANDOVER_AT = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
ISSUED_AT = HANDOVER_AT - timedelta(hours=2)
BEFORE_HANDOVER = "2026-12-07 09:59:00Z"
AFTER_HANDOVER = "2026-12-07 10:01:00Z"


class SeatAttributionTestCase(TestCase):
    def setUp(self):
        user_model = get_user_model()
        self.actual_user = user_model.objects.create_user(
            username="actual_login",
            email="actual@example.com",
            password="secret",
        )
        self.representative = user_model.objects.create_user(
            username="duty_representative",
            email="representative@example.com",
            password="secret",
        )
        self.second_actual = user_model.objects.create_user(
            username="nested_login",
            email="nested@example.com",
            password="secret",
        )
        self.second_representative = user_model.objects.create_user(
            username="nested_representative",
            email="nested-rep@example.com",
            password="secret",
        )
        self.seat = SeatCredential(
            seat_id="DUTY-SEAT-07",
            issued_at=ISSUED_AT,
            representative=self.representative,
        )
        self.factory = RequestFactory()

    def test_valid_credential_before_handover_keeps_representative(self):
        with freezegun.freeze_time(BEFORE_HANDOVER):
            with set_seat_context(self.seat, actor=self.actual_user) as decision:
                self.assertEqual(decision.reason, REASON_AUTHORIZED_REPRESENTATIVE)
                obj = SimpleModel.objects.create(text="before handover")

        entry = obj.history.get(action=LogEntry.Action.CREATE)
        self.assertEqual(entry.actor, self.actual_user)
        self.assertEqual(entry.actor_email, self.actual_user.email)
        self.assertEqual(entry.representative, self.representative)
        self.assertEqual(entry.seat_id, "DUTY-SEAT-07")
        self.assertEqual(entry.attribution_reason, REASON_AUTHORIZED_REPRESENTATIVE)
        payload = entry.attribution_data["auditlog_attribution"]
        self.assertEqual(payload["seat_status"], "valid")
        self.assertTrue(payload["representative_attributed"])
        self.assertEqual(payload["reason"], REASON_AUTHORIZED_REPRESENTATIVE)

    def test_expired_credential_after_handover_has_no_representative_attribution(self):
        with freezegun.freeze_time(AFTER_HANDOVER):
            with set_seat_context(self.seat, actor=self.actual_user):
                obj = SimpleModel.objects.create(text="after handover")

        entry = obj.history.get(action=LogEntry.Action.CREATE)
        self.assertEqual(entry.actor, self.actual_user)
        self.assertEqual(entry.actor_email, self.actual_user.email)
        self.assertIsNone(entry.representative)
        self.assertEqual(entry.seat_id, "DUTY-SEAT-07")
        self.assertEqual(entry.attribution_reason, REASON_EXPIRED_SEAT)
        payload = entry.attribution_data["auditlog_attribution"]
        self.assertEqual(payload["seat_status"], "expired")
        self.assertFalse(payload["representative_attributed"])
        self.assertIsNone(
            LogEntry.objects.filter(
                attribution_reason=REASON_EXPIRED_SEAT,
                representative=self.representative,
            ).first()
        )
        self.assertEqual(entry.public_attribution["reason"], REASON_EXPIRED_SEAT)
        self.assertFalse(entry.public_attribution["representative_attributed"])

    def test_same_small_object_is_attributed_on_both_sides_of_handover(self):
        obj = SimpleModel.objects.create(text="same duty object")

        with freezegun.freeze_time(BEFORE_HANDOVER):
            with set_seat_context(self.seat, actor=self.actual_user):
                obj.text = "changed before rotation"
                obj.save()

        with freezegun.freeze_time(AFTER_HANDOVER):
            with set_seat_context(self.seat, actor=self.actual_user):
                obj.text = "changed after rotation"
                obj.save()

        updates = list(obj.history.filter(action=LogEntry.Action.UPDATE).order_by("id"))
        self.assertEqual(len(updates), 2)
        before, after = updates

        self.assertEqual(before.attribution_reason, REASON_AUTHORIZED_REPRESENTATIVE)
        self.assertEqual(before.representative, self.representative)
        self.assertEqual(before.actor, self.actual_user)
        self.assertEqual(before.changes_dict["text"][1], "changed before rotation")

        self.assertEqual(after.attribution_reason, REASON_EXPIRED_SEAT)
        self.assertIsNone(after.representative)
        self.assertEqual(after.actor, self.actual_user)
        self.assertEqual(after.seat_id, "DUTY-SEAT-07")
        self.assertEqual(after.changes_dict["text"][1], "changed after rotation")

    def test_independent_real_name_operation_remains_reviewable(self):
        with set_actor(self.actual_user):
            obj = SimpleModel.objects.create(text="independent operation")
            kwargs = {}
            apply_active_attribution_to_kwargs(kwargs, model=LogEntry)

        self.assertEqual(kwargs["attribution_reason"], REASON_INDEPENDENT_REAL_NAME)
        entry = obj.history.get(action=LogEntry.Action.CREATE)
        self.assertEqual(entry.actor, self.actual_user)
        self.assertEqual(entry.actor_email, self.actual_user.email)
        self.assertIsNone(entry.representative)
        self.assertEqual(entry.seat_id, "")
        self.assertEqual(entry.attribution_reason, REASON_INDEPENDENT_REAL_NAME)
        self.assertEqual(
            entry.attribution_data["auditlog_attribution"]["reason"],
            REASON_INDEPENDENT_REAL_NAME,
        )

        target = SimpleModel.objects.create(text="manager entry target")
        with set_actor(self.actual_user):
            manager_entry = LogEntry.objects.log_create(
                target,
                action=LogEntry.Action.UPDATE,
                changes={"text": ["manager", "manager saved"]},
            )
        self.assertEqual(manager_entry.attribution_reason, REASON_INDEPENDENT_REAL_NAME)
        self.assertEqual(manager_entry.actor, self.actual_user)

    def test_middleware_uses_request_seat_context_and_restores_listeners(self):
        request = self.factory.get("/")
        request.user = self.actual_user
        request.auditlog_seat_credential = self.seat

        def get_response(request):
            SimpleModel.objects.create(text="middleware expired seat")
            return HttpResponse("ok")

        middleware = AuditlogMiddleware(get_response)
        with freezegun.freeze_time(AFTER_HANDOVER):
            response = middleware(request)

        self.assertEqual(response.status_code, 200)
        obj = SimpleModel.objects.get(text="middleware expired seat")
        entry = obj.history.get(action=LogEntry.Action.CREATE)
        self.assertEqual(entry.actor, self.actual_user)
        self.assertEqual(entry.attribution_reason, REASON_EXPIRED_SEAT)
        self.assertIsNone(entry.representative)
        self.assertEqual(entry.seat_id, "DUTY-SEAT-07")
        self.assertFalse(pre_save.has_listeners(LogEntry))

    def test_middleware_records_valid_seat_from_configured_getter(self):
        request = self.factory.get("/")
        request.user = self.actual_user

        def attribution_getter(request):
            return {
                "seat_id": "GETTER-SEAT-02",
                "issued_at": ISSUED_AT.isoformat(),
                "representative_id": self.representative.pk,
            }

        with override_settings(AUDITLOG_ATTRIBUTION_GETTER=attribution_getter):
            source = AuditlogMiddleware._get_attribution_source(request)
            self.assertIsNotNone(source)
            with freezegun.freeze_time(BEFORE_HANDOVER):
                middleware = AuditlogMiddleware(
                    lambda request: (
                        SimpleModel.objects.create(text="getter seat"),
                        HttpResponse("ok"),
                    )[1]
                )
                response = middleware(request)

        self.assertEqual(response.status_code, 200)
        entry = SimpleModel.objects.get(text="getter seat").history.get()
        self.assertEqual(entry.attribution_reason, REASON_AUTHORIZED_REPRESENTATIVE)
        self.assertEqual(entry.representative, self.representative)
        self.assertEqual(entry.seat_id, "GETTER-SEAT-02")

    def test_nested_contexts_restore_each_layer(self):
        outer_seat = SeatCredential(
            seat_id="OUTER-SEAT",
            issued_at=datetime(2026, 12, 7, 7, 0, tzinfo=UTC),
            representative=self.representative,
        )
        inner_seat = SeatCredential(
            seat_id="INNER-SEAT",
            issued_at=datetime(2026, 12, 7, 7, 30, tzinfo=UTC),
            representative=self.second_representative,
        )

        with freezegun.freeze_time("2026-12-07 08:00:00Z"):
            with set_seat_context(outer_seat, actor=self.actual_user) as outer_decision:
                self.assertEqual(outer_decision.seat_id, "OUTER-SEAT")
                outer_obj = SimpleModel.objects.create(text="outer layer")

                with set_actor(self.second_actual):
                    self.assertEqual(
                        get_active_attribution().reason,
                        REASON_INDEPENDENT_REAL_NAME,
                    )
                    inner_actor_obj = SimpleModel.objects.create(text="inner actor")

                self.assertEqual(get_active_attribution().seat_id, "OUTER-SEAT")
                restored_actor_obj = SimpleModel.objects.create(text="restored outer")

                with set_seat_context(inner_seat, actor=self.second_actual):
                    inner_seat_obj = SimpleModel.objects.create(text="inner seat")

                self.assertEqual(get_active_attribution().seat_id, "OUTER-SEAT")
                final_outer_obj = SimpleModel.objects.create(text="final outer")

        self.assertIsNone(get_active_attribution())
        self.assertFalse(pre_save.has_listeners(LogEntry))

        outer_entry = outer_obj.history.get()
        self.assertEqual(outer_entry.actor, self.actual_user)
        self.assertEqual(outer_entry.representative, self.representative)
        self.assertEqual(outer_entry.seat_id, "OUTER-SEAT")

        inner_actor_entry = inner_actor_obj.history.get()
        self.assertEqual(inner_actor_entry.actor, self.second_actual)
        self.assertIsNone(inner_actor_entry.representative)
        self.assertEqual(inner_actor_entry.seat_id, "")
        self.assertEqual(
            inner_actor_entry.attribution_reason, REASON_INDEPENDENT_REAL_NAME
        )

        restored_entry = restored_actor_obj.history.get()
        self.assertEqual(restored_entry.actor, self.actual_user)
        self.assertEqual(restored_entry.representative, self.representative)
        self.assertEqual(restored_entry.seat_id, "OUTER-SEAT")

        inner_seat_entry = inner_seat_obj.history.get()
        self.assertEqual(inner_seat_entry.actor, self.second_actual)
        self.assertEqual(inner_seat_entry.representative, self.second_representative)
        self.assertEqual(inner_seat_entry.seat_id, "INNER-SEAT")

        final_entry = final_outer_obj.history.get()
        self.assertEqual(final_entry.actor, self.actual_user)
        self.assertEqual(final_entry.representative, self.representative)
        self.assertEqual(final_entry.seat_id, "OUTER-SEAT")

    def test_two_hour_boundary_is_expired_at_exact_expiry(self):
        decision = attribution_from_source(
            {
                "seat_id": "BOUNDARY-SEAT",
                "issued_at": ISSUED_AT.isoformat(),
                "representative": self.representative,
            },
            now=HANDOVER_AT,
        )
        self.assertEqual(decision.reason, REASON_EXPIRED_SEAT)
        self.assertIsNone(decision.representative)

        valid_decision = attribution_from_source(
            {
                "seat_id": "BOUNDARY-SEAT",
                "issued_at": ISSUED_AT.isoformat(),
                "representative": self.representative,
            },
            now=HANDOVER_AT - timedelta(microseconds=1),
        )
        self.assertEqual(valid_decision.reason, REASON_AUTHORIZED_REPRESENTATIVE)
        self.assertEqual(valid_decision.representative, self.representative)

    def test_public_payload_contains_no_representative_identity(self):
        decision = attribution_from_source(self.seat, now=BEFORE_HANDOVER)
        payload = decision.public_payload()
        self.assertNotIn("representative", payload)
        self.assertNotIn(self.representative.username, str(payload))
        self.assertEqual(payload["reason"], REASON_AUTHORIZED_REPRESENTATIVE)
