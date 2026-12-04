import json
from decimal import Decimal

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.contrib.contenttypes.models import ContentType
from django.core.management import call_command
from django.template.loader import render_to_string
from django.test import Client, RequestFactory, TestCase, override_settings
from django.urls import reverse
from test_app.models import RestrictedAmountModel

from auditlog import get_logentry_model
from auditlog.filters import build_range_bucket_filters
from auditlog.ranges import (
    MISSING_BUCKET_KEY,
    backfill_range_projections,
    filter_by_range_bucket,
    get_range_view,
)
from auditlog.render import get_field_verbose_name, render_logentry_changes_html

User = get_user_model()
LogEntry = get_logentry_model()
RESTRICTED_RANGE_PERMISSION = "test_app.view_range_exact"


class RangeProjectionTest(TestCase):
    def setUp(self):
        self.client = Client()
        self.log_entry_ct = ContentType.objects.get_for_model(LogEntry)
        self.amount_ct = ContentType.objects.get_for_model(RestrictedAmountModel)

        self.normal_user = User.objects.create_user(
            username="range_normal",
            password="test-password",
            is_staff=True,
            is_active=True,
        )
        self.admin_user = User.objects.create_superuser(
            username="range_admin",
            password="test-password",
            email="admin@example.com",
        )
        self.restricted_admin = User.objects.create_user(
            username="range_restricted_admin",
            password="test-password",
            is_staff=True,
            is_active=True,
        )

        view_codename = f"view_{LogEntry._meta.model_name}"
        view_permission, _ = Permission.objects.get_or_create(
            content_type=self.log_entry_ct,
            codename=view_codename,
            defaults={"name": f"Can view {LogEntry._meta.verbose_name}"},
        )
        range_permission, _ = Permission.objects.get_or_create(
            content_type=self.amount_ct,
            codename="view_range_exact",
            defaults={"name": "Can view exact range values"},
        )
        self.normal_user.user_permissions.add(view_permission)
        self.restricted_admin.user_permissions.add(
            view_permission,
            range_permission,
        )

        self.changelist_url = reverse(
            f"admin:{LogEntry._meta.app_label}_{LogEntry._meta.model_name}_changelist"
        )
        self.bucket_filter = next(
            filter_class
            for filter_class in build_range_bucket_filters()
            if filter_class.range_model_name == "restrictedamountmodel"
            and filter_class.range_field == "amount"
        )

    def make_amount_change(self, label, amount):
        obj = RestrictedAmountModel.objects.create(
            label=label,
            amount=Decimal("0.00"),
        )
        obj.amount = Decimal(amount)
        obj.save()
        entry = (
            obj.history.filter(action=LogEntry.Action.UPDATE).order_by("-id").first()
        )
        return obj, entry

    def make_legacy_entry(self):
        entry = LogEntry.objects.create(
            content_type=self.amount_ct,
            object_pk="legacy-amount",
            object_repr="legacy amount",
            action=LogEntry.Action.UPDATE,
            changes={"amount": ["900.00", "950.00"]},
        )
        LogEntry.objects.filter(pk=entry.pk).update(range_projections=None)
        entry.refresh_from_db()
        return entry

    def test_adjacent_amounts_share_explicit_bucket_projection(self):
        _, first_entry = self.make_amount_change("first", "1000.00")
        _, second_entry = self.make_amount_change("second", "1001.00")

        first_projection = first_entry.range_projections["amount"]
        second_projection = second_entry.range_projections["amount"]

        self.assertEqual(first_projection["bucket"], "1000_to_10000")
        self.assertEqual(second_projection["bucket"], "1000_to_10000")
        self.assertEqual(first_projection, second_projection)
        self.assertEqual(first_projection["label"], "1,000.00–10,000.00")
        self.assertNotIn("1000.00", json.dumps(first_projection))
        self.assertNotIn("1001.00", json.dumps(second_projection))

        first_view = get_range_view(first_entry, "amount", self.normal_user)
        second_view = get_range_view(second_entry, "amount", self.normal_user)
        self.assertEqual(first_view, second_view)
        self.assertEqual(first_view["access"], "range")

    def test_bucket_query_uses_projection_and_legacy_has_fixed_bucket(self):
        _, first_entry = self.make_amount_change("first", "1000.00")
        _, second_entry = self.make_amount_change("second", "1001.00")
        legacy_entry = self.make_legacy_entry()

        bucket_queryset = filter_by_range_bucket(
            LogEntry.objects,
            "amount",
            "1000_to_10000",
            app_label="test_app",
            model_name="restrictedamountmodel",
        )
        self.assertSetEqual(
            set(bucket_queryset.values_list("pk", flat=True)),
            {first_entry.pk, second_entry.pk},
        )

        missing_queryset = filter_by_range_bucket(
            LogEntry.objects.filter(action=LogEntry.Action.UPDATE),
            "amount",
            MISSING_BUCKET_KEY,
            app_label="test_app",
            model_name="restrictedamountmodel",
        )
        self.assertListEqual(
            list(missing_queryset.values_list("pk", flat=True)),
            [legacy_entry.pk],
        )

        updated = backfill_range_projections(
            LogEntry.objects.filter(pk=legacy_entry.pk)
        )
        self.assertEqual(updated, 1)
        legacy_entry.refresh_from_db()
        self.assertEqual(
            legacy_entry.range_projections["amount"]["bucket"],
            "lt_1000",
        )
        self.assertEqual(
            list(
                filter_by_range_bucket(
                    LogEntry.objects.filter(action=LogEntry.Action.UPDATE),
                    "amount",
                    MISSING_BUCKET_KEY,
                    app_label="test_app",
                    model_name="restrictedamountmodel",
                ).values_list("pk", flat=True)
            ),
            [],
        )

    def test_backfill_command_rebuilds_missing_projections(self):
        legacy_entry = self.make_legacy_entry()
        call_command("auditlogbackfillranges")
        legacy_entry.refresh_from_db()
        self.assertIsNotNone(legacy_entry.range_projections)
        self.assertEqual(
            legacy_entry.range_projections["amount"]["bucket"],
            "lt_1000",
        )

    def test_normal_user_cannot_bypass_buckets_with_raw_change_lookups(self):
        _, second_entry = self.make_amount_change("second", "1001.00")

        denied_client = Client(raise_request_exception=False)
        denied_client.force_login(self.normal_user)
        denied_response = denied_client.get(
            self.changelist_url,
            {"changes__amount__1": "1001.00"},
        )
        self.assertEqual(denied_response.status_code, 400)
        legacy_text_response = denied_client.get(
            self.changelist_url,
            {"changes_text__contains": "1001"},
        )
        self.assertEqual(legacy_text_response.status_code, 400)

        self.client.force_login(self.normal_user)
        search_response = self.client.get(
            self.changelist_url,
            {"q": "1001.00"},
        )
        self.assertEqual(search_response.status_code, 200)
        self.assertEqual(
            search_response.context_data["cl"].queryset.count(),
            0,
        )

        self.client.force_login(self.admin_user)
        raw_response = self.client.get(
            self.changelist_url,
            {"changes__amount__1": "1001.00"},
        )
        self.assertEqual(raw_response.status_code, 200)
        self.assertListEqual(
            list(raw_response.context_data["cl"].queryset.values_list("pk", flat=True)),
            [second_entry.pk],
        )

    def test_normal_render_is_identical_while_admin_sees_difference(self):
        _, first_entry = self.make_amount_change("first", "1000.00")
        _, second_entry = self.make_amount_change("second", "1001.00")
        legacy_entry = self.make_legacy_entry()

        normal_first_html = render_logentry_changes_html(first_entry, self.normal_user)
        normal_second_html = render_logentry_changes_html(
            second_entry, self.normal_user
        )
        self.assertEqual(normal_first_html, normal_second_html)
        self.assertIn("1,000.00–10,000.00", normal_first_html)
        self.assertNotIn("1000.00", normal_first_html)
        self.assertNotIn("1001.00", normal_second_html)
        self.assertNotIn(">0.00<", normal_first_html)

        legacy_html = render_logentry_changes_html(legacy_entry, self.normal_user)
        self.assertIn("Range unavailable for legacy record", legacy_html)
        self.assertNotIn("950.00", legacy_html)

        admin_first_html = render_logentry_changes_html(first_entry, self.admin_user)
        admin_second_html = render_logentry_changes_html(second_entry, self.admin_user)
        self.assertIn("0.00", admin_first_html)
        self.assertIn("1000.00", admin_first_html)
        self.assertIn("0.00", admin_second_html)
        self.assertIn("1001.00", admin_second_html)
        self.assertNotIn("1001.00", admin_first_html)

        with override_settings(
            AUDITLOG_RESTRICTED_RANGE_PERMISSION=RESTRICTED_RANGE_PERMISSION
        ):
            restricted_admin_html = render_logentry_changes_html(
                second_entry,
                self.restricted_admin,
            )
            self.assertIn("1001.00", restricted_admin_html)

        verbose_name = get_field_verbose_name(first_entry, "amount")
        normal_display = first_entry.changes_display_dict_for_user(self.normal_user)
        second_normal_display = second_entry.changes_display_dict_for_user(
            self.normal_user
        )
        self.assertEqual(
            normal_display[verbose_name],
            ["1,000.00–10,000.00", "1,000.00–10,000.00"],
        )
        self.assertEqual(
            second_normal_display[verbose_name],
            normal_display[verbose_name],
        )
        self.assertNotIn("amount", normal_display)
        self.assertNotIn("amount", second_normal_display)
        admin_display = first_entry.changes_display_dict_for_user(self.admin_user)
        self.assertEqual(admin_display[verbose_name], ["0.00", "1000.00"])

    def test_entry_detail_template_authorization_context(self):
        _, first_entry = self.make_amount_change("first", "1000.00")
        request_factory = RequestFactory()

        normal_request = request_factory.get("/")
        normal_request.user = self.normal_user
        normal_html = render_to_string(
            "auditlog/entry_detail.html",
            {"entry": first_entry, "request": normal_request},
        )
        self.assertIn("1,000.00–10,000.00", normal_html)
        self.assertNotIn("1000.00", normal_html)

        admin_request = request_factory.get("/")
        admin_request.user = self.admin_user
        admin_html = render_to_string(
            "auditlog/entry_detail.html",
            {"entry": first_entry, "request": admin_request},
        )
        self.assertIn("0.00", admin_html)
        self.assertIn("1000.00", admin_html)

    def test_admin_changelist_bucket_filter_and_authorized_exact_query(self):
        _, first_entry = self.make_amount_change("first", "1000.00")
        _, second_entry = self.make_amount_change("second", "1001.00")
        self.make_legacy_entry()
        bucket_parameter = self.bucket_filter.parameter_name

        self.client.force_login(self.normal_user)
        response = self.client.get(
            self.changelist_url,
            {bucket_parameter: "1000_to_10000"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context_data["cl"].queryset.count(), 2)
        normal_content = response.content.decode()
        self.assertIn("1,000.00–10,000.00", normal_content)
        self.assertNotIn("1000.00", normal_content)
        self.assertNotIn("1001.00", normal_content)

        generic_response = self.client.get(
            self.changelist_url,
            {"change_range": "1000_to_10000"},
        )
        self.assertEqual(generic_response.status_code, 200)
        self.assertEqual(
            generic_response.context_data["cl"].queryset.count(),
            2,
        )
        encoded_generic_response = self.client.get(
            self.changelist_url,
            {"change_range": ("test_app.restrictedamountmodel.amount:1000_to_10000")},
        )
        self.assertEqual(encoded_generic_response.status_code, 200)
        self.assertEqual(
            encoded_generic_response.context_data["cl"].queryset.count(),
            2,
        )

        exact_response = self.client.get(
            self.changelist_url,
            {"exact_change": "test_app.restrictedamountmodel.amount=1001.00"},
        )
        self.assertEqual(
            exact_response.status_code,
            200,
            msg=exact_response.get("Location", ""),
        )
        self.assertEqual(
            exact_response.context_data["cl"].queryset.count(),
            LogEntry.objects.count(),
        )

        self.client.force_login(self.admin_user)
        admin_bucket_response = self.client.get(
            self.changelist_url,
            {bucket_parameter: "1000_to_10000"},
        )
        self.assertEqual(admin_bucket_response.status_code, 200)
        admin_content = admin_bucket_response.content.decode()
        self.assertIn("1000.00", admin_content)
        self.assertIn("1001.00", admin_content)

        exact_response = self.client.get(
            self.changelist_url,
            {
                "exact_change": "test_app.restrictedamountmodel.amount=1001.00",
            },
        )
        self.assertEqual(exact_response.status_code, 200)
        self.assertListEqual(
            list(
                exact_response.context_data["cl"].queryset.values_list("pk", flat=True)
            ),
            [second_entry.pk],
        )

        with override_settings(
            AUDITLOG_RESTRICTED_RANGE_PERMISSION=RESTRICTED_RANGE_PERMISSION
        ):
            self.client.force_login(self.restricted_admin)
            restricted_exact_response = self.client.get(
                self.changelist_url,
                {
                    "exact_change": "test_app.restrictedamountmodel.amount=1001.00",
                },
            )
            self.assertEqual(restricted_exact_response.status_code, 200)
            self.assertListEqual(
                list(
                    restricted_exact_response.context_data["cl"].queryset.values_list(
                        "pk", flat=True
                    )
                ),
                [second_entry.pk],
            )
