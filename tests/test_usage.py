from __future__ import annotations

import json

import pytest

from marshmallow import Schema, fields, post_dump
from marshmallow.exceptions import UsageError
from marshmallow.usage import (
    AGGREGATE,
    PENDING,
    RESTRICTED,
    clear_aggregates,
    register_aggregate,
)

SECRET = "123-45-6789"


@pytest.fixture(autouse=True)
def clean_aggregate_registry():
    clear_aggregates()
    yield
    clear_aggregates()


@pytest.fixture
def registered_total():
    register_aggregate("approved_total", sources=("approved_amounts",))
    yield


class ContactSchema(Schema):
    phone = fields.Str(usage="internal")
    email = fields.Email(usage="operations")


class SurveySchema(Schema):
    respondent_id = fields.Str(usage="public")
    name = fields.Str(usage="internal")
    ssn = fields.Str(usage="internal", data_key="ssn_display")
    status = fields.Str(usage="operations")
    approved_amounts = fields.List(fields.Int(), usage="internal")
    contacts = fields.Nested(ContactSchema, usage="operations")
    approved_total = fields.Method(
        "get_approved_total",
        usage="operations",
        sources=("approved_amounts",),
        aggregate="approved_total",
    )

    def get_approved_total(self, obj):
        return sum(obj["approved_amounts"])


def survey_data():
    return {
        "respondent_id": "R-1001",
        "name": "Alice",
        "ssn": SECRET,
        "status": "approved",
        "approved_amounts": [120, 80],
        "contacts": {"phone": "555-0100", "email": "alice@example.org"},
    }


def test_internal_export_keeps_original_survey():
    data = survey_data()
    dumped = SurveySchema().dump(data, usage="internal")

    assert dumped["name"] == "Alice"
    assert dumped["ssn_display"] == SECRET
    assert dumped["approved_amounts"] == [120, 80]
    assert dumped["contacts"] == {
        "phone": "555-0100",
        "email": "alice@example.org",
    }


def test_operations_export_publishes_only_approved_statistics(registered_total):
    data = survey_data()
    dumped = SurveySchema().dump(data, usage="operations")

    assert dumped == {
        "respondent_id": "R-1001",
        "status": "approved",
        "approved_total": 200,
        "contacts": {"email": "alice@example.org"},
    }
    assert SECRET not in json.dumps(dumped)
    assert "555-0100" not in json.dumps(dumped)


def test_display_rename_does_not_widen_permission():
    schema = SurveySchema()
    field = schema.fields["ssn"]
    assert field.source == "ssn"

    dumped = schema.dump(survey_data(), usage="operations")
    thread = schema.dump_with_report(survey_data(), usage="operations")[1]

    assert "ssn_display" not in dumped
    assert thread["ssn_display"].status == RESTRICTED
    assert thread["ssn_display"].included is False


def test_nested_children_keep_their_own_permissions():
    dumped = SurveySchema().dump(survey_data(), usage="operations")
    assert dumped["contacts"] == {"email": "alice@example.org"}


def test_attribute_alias_keeps_restricted_source():
    class AliasSchema(Schema):
        ssn = fields.Str(usage="internal")
        display_ssn = fields.Str(
            attribute="ssn",
            data_key="external_name",
            usage="operations",
            dump_only=True,
        )

    dumped = AliasSchema().dump({"ssn": SECRET}, usage="operations")
    report = AliasSchema().usage_report({"ssn": SECRET}, usage="operations")

    assert dumped == {}
    assert report["external_name"].status == RESTRICTED


def test_attribute_alias_without_declared_source_is_pending():
    class AliasSchema(Schema):
        display_ssn = fields.Str(
            attribute="ssn", usage="operations", dump_only=True
        )

    dumped = AliasSchema().dump({"ssn": SECRET}, usage="operations")
    report = AliasSchema().usage_report({"ssn": SECRET}, usage="operations")

    assert dumped == {}
    assert report["display_ssn"].status == PENDING


def test_computed_field_keeps_declared_source():
    class ComputedSchema(Schema):
        ssn = fields.Str(usage="internal")
        status = fields.Str(usage="operations")
        alias = fields.Method(
            "get_alias", usage="operations", sources=("ssn",)
        )
        allowed = fields.Method(
            "get_status", usage="operations", sources=("status",)
        )
        unexplained = fields.Function(
            lambda obj: obj["ssn"], usage="operations"
        )

        def get_alias(self, obj):
            return obj["ssn"]

        def get_status(self, obj):
            return obj["status"]

    data = {"ssn": SECRET, "status": "approved"}
    dumped = ComputedSchema().dump(data, usage="operations")
    report = ComputedSchema().usage_report(data, usage="operations")

    assert dumped == {"status": "approved", "allowed": "approved"}
    assert SECRET not in json.dumps(dumped)
    assert report["alias"].status == RESTRICTED
    assert report["unexplained"].status == PENDING


def test_only_registered_aggregate_changes_publication_eligibility():
    class TotalSchema(Schema):
        amount = fields.Int(usage="internal")
        total = fields.Function(
            lambda obj: obj["amount"],
            usage="operations",
            sources=("amount",),
            aggregate="approved_total",
        )

    unregistered = TotalSchema().dump({"amount": 12}, usage="operations")
    unregistered_report = TotalSchema().usage_report(
        {"amount": 12}, usage="operations"
    )
    assert unregistered == {}
    assert unregistered_report["total"].status == PENDING

    register_aggregate("approved_total", sources=("amount",))
    registered = TotalSchema().dump({"amount": 12}, usage="operations")
    registered_report = TotalSchema().usage_report(
        {"amount": 12}, usage="operations"
    )
    assert registered == {"total": 12}
    assert registered_report["total"].status == AGGREGATE


def test_aggregate_with_mismatched_sources_stays_pending():
    register_aggregate("approved_total", sources=("amount",))

    class TotalSchema(Schema):
        amount = fields.Int(usage="internal")
        other = fields.Int(usage="internal")
        total = fields.Function(
            lambda obj: obj["amount"],
            usage="operations",
            sources=("other",),
            aggregate="approved_total",
        )

    dumped = TotalSchema().dump({"amount": 12, "other": 3}, usage="operations")
    report = TotalSchema().usage_report(
        {"amount": 12, "other": 3}, usage="operations"
    )

    assert dumped == {}
    assert report["total"].status == PENDING


def test_plaintext_constant_is_pending_and_redacted():
    class LeakSchema(Schema):
        ssn = fields.Str(usage="internal")
        note = fields.Constant(
            SECRET, usage="operations", data_key="display_note", dump_only=True
        )
        safe_copy = fields.Str(usage="operations")

    data = {"ssn": SECRET, "safe_copy": SECRET}
    dumped = LeakSchema().dump(data, usage="operations")
    report = LeakSchema().usage_report(data, usage="operations")

    assert dumped == {}
    assert SECRET not in json.dumps(dumped)
    assert report["display_note"].status == PENDING
    assert report["safe_copy"].status in {RESTRICTED, "redacted"}


def test_post_dump_additional_field_is_pending_and_withheld():
    class ExtraSchema(Schema):
        ssn = fields.Str(usage="internal")
        status = fields.Str(usage="operations")

        @post_dump
        def add_extra(self, data, **kwargs):
            data["extra"] = {"plain": SECRET}
            return data

    data = {"ssn": SECRET, "status": "approved"}
    internal = ExtraSchema().dump(data, usage="internal")
    operations, report = ExtraSchema().dump_with_report(
        data, usage="operations"
    )

    assert internal["extra"] == {"plain": SECRET}
    assert "extra" not in operations
    assert report["extra"].status == PENDING


def test_generated_error_context_does_not_leak_restricted_value():
    class ErrorSchema(Schema):
        ssn = fields.Str(usage="internal")
        status = fields.Str(usage="operations")
        broken = fields.Method("fail", usage="operations", sources=("status",))

        def fail(self, obj):
            raise ValueError(f"cannot process status for {obj['ssn']}")

    with pytest.raises(UsageError) as excinfo:
        ErrorSchema().dump({"ssn": SECRET, "status": "approved"}, usage="operations")

    error = excinfo.value
    assert SECRET not in str(error)
    assert "[REDACTED]" in str(error)
    assert error.__context__ is None
    assert error.__cause__ is None
    assert error.data is None
    assert error.valid_data is None


def test_post_dump_error_is_sanitized():
    class ErrorSchema(Schema):
        ssn = fields.Str(usage="internal")
        status = fields.Str(usage="operations")

        @post_dump
        def explode(self, data, **kwargs):
            raise ValueError(f"failure for {SECRET}")

    with pytest.raises(UsageError) as excinfo:
        ErrorSchema().dump({"ssn": SECRET, "status": "approved"}, usage="operations")

    assert SECRET not in str(excinfo.value)
    assert excinfo.value.__context__ is None


def test_schema_level_usage_default_is_inherited():
    class InternalChild(Schema):
        class Meta:
            usage = "internal"

        value = fields.Str()

    class Parent(Schema):
        child = fields.Nested(InternalChild, usage="operations")

    dumped = Parent().dump({"child": {"value": SECRET}}, usage="operations")
    assert dumped == {"child": {}}
    assert SECRET not in json.dumps(dumped)


def test_many_export_filters_each_record(registered_total):
    dumped = SurveySchema().dump(
        [survey_data(), survey_data()], many=True, usage="operations"
    )
    assert len(dumped) == 2
    assert SECRET not in json.dumps(dumped)
    assert dumped[0]["approved_total"] == 200


def test_dumps_forwards_usage_profile(registered_total):
    rendered = SurveySchema().dumps(survey_data(), usage="operations")
    assert SECRET not in rendered
    assert json.loads(rendered)["approved_total"] == 200


def test_legacy_dump_is_unchanged_when_no_profile_is_given():
    legacy = SurveySchema().dump(survey_data())
    assert legacy["ssn_display"] == SECRET
    assert legacy["contacts"]["phone"] == "555-0100"
