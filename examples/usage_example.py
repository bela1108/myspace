"""Internal and operations exports of the same survey record.

Run with:

    python examples/usage_example.py
"""

import json

from marshmallow import Schema, fields, post_dump
from marshmallow.usage import register_aggregate


register_aggregate(
    "approved_total",
    sources=("approved_amounts",),
    usages=("operations",),
)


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
    alias_ssn = fields.Str(
        attribute="ssn",
        data_key="display_ssn",
        usage="operations",
        dump_only=True,
    )
    plaintext_note = fields.Constant(
        "123-45-6789",
        data_key="note",
        usage="operations",
        dump_only=True,
    )

    def get_approved_total(self, obj):
        return sum(obj["approved_amounts"])

    @post_dump
    def attach_audit_note(self, data, **kwargs):
        data["audit_note"] = "reviewed by security"
        return data


def _main():
    record = {
        "respondent_id": "R-1001",
        "name": "Alice",
        "ssn": "123-45-6789",
        "status": "approved",
        "approved_amounts": [120, 80],
        "contacts": {
            "phone": "555-0100",
            "email": "alice@example.org",
        },
    }
    schema = SurveySchema()

    print("internal export")
    print(json.dumps(schema.dump(record, usage="internal"), indent=2))

    print("operations export")
    operations, report = schema.dump_with_report(record, usage="operations")
    print(json.dumps(operations, indent=2))
    print("pending review")
    print(json.dumps(list(report.pending()), indent=2))


if __name__ == "__main__":
    _main()
