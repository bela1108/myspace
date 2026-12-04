"""Compliance short form with source-aware deserialization.

Both requests below produce the same final ``approval_code``.  The client may
not supply that field; only the internally normalized request may persist it.

Run with::

    python examples/compliance_provenance.py
"""

from marshmallow import Schema, Source, fields, pre_load
from marshmallow.exceptions import ValidationError


class ComplianceSchema(Schema):
    class Meta:
        track_sources = True
        source_policy = {
            "approval_code": (Source.CONSTANT,),
            "risk_level": (Source.DERIVED,),
        }

    applicant = fields.Str(required=True)
    amount = fields.Int(required=True)
    approval_code = fields.Str()
    risk_level = fields.Str(source=Source.DERIVED)

    @pre_load
    def normalize_form(self, data, **kwargs):
        data = dict(data)
        # Internal fields are filled in only when the client did not supply
        # them.  Supplying them from the client is rejected by source policy.
        data.setdefault("approval_code", "AP-42")
        data["risk_level"] = "low" if data["amount"] < 1000 else "high"
        return data


def main() -> None:
    schema = ComplianceSchema()

    client_request = {
        "applicant": "Alice",
        "amount": 100,
        "approval_code": "AP-42",
    }
    internal_request = {"applicant": "Alice", "amount": 100}

    print("Client supplied approval_code:")
    print("  errors:", schema.validate(client_request))
    try:
        schema.load(client_request)
    except ValidationError as error:
        print("  load rejected:", error.messages["approval_code"][0])

    print("\nSame approval_code supplied by the normalization hook:")
    loaded = schema.load(internal_request)
    print("  loaded:", dict(loaded))
    for key, provenance in loaded.iter_sources():
        print(f"  {key}: {provenance.describe()}")

    print("\nThe final value is identical in both requests:")
    print("  client value:  AP-42")
    print("  internal value:", loaded["approval_code"])
    print("  only the internal request passes because its source is 'constant'.")


if __name__ == "__main__":
    main()
