import pytest

from marshmallow import (
    Schema,
    ValidationError,
    fields,
    post_load,
    pre_load,
    validates,
    validates_schema,
)
from marshmallow.experimental.validation_context import ValidationContext


PUBLIC_CODES = {"approved-code"}


def public_code_validator(value):
    if value not in PUBLIC_CODES:
        raise ValidationError("Unknown public code.")


def internal_code_validator(value):
    if value in PUBLIC_CODES:
        return
    field_context = ValidationContext.get(None)
    if field_context is None:
        raise ValidationError("Internal check unavailable.")
    if not field_context.has_query:
        raise ValidationError("Internal check unavailable.")
    if field_context.query(value) is not True:
        raise ValidationError("Internal code check failed.")


def test_field_validator_receives_only_its_field_lookup():
    seen = []

    def lookup(value):
        seen.append(value)
        return value == "archived-code"

    class ApprovalSchema(Schema):
        code = fields.Str(validate=internal_code_validator)

        def reject_other_lookup(value):
            field_context = ValidationContext.get()
            if field_context.has_query:
                pytest.fail("Other field received an internal lookup")

        other = fields.Str(validate=reject_other_lookup)

    schema = ApprovalSchema()
    result = schema.load(
        {"code": "archived-code", "other": "public-value"},
        validation_context={"code": lookup},
    )

    assert result == {"code": "archived-code", "other": "public-value"}
    assert seen == ["archived-code"]


def test_decorated_field_validator_receives_only_its_field_lookup():
    class ApprovalSchema(Schema):
        code = fields.Str()
        other = fields.Str()

        @validates("code")
        def validate_code(self, value, **kwargs):
            field_context = ValidationContext.get()
            if field_context.query(value) is not True:
                raise ValidationError("Internal code check failed.")

        @validates("other")
        def validate_other(self, value, **kwargs):
            field_context = ValidationContext.get()
            if field_context.has_query:
                raise ValidationError("Other field received an internal lookup.")

    result = ApprovalSchema().load(
        {"code": "archived-code", "other": "public-value"},
        validation_context={"code": lambda value: value == "archived-code"},
    )

    assert result == {"code": "archived-code", "other": "public-value"}


def test_validation_context_is_unavailable_outside_field_validation():
    captured = []

    class ApprovalSchema(Schema):
        code = fields.Str(validate=internal_code_validator)

        @pre_load
        def capture_pre_load_context(self, data, **kwargs):
            captured.append(("pre_load", ValidationContext.get(None)))
            return data

        @validates_schema
        def capture_schema_context(self, data, **kwargs):
            captured.append(("schema", ValidationContext.get(None)))

        @post_load
        def capture_post_load_context(self, data, **kwargs):
            captured.append(("post_load", ValidationContext.get(None)))
            return data

    result = ApprovalSchema().load(
        {"code": "archived-code"},
        validation_context={"code": lambda value: True},
    )
    assert result == {"code": "archived-code"}
    assert captured == [
        ("pre_load", None),
        ("schema", None),
        ("post_load", None),
    ]


def test_saved_field_context_cannot_be_used_after_validation():
    saved_contexts = []

    def capture_context(value):
        saved_contexts.append(ValidationContext.get())

    class ApprovalSchema(Schema):
        code = fields.Str(validate=capture_context)

    ApprovalSchema().load(
        {"code": "archived-code"},
        validation_context={"code": lambda value: True},
    )

    assert len(saved_contexts) == 1
    with pytest.raises(LookupError, match="only available during field validation"):
        saved_contexts[0].query("archived-code")


def test_saved_field_context_cannot_be_reactivated_with_another_lookup():
    saved_contexts = []

    def capture_context(value):
        saved_contexts.append(ValidationContext.get())

    class ApprovalSchema(Schema):
        code = fields.Str(validate=capture_context)
        other = fields.Str(
            validate=lambda value: saved_contexts[0].__enter__()
            or saved_contexts[0].query(value)
        )

    with pytest.raises(LookupError, match="cannot be reused"):
        ApprovalSchema().load(
            {"code": "archived-code", "other": "public-value"},
            validation_context={"code": lambda value: True},
        )


def test_public_validator_still_works_without_internal_lookup():
    class ApprovalSchema(Schema):
        code = fields.Str(validate=[public_code_validator, internal_code_validator])

    schema = ApprovalSchema()

    assert schema.load({"code": "approved-code"}) == {"code": "approved-code"}
    with pytest.raises(ValidationError) as exc_info:
        schema.load({"code": "archived-code"})
    assert exc_info.value.messages == {
        "code": ["Unknown public code.", "Internal check unavailable."]
    }


def test_many_skips_internal_check_without_approving_each_item():
    class ApprovalSchema(Schema):
        code = fields.Str(validate=internal_code_validator)

    with pytest.raises(ValidationError) as exc_info:
        ApprovalSchema().load(
            [{"code": "archived-code"}, {"code": "other-archived-code"}],
            many=True,
        )

    assert exc_info.value.messages == {
        0: {"code": ["Internal check unavailable."]},
        1: {"code": ["Internal check unavailable."]},
    }


def test_many_lookup_is_called_with_the_current_item_index():
    indices = []

    def lookup(value):
        indices.append(ValidationContext.get().index)
        return True

    class ApprovalSchema(Schema):
        code = fields.Str(validate=internal_code_validator)

    result = ApprovalSchema().load(
        [{"code": "one"}, {"code": "two"}],
        many=True,
        validation_context={"code": lookup},
    )

    assert result == [{"code": "one"}, {"code": "two"}]
    assert indices == [0, 1]


def test_list_field_lookup_receives_each_element_index():
    indices = []

    def lookup(value):
        indices.append(ValidationContext.get().index)
        return True

    class ApprovalSchema(Schema):
        codes = fields.List(fields.Str(validate=internal_code_validator))

    result = ApprovalSchema().load(
        {"codes": ["one", "two"]},
        validation_context={"codes": lookup},
    )

    assert result == {"codes": ["one", "two"]}
    assert indices == [0, 1]


def test_nested_field_lookup_is_scoped_by_dotted_path():
    class InnerSchema(Schema):
        code = fields.Str(validate=internal_code_validator)

    class OuterSchema(Schema):
        item = fields.Nested(InnerSchema)

    result = OuterSchema().load(
        {"item": {"code": "archived-code"}},
        validation_context={"item.code": lambda value: value == "archived-code"},
    )

    assert result == {"item": {"code": "archived-code"}}


def test_nested_schema_validator_cannot_read_field_lookup():
    class InnerSchema(Schema):
        code = fields.Str(validate=internal_code_validator)
        seen_schema_contexts = []

        @validates_schema
        def reject_schema_access(self, data, **kwargs):
            self.seen_schema_contexts.append(ValidationContext.get(None))

    class OuterSchema(Schema):
        item = fields.Nested(InnerSchema)

    result = OuterSchema().load(
        {"item": {"code": "archived-code"}},
        validation_context={"item.code": lambda value: True},
    )
    assert result == {"item": {"code": "archived-code"}}
    assert InnerSchema.seen_schema_contexts == [None]


def test_validate_reports_only_currently_checkable_field_error():
    public_errors = []

    def collect_public_error(value):
        try:
            public_code_validator(value)
        except ValidationError as error:
            public_errors.extend(error.messages)

    class ApprovalSchema(Schema):
        code = fields.Str(validate=[collect_public_error, internal_code_validator])

    errors = ApprovalSchema().validate({"code": "archived-code"})

    assert public_errors == ["Unknown public code."]
    assert errors == {"code": ["Internal check unavailable."]}
