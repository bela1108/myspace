import pytest

from marshmallow import (
    Schema,
    Source,
    SourcedDict,
    SourcedValue,
    ValidationError,
    fields,
    post_load,
    pre_load,
)


class TestFieldSourceValidation:
    def test_equal_values_differing_only_by_source_have_different_outcomes(self):
        class ComplianceSchema(Schema):
            class Meta:
                track_sources = True

            applicant = fields.Str(required=True)
            approval_code = fields.Str(allowed_sources=Source.CONSTANT)

            @pre_load
            def fill_internal_fields(self, data, **kwargs):
                data = dict(data)
                data.setdefault("approval_code", "AP-42")
                return data

        schema = ComplianceSchema()
        from_input = {"applicant": "Alice", "approval_code": "AP-42"}
        from_internal = {"applicant": "Alice"}

        assert schema.validate(from_input) == {
            "approval_code": [
                "Field may not be loaded from 'input' source. Allowed sources: "
                "'constant'. A value is rejected based on its provenance, even "
                "when it is equal to an internally supplied value."
            ]
        }
        loaded = schema.load(from_internal)
        assert loaded == {"applicant": "Alice", "approval_code": "AP-42"}
        assert loaded.source_of("approval_code").describe() == (
            "source=constant, field='approval_code', data_key='approval_code'"
        )

    def test_same_value_from_input_is_rejected(self):
        class ComplianceSchema(Schema):
            class Meta:
                track_sources = True

            applicant = fields.Str(required=True)
            approval_code = fields.Str(allowed_sources=Source.CONSTANT)

            @pre_load
            def fill_internal_fields(self, data, **kwargs):
                data = dict(data)
                data.setdefault("approval_code", "AP-42")
                return data

        schema = ComplianceSchema()
        submitted = {"applicant": "Alice", "approval_code": "AP-42"}

        assert schema.validate(submitted) == {
            "approval_code": [
                "Field may not be loaded from 'input' source. Allowed sources: "
                "'constant'. A value is rejected based on its provenance, even "
                "when it is equal to an internally supplied value."
            ]
        }

    def test_same_value_from_internal_constant_can_be_persisted(self):
        class ComplianceSchema(Schema):
            class Meta:
                track_sources = True

            applicant = fields.Str(required=True)
            approval_code = fields.Str(allowed_sources=Source.CONSTANT)

            @pre_load
            def fill_internal_fields(self, data, **kwargs):
                data = dict(data)
                data.setdefault("approval_code", "AP-42")
                return data

        schema = ComplianceSchema()
        loaded = schema.load({"applicant": "Alice"})

        assert loaded == {"applicant": "Alice", "approval_code": "AP-42"}
        assert isinstance(loaded, SourcedDict)
        assert loaded.source_for("applicant") is Source.INPUT
        assert loaded.source_for("approval_code") is Source.CONSTANT

    def test_policy_is_enforced_without_returning_sources(self):
        class ComplianceSchema(Schema):
            applicant = fields.Str(required=True)
            approval_code = fields.Str(allowed_sources="constant")

            @pre_load
            def fill_internal_fields(self, data, **kwargs):
                data = dict(data)
                data.setdefault("approval_code", "AP-42")
                return data

        schema = ComplianceSchema()
        loaded = schema.load({"applicant": "Alice"})

        assert type(loaded) is dict
        with pytest.raises(ValidationError) as excinfo:
            schema.load({"applicant": "Alice", "approval_code": "AP-42"})
        assert excinfo.value.messages["approval_code"]

    def test_multiple_allowed_sources(self):
        class ComplianceSchema(Schema):
            applicant = fields.Str(required=True)
            approval_code = fields.Str(
                allowed_sources=(Source.CONSTANT, Source.DERIVED)
            )

            @pre_load
            def fill_internal_fields(self, data, **kwargs):
                data = dict(data)
                data.setdefault("approval_code", "AP-42")
                return data

        schema = ComplianceSchema()
        assert schema.load({"applicant": "Alice"})["approval_code"] == "AP-42"

    def test_schema_wide_source_policy(self):
        class ComplianceSchema(Schema):
            class Meta:
                source_policy = {"approval_code": (Source.CONSTANT,)}

            applicant = fields.Str(required=True)
            approval_code = fields.Str()

            @pre_load
            def fill_internal_fields(self, data, **kwargs):
                data = dict(data)
                data.setdefault("approval_code", "AP-42")
                return data

        schema = ComplianceSchema()
        assert schema.load({"applicant": "Alice"})["approval_code"] == "AP-42"
        with pytest.raises(ValidationError):
            schema.load({"applicant": "Alice", "approval_code": "AP-42"})

    def test_constant_field_is_constant_even_if_submitted(self):
        class ComplianceSchema(Schema):
            applicant = fields.Str(required=True)
            approval_code = fields.Constant("AP-42", allowed_sources=Source.CONSTANT)

        schema = ComplianceSchema()
        loaded = schema.load({"applicant": "Alice", "approval_code": "client-supplied"})

        assert loaded["approval_code"] == "AP-42"

    def test_load_default_is_constant(self):
        class ComplianceSchema(Schema):
            applicant = fields.Str(required=True)
            approval_code = fields.Str(
                load_default="AP-42", allowed_sources=Source.CONSTANT
            )

        schema = ComplianceSchema()
        assert schema.load({"applicant": "Alice"})["approval_code"] == "AP-42"

    def test_declared_derived_source(self):
        class ComplianceSchema(Schema):
            class Meta:
                track_sources = True

            amount = fields.Int(required=True)
            risk_level = fields.Str(source=Source.DERIVED)

            @pre_load
            def derive_risk(self, data, **kwargs):
                data = dict(data)
                data["risk_level"] = "low" if data["amount"] < 1000 else "high"
                return data

        loaded = ComplianceSchema().load({"amount": 100})

        assert loaded["risk_level"] == "low"
        assert loaded.source_for("risk_level") is Source.DERIVED

    def test_sourced_value_marks_derived_explicitly(self):
        class ComplianceSchema(Schema):
            amount = fields.Int(required=True)
            risk_level = fields.Str(allowed_sources=Source.DERIVED)

            @pre_load
            def derive_risk(self, data, **kwargs):
                data = dict(data)
                level = "low" if data["amount"] < 1000 else "high"
                data["risk_level"] = SourcedValue(level, Source.DERIVED)
                return data

        loaded = ComplianceSchema().load({"amount": 100}, return_sources=True)

        assert loaded["risk_level"] == "low"
        assert loaded.source_for("risk_level") is Source.DERIVED


class TestRenamedAndNestedSources:
    def test_pre_load_rename_keeps_input_origin(self):
        class ComplianceSchema(Schema):
            class Meta:
                track_sources = True

            approval_code = fields.Str(
                allowed_sources=Source.INPUT, attribute="internal_code"
            )

            @pre_load
            def rename(self, data, **kwargs):
                data = dict(data)
                data["approval_code"] = data.pop("client_code")
                return data

        loaded = ComplianceSchema().load({"client_code": "AP-42"})
        provenance = loaded.source_of("internal_code")

        assert provenance.source is Source.INPUT
        assert provenance.name == "approval_code"
        assert provenance.data_key == "approval_code"
        assert provenance.origin == "client_code"
        assert loaded["internal_code"] == "AP-42"

    def test_multi_stage_rename_keeps_input_origin(self):
        class ComplianceSchema(Schema):
            class Meta:
                track_sources = True

            approval_code = fields.Str(
                allowed_sources=Source.INPUT, data_key="final_code"
            )

            @pre_load
            def first_rename(self, data, **kwargs):
                data = dict(data)
                data["intermediate_code"] = data.pop("client_code")
                return data

            @pre_load
            def second_rename(self, data, **kwargs):
                data = dict(data)
                data["final_code"] = data.pop("intermediate_code")
                return data

        loaded = ComplianceSchema().load({"client_code": "AP-42"})
        provenance = loaded.source_of("approval_code")

        assert provenance.source is Source.INPUT
        assert provenance.origin == "client_code"

    def test_renamed_internal_value_is_not_treated_as_input(self):
        class ComplianceSchema(Schema):
            approval_code = fields.Str(allowed_sources=Source.CONSTANT)

            @pre_load
            def fill_and_rename(self, data, **kwargs):
                data = dict(data)
                data["approval_code"] = "AP-42"
                return data

        assert ComplianceSchema().load({})["approval_code"] == "AP-42"

    def test_nested_sources_are_preserved(self):
        class DetailSchema(Schema):
            code = fields.Str(allowed_sources=Source.CONSTANT)

            @pre_load
            def fill_code(self, data, **kwargs):
                data = dict(data)
                data.setdefault("code", "D-1")
                return data

        class ComplianceSchema(Schema):
            class Meta:
                track_sources = True

            applicant = fields.Str(required=True)
            detail = fields.Nested(DetailSchema)

        loaded = ComplianceSchema().load({"applicant": "Alice", "detail": {}})

        assert isinstance(loaded["detail"], SourcedDict)
        assert loaded["detail"].source_for("code") is Source.CONSTANT
        assert loaded.source_for("detail") is Source.INPUT

    def test_nested_injected_constants_keep_constant_origin(self):
        class DetailSchema(Schema):
            code = fields.Str(allowed_sources=Source.CONSTANT)

        class ComplianceSchema(Schema):
            applicant = fields.Str(required=True)
            detail = fields.Nested(DetailSchema)

            @pre_load
            def add_detail(self, data, **kwargs):
                data = dict(data)
                data["detail"] = {"code": "D-1"}
                return data

        assert ComplianceSchema().load({"applicant": "Alice"})["detail"] == {
            "code": "D-1"
        }

    def test_nested_meta_track_sources_is_honored(self):
        class DetailSchema(Schema):
            class Meta:
                track_sources = True

            code = fields.Str()

        class ComplianceSchema(Schema):
            detail = fields.Nested(DetailSchema)

        loaded = ComplianceSchema().load({"detail": {"code": "D-1"}})

        assert isinstance(loaded["detail"], SourcedDict)
        assert loaded["detail"].source_for("code") is Source.INPUT

    def test_list_of_nested_keeps_child_sources(self):
        class DetailSchema(Schema):
            code = fields.Str(allowed_sources=Source.CONSTANT)

            @pre_load
            def fill_code(self, data, **kwargs):
                data = dict(data)
                data.setdefault("code", "D-1")
                return data

        class ComplianceSchema(Schema):
            details = fields.List(fields.Nested(DetailSchema))

            @pre_load
            def add_details(self, data, **kwargs):
                data = dict(data)
                data["details"] = [{}, {}]
                return data

        loaded = ComplianceSchema().load({}, return_sources=True)

        assert [item["code"] for item in loaded["details"]] == ["D-1", "D-1"]
        assert all(
            item.source_for("code") is Source.CONSTANT for item in loaded["details"]
        )


class TestPostLoadAndCollections:
    def test_post_load_new_fields_are_derived(self):
        class ComplianceSchema(Schema):
            class Meta:
                track_sources = True

            applicant = fields.Str(required=True)

            @post_load
            def add_audit(self, data, **kwargs):
                data["audit_tag"] = f"audit:{data['applicant']}"
                return data

        loaded = ComplianceSchema().load({"applicant": "Alice"})

        assert loaded["audit_tag"] == "audit:Alice"
        assert loaded.source_for("audit_tag") is Source.DERIVED
        assert loaded.source_for("applicant") is Source.INPUT

    def test_post_load_rename_keeps_known_origin(self):
        class ComplianceSchema(Schema):
            class Meta:
                track_sources = True

            applicant = fields.Str(required=True)

            @post_load
            def rename(self, data, **kwargs):
                data["name"] = data.pop("applicant")
                return data

        loaded = ComplianceSchema().load({"applicant": "Alice"})

        assert loaded.source_for("name") is Source.INPUT
        assert loaded.source_of("name").origin == "applicant"

    def test_many_keeps_per_item_sources(self):
        class ComplianceSchema(Schema):
            applicant = fields.Str(required=True)
            approval_code = fields.Str(allowed_sources=Source.CONSTANT)

            @pre_load
            def fill_code(self, data, **kwargs):
                data = dict(data)
                data.setdefault("approval_code", "AP-42")
                return data

        loaded = ComplianceSchema(many=True).load(
            [{"applicant": "Alice"}, {"applicant": "Bob"}],
            return_sources=True,
        )

        assert loaded[0]["approval_code"] == "AP-42"
        assert isinstance(loaded[1], SourcedDict)
        assert loaded[1]["approval_code"] == "AP-42"
        assert loaded[1].source_for("approval_code") is Source.CONSTANT

        with pytest.raises(ValidationError) as excinfo:
            ComplianceSchema(many=True).load(
                [
                    {"applicant": "Alice"},
                    {"applicant": "Bob", "approval_code": "AP-42"},
                ]
            )
        assert 1 in excinfo.value.messages

    def test_plain_dict_is_still_returned_without_tracking(self):
        class PlainSchema(Schema):
            name = fields.Str()

        loaded = PlainSchema().load({"name": "Alice"})

        assert type(loaded) is dict
        assert loaded == {"name": "Alice"}

    def test_self_referential_nested_schema_does_not_recurse_forever(self):
        class NodeSchema(Schema):
            name = fields.Str()
            child = fields.Nested(lambda: NodeSchema)

        loaded = NodeSchema().load({"name": "root", "child": {"name": "leaf"}})

        assert loaded["child"] == {"name": "leaf"}
