from __future__ import annotations

import pytest

from dissect.eventlog.wevt.overlay import EventRecord, LocalizationOverlay, LocalizationTemplate


def test_overlay_adds_later_meaning_and_preserves_raw_fields() -> None:
    record = EventRecord(
        source="Supplier-Alpha",
        event_id=100,
        version=1,
        fields={"StatusCode": 7, "RawOnly": "original"},
    )
    overlay = LocalizationOverlay()

    initial_review = overlay.review(record)

    template = LocalizationTemplate(
        name="SupplierKit",
        source="Supplier-Alpha",
        event_id=100,
        min_version=1,
        max_version=1,
        meanings={"StatusCode": "Disk health warning"},
        declaration_id="alpha-v1",
    )
    overlay.register(template)
    explained_review = overlay.review(record)

    assert initial_review.fields["StatusCode"].value == 7
    assert initial_review.fields["StatusCode"].meaning is None
    assert initial_review.fields["RawOnly"].explained is False
    assert explained_review.fields["StatusCode"].value == 7
    assert explained_review.fields["StatusCode"].meaning == "Disk health warning"
    assert explained_review.fields["StatusCode"].declaration_id == "alpha-v1"
    assert explained_review.fields["RawOnly"].value == "original"
    assert explained_review.fields["RawOnly"].meaning is None
    assert record.fields["StatusCode"] == 7


def test_same_template_name_uses_source_and_version_scope() -> None:
    v1_record = EventRecord("Supplier-Alpha", 100, 1, {"StatusCode": 7})
    v2_record = EventRecord("Supplier-Beta", 100, 2, {"StatusCode": 7})
    overlay = LocalizationOverlay()
    alpha_template = LocalizationTemplate(
        name="SupplierKit",
        source="Supplier-Alpha",
        event_id=100,
        min_version=1,
        max_version=1,
        meanings={"StatusCode": "Alpha warning"},
        declaration_id="alpha-v1",
    )
    beta_template = LocalizationTemplate(
        name="SupplierKit",
        source="Supplier-Beta",
        event_id=100,
        min_version=2,
        max_version=2,
        meanings={"StatusCode": "Beta warning"},
        declaration_id="beta-v2",
    )

    overlay.register(alpha_template)
    overlay.register(beta_template)

    assert overlay.review(v1_record).fields["StatusCode"].meaning == "Alpha warning"
    assert overlay.review(v2_record).fields["StatusCode"].meaning == "Beta warning"


def test_withdrawal_removes_only_withdrawn_declaration() -> None:
    alpha_record = EventRecord("Supplier-Alpha", 100, 1, {"StatusCode": 7, "RawOnly": 1})
    beta_record = EventRecord("Supplier-Beta", 100, 2, {"StatusCode": 7})
    overlay = LocalizationOverlay()
    overlay.register(
        LocalizationTemplate(
            name="SupplierKit",
            source="Supplier-Alpha",
            event_id=100,
            min_version=1,
            max_version=1,
            meanings={"StatusCode": "Alpha warning"},
            declaration_id="alpha-v1",
        )
    )
    overlay.register(
        LocalizationTemplate(
            name="SupplierKit",
            source="Supplier-Beta",
            event_id=100,
            min_version=2,
            max_version=2,
            meanings={"StatusCode": "Beta warning"},
            declaration_id="beta-v2",
        )
    )

    overlay.withdraw("alpha-v1")
    alpha_review = overlay.review(alpha_record)
    beta_review = overlay.review(beta_record)

    assert alpha_review.fields["StatusCode"].meaning is None
    assert alpha_review.fields["StatusCode"].value == 7
    assert alpha_review.fields["RawOnly"].meaning is None
    assert beta_review.fields["StatusCode"].meaning == "Beta warning"
    assert [entry.__class__.__name__ for entry in overlay.entries] == [
        "TemplateRegistration",
        "TemplateRegistration",
        "TemplateWithdrawal",
    ]


def test_overlay_does_not_mutate_inputs_or_reviews() -> None:
    fields = {"StatusCode": 7}
    meanings = {"StatusCode": "Disk health warning"}
    record = EventRecord("Supplier-Alpha", 100, 1, fields)
    template = LocalizationTemplate(
        name="SupplierKit",
        source="Supplier-Alpha",
        event_id=100,
        min_version=1,
        max_version=1,
        meanings=meanings,
        declaration_id="alpha-v1",
    )
    overlay = LocalizationOverlay()
    overlay.register(template)
    review = overlay.review(record)

    with pytest.raises(TypeError):
        review.fields["StatusCode"] = None
    with pytest.raises(TypeError):
        record.fields["NewField"] = "value"
    with pytest.raises(TypeError):
        template.meanings["NewField"] = "value"


def test_invalid_and_duplicate_template_lifecycle_is_rejected() -> None:
    overlay = LocalizationOverlay()
    with pytest.raises(ValueError, match="Minimum version"):
        LocalizationTemplate(
            name="SupplierKit",
            source="Supplier-Alpha",
            event_id=100,
            min_version=2,
            max_version=1,
            meanings={"StatusCode": "Alpha warning"},
            declaration_id="invalid-v1",
        )

    valid_template = LocalizationTemplate(
        name="SupplierKit",
        source="Supplier-Alpha",
        event_id=100,
        min_version=1,
        max_version=1,
        meanings={"StatusCode": "Alpha warning"},
        declaration_id="alpha-v1",
    )

    overlay.register(valid_template)

    with pytest.raises(ValueError, match="already registered"):
        overlay.register(
            LocalizationTemplate(
                name="OtherKit",
                source="Supplier-Alpha",
                event_id=100,
                min_version=1,
                max_version=1,
                meanings={"StatusCode": "Changed warning"},
                declaration_id="alpha-v1",
            )
        )

    overlay.withdraw("alpha-v1")
    with pytest.raises(ValueError, match="already been withdrawn"):
        overlay.withdraw("alpha-v1")
