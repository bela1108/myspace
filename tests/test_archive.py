from __future__ import annotations

import json

import pytest

from dissect.cstruct import FieldStatus, compare_archives


def test_archive_three_plain_values_regression() -> None:
    """Three ordinary scalar values keep their byte position, value and source in both versions."""
    definition = """
    struct record {
        uint8  a;
        uint16 b;
        uint32 c;
    };
    """
    data = b"\x2a" + b"\x34\x12" + b"\x78\x56\x34\x12"

    report = compare_archives(
        definition,
        definition,
        data,
        old_source="forensic-v1",
        new_source="forensic-v2",
        old_approvals={"a": "approved", "b": "approved", "c": "approved"},
    )

    assert report.summary == {"unchanged": 3}
    assert [(field.key, field.offset, field.size) for field in report.fields] == [
        ("a", 0, 1),
        ("b", 1, 2),
        ("c", 3, 4),
    ]
    assert [field.value for field in report.fields] == [0x2A, 0x1234, 0x12345678]
    assert [field.raw for field in report.fields] == ["2a", "3412", "78563412"]
    assert all(field.status == FieldStatus.UNCHANGED for field in report.fields)
    assert all(field.approval_carried for field in report.fields)
    assert all(field.approval == "approved" for field in report.fields)
    assert all(
        [entry.source for entry in field.provenance] == ["forensic-v1", "forensic-v2"] for field in report.fields
    )

    dumped = json.loads(report.to_json())
    assert dumped["data"] == data.hex()
    assert dumped["summary"] == {"unchanged": 3}
    assert [field["value"] for field in dumped["fields"]] == [0x2A, 0x1234, 0x12345678]


def test_archive_enum_meaning_added_is_only_an_interpretation_supplement() -> None:
    """An unknown enum that gains a member keeps the same bytes and is not treated as confirmed."""
    old_definition = """
    enum Kind : uint8 {
        A = 1,
    };
    struct record {
        uint8 prefix;
        Kind  kind;
        uint8 suffix;
    };
    """
    new_definition = """
    enum Kind : uint8 {
        A = 1,
        B = 2,
    };
    struct record {
        uint8 prefix;
        Kind  kind;
        uint8 suffix;
    };
    """
    data = b"\x09\x02\x07"

    report = compare_archives(
        old_definition,
        new_definition,
        data,
        old_source="forensic-v1",
        new_source="vendor-v2",
        old_approvals={"kind": "approved-as-blank"},
    )

    field = report["kind"]
    assert field.status == FieldStatus.INTERPRETATION_SUPPLEMENT
    assert field.is_supplement
    assert field.old.offset == field.new.offset == 1
    assert field.old.raw == field.new.raw == "02"
    assert field.old.value == field.new.value == 2
    assert field.old.known is False
    assert field.old.interpretation is None
    assert field.old.display == ""
    assert field.old.reason == "unknown enum value 2: no member in Kind"
    assert field.new.known is True
    assert field.new.interpretation == "B"

    assert field.old_approval == "approved-as-blank"
    assert field.approval is None
    assert field.approval_carried is False
    assert field.requires_review is True

    assert field.new.previous_unknown_reason == "unknown enum value 2: no member in Kind"
    assert field.original_unknown_reason == "unknown enum value 2: no member in Kind"
    assert [entry.source for entry in field.trace] == ["vendor-v2", "forensic-v1"]
    assert report.explain("kind")["chain"][0]["previous_unknown_reason"] == "unknown enum value 2: no member in Kind"
    assert report.unknown_origins == [
        {
            "field": "kind",
            "latest_source": "vendor-v2",
            "latest_interpretation": "B",
            "latest_value": 2,
            "original_unknown_reason": "unknown enum value 2: no member in Kind",
        }
    ]
    assert "interpretation_supplement" in report.render()


def test_archive_moved_field_does_not_migrate_old_approval() -> None:
    """A field at a different offset is moved and keeps no approval from the old layout."""
    old_definition = """
    struct record {
        uint8 a;
        uint8 b;
    };
    """
    new_definition = """
    struct record {
        uint8 pad;
        uint8 a;
        uint8 b;
    };
    """
    data = b"\x01\x02\x03"

    report = compare_archives(
        old_definition,
        new_definition,
        data,
        old_approvals={"a": "old-approval-a", "b": "old-approval-b"},
    )

    assert report["pad"].status == FieldStatus.ADDED
    for name, old_offset, new_offset in (("a", 0, 1), ("b", 1, 2)):
        field = report[name]
        assert field.status == FieldStatus.MOVED
        assert field.old.offset == old_offset
        assert field.new.offset == new_offset
        assert field.old_approval is not None
        assert field.approval is None
        assert field.approval_carried is False
        assert field.requires_review is True

    assert "not carried" in report.render()


def test_archive_position_change_wins_over_enum_supplement_but_keeps_reason() -> None:
    """An added enum meaning does not become a supplement when the field also moved."""
    old_definition = """
    enum Kind : uint8 { A = 1 };
    struct record { Kind kind; };
    """
    new_definition = """
    enum Kind : uint8 { A = 1, B = 2 };
    struct record { uint8 pad; Kind kind; };
    """

    report = compare_archives(old_definition, new_definition, b"\x02\x02")
    field = report["kind"]

    assert field.status == FieldStatus.MOVED
    assert field.is_supplement is False
    assert field.new.interpretation == "B"
    assert field.original_unknown_reason == "unknown enum value 2: no member in Kind"
    assert field.new.previous_unknown_reason == "unknown enum value 2: no member in Kind"


def test_archive_renamed_enum_member_is_an_interpretation_change() -> None:
    """Changing a member name at the same value is not an interpretation supplement."""
    old_definition = """
    enum Kind : uint8 { OLD_NAME = 2 };
    struct record { Kind kind; };
    """
    new_definition = """
    enum Kind : uint8 { NEW_NAME = 2 };
    struct record { Kind kind; };
    """

    report = compare_archives(old_definition, new_definition, b"\x02")
    field = report["kind"]

    assert field.status == FieldStatus.INTERPRETATION_CHANGED
    assert field.is_supplement is False
    assert field.old.interpretation == "OLD_NAME"
    assert field.new.interpretation == "NEW_NAME"


def test_archive_can_select_different_struct_names() -> None:
    old_definition = "struct old_record { uint8 a; };"
    new_definition = "struct new_record { uint8 a; };"

    report = compare_archives(
        old_definition,
        new_definition,
        b"\x05",
        struct=("old_record", "new_record"),
    )

    assert report.struct == "new_record"
    assert report["a"].status == FieldStatus.UNCHANGED
    assert report["a"].value == 5


@pytest.mark.parametrize("compiled", [True, False])
def test_archive_nested_and_array_offsets(compiled: bool) -> None:
    old_definition = """
    enum Kind : uint8 { A = 1 };
    struct inner { uint8 x; Kind kind; };
    struct record { uint8 a; inner nested; Kind kinds[2]; };
    """
    new_definition = """
    enum Kind : uint8 { A = 1, B = 2 };
    struct inner { uint8 x; Kind kind; };
    struct record { uint8 a; inner nested; Kind kinds[2]; };
    """
    data = b"\x00\x01\x02\x02\x02"

    report = compare_archives(old_definition, new_definition, data, compiled=compiled)

    assert [(field.key, field.offset) for field in report.fields] == [
        ("a", 0),
        ("nested.x", 1),
        ("nested.kind", 2),
        ("kinds[0]", 3),
        ("kinds[1]", 4),
    ]
    assert report["nested.kind"].status == FieldStatus.INTERPRETATION_SUPPLEMENT
    assert report["kinds[0]"].status == FieldStatus.INTERPRETATION_SUPPLEMENT
