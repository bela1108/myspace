from __future__ import annotations

import pytest

from dissect.cstruct import byte_requirements, cstruct
from dissect.cstruct.evidence import ByteEvidence


def test_byte_requirements_compares_read_paths_for_dependent_fields() -> None:
    cs = cstruct()
    cs.load(
        """
        struct evidence {
            uint8 count;
            uint8 payload[count];
        };
        """,
        compiled=True,
    )

    report = byte_requirements(cs.evidence, b"\x02\x01\x03")

    assert isinstance(report, ByteEvidence)
    assert report.available_bytes == 3
    assert report.support_differences == ()

    assert report.interpreted.compiled is False
    assert report.interpreted.complete is True
    assert [record.requested for record in report.interpreted.read_records] == [1, 2]

    assert report.compiled.compiled is True
    assert report.compiled.complete is True
    assert [record.requested for record in report.compiled.read_records] == [1, 2]

    for path in (report.interpreted, report.compiled):
        count, payload = path.fields
        assert count.offset == 0
        assert count.requested_size == 1
        assert count.value == 2
        assert count.complete is True

        assert payload.offset == 1
        assert payload.requested_size == 2
        assert payload.available_size == 2
        assert payload.value == [1, 3]
        assert payload.complete is True
        assert payload.dynamic_dependencies[0].field_name == "count"
        assert payload.dynamic_dependencies[0].offset == 0
        assert payload.dynamic_dependencies[0].value == 2
        assert payload.dynamic_dependencies[0].expression == "count"
        assert path.parsed_value.count == 2
        assert path.parsed_value.payload == [1, 3]


def test_byte_requirements_reports_recoverable_values_and_missing_bytes() -> None:
    cs = cstruct()
    cs.load("struct evidence { uint8 count; uint8 payload[count]; };", compiled=True)

    report = byte_requirements(cs.evidence, b"\x02\x01")

    assert report.available_bytes == 2
    assert report.interpreted.complete is False
    assert report.compiled.complete is False
    assert isinstance(report.interpreted.error, EOFError)
    assert isinstance(report.compiled.error, EOFError)

    for path in (report.interpreted, report.compiled):
        count, payload = path.fields
        assert count.complete is True
        assert count.value == 2
        assert payload.complete is False
        assert payload.requested_size == 2
        assert payload.available_size == 1
        assert payload.missing == 1
        assert payload.value is None
        assert payload.dynamic_dependencies[0].field_name == "count"
        assert payload.dynamic_dependencies[0].offset == 0
        assert payload.dynamic_dependencies[0].value == 2
        assert path.read_records[-1].requested == 2
        assert path.read_records[-1].received == 1
        assert path.read_records[-1].missing == 1


def test_byte_requirements_lists_compiler_support_differences() -> None:
    cs = cstruct()
    cs.load(
        """
        struct dynamic {
            uleb128 count;
            uint8 payload[count];
        };
        """,
        compiled=True,
    )

    report = byte_requirements(cs.dynamic, b"\x02\x01\x03")

    assert report.interpreted.supported is True
    assert report.interpreted.compiled is False
    assert report.interpreted.parsed_value.count == 2
    assert report.interpreted.parsed_value.payload == [1, 3]

    assert report.compiled.supported is False
    assert report.compiled.compiled is False
    assert report.compiled.parsed_value.count == 2
    assert report.compiled.parsed_value.payload == [1, 3]
    assert report.support_differences == ("dynamic: interpreted=True, compiled=False",)


def test_byte_requirements_shows_packed_read_difference() -> None:
    cs = cstruct()
    cs.load("struct batch { uint8 a; uint8 b; uint8 c; };", compiled=True)

    report = byte_requirements(cs.batch, b"\x01\x02\x03")

    assert [record.requested for record in report.interpreted.read_records] == [1, 1, 1]
    assert [record.requested for record in report.compiled.read_records] == [3]
    assert [records for _, records in report.read_differences] == [
        report.interpreted.read_records,
        report.compiled.read_records,
    ]
    assert [field.value for field in report.compiled.fields] == [1, 2, 3]


def test_byte_requirements_marks_only_covered_packed_fields_as_recoverable() -> None:
    cs = cstruct()
    cs.load("struct batch { uint8 a; uint8 b; uint8 c; };", compiled=True)

    report = byte_requirements(cs.batch, b"\x01\x02")

    assert [record.requested for record in report.compiled.read_records] == [3]
    assert report.compiled.read_records[0].received == 2
    assert report.compiled.read_records[0].missing == 1
    assert [(field.name, field.complete, field.value) for field in report.compiled.fields] == [
        ("a", True, 1),
        ("b", True, 2),
        ("c", False, None),
    ]


def test_byte_requirements_rejects_non_structure_types() -> None:
    with pytest.raises(TypeError, match="cstruct Structure type"):
        byte_requirements(object(), b"")  # type: ignore[arg-type]


def test_byte_requirements_rejects_non_bytes_evidence() -> None:
    cs = cstruct()
    cs.load("struct evidence { uint8 value; };")

    with pytest.raises(TypeError, match="bytes evidence"):
        byte_requirements(cs.evidence, bytearray(b"\x01"))  # type: ignore[arg-type]


def test_byte_requirements_rejects_unions() -> None:
    cs = cstruct()
    cs.load("union evidence { uint8 a; uint16 b; };")

    with pytest.raises(TypeError, match="not unions"):
        byte_requirements(cs.evidence, b"\x01\x02")
