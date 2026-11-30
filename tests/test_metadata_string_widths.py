"""Synthetic coverage for wide #Strings indexes and mixed table references.

The test builds #~ and heap streams in memory and feeds them to the metadata
reader directly.  It does not load, execute, or otherwise run an assembly.
"""
import random
import struct
from dataclasses import dataclass
from typing import Dict, List, Tuple

import pytest

import dnfile
from dnfile import base, stream


SEED = 0x5EED2026
METADATA_RVA = 0x2100

# The TypeSpec table has two-byte rows.  A count just above 2 ** (16 - 5)
# makes HasCustomAttribute use four-byte coded indexes without bloating the
# fixture.  CustomAttribute's other coded index stays two bytes.
TYPESPEC_ROWS = 2049


TABLE_NUMBERS: Dict[str, int] = {
    "Module": 0,
    "TypeRef": 1,
    "TypeDef": 2,
    "Field": 4,
    "MethodDef": 6,
    "Param": 8,
    "MemberRef": 10,
    "CustomAttribute": 12,
    "TypeSpec": 27,
    "Assembly": 32,
    "AssemblyRef": 35,
}

# (tag bits, candidate tables in coded-index order)
CODED_INDEXES: Dict[str, Tuple[int, Tuple[str, ...]]] = {
    "ResolutionScope": (2, ("Module", "ModuleRef", "AssemblyRef", "TypeRef")),
    "TypeDefOrRef": (2, ("TypeDef", "TypeRef", "TypeSpec")),
    "MemberRefParent": (3, ("TypeDef", "TypeRef", "ModuleRef", "MethodDef", "TypeSpec")),
    "HasCustomAttribute": (
        5,
        (
            "MethodDef", "Field", "TypeRef", "TypeDef", "Param", "InterfaceImpl",
            "MemberRef", "Module", "DeclSecurity", "Property", "Event", "StandAloneSig",
            "ModuleRef", "TypeSpec", "Assembly", "AssemblyRef", "File", "ExportedType",
            "ManifestResource", "GenericParam", "GenericParamConstraint",
        ),
    ),
    "CustomAttributeType": (3, ("Unused", "Unused", "MethodDef", "MemberRef", "Unused")),
}

# name, kind, semantic attribute.  Kinds are fixed-width integers, heap indexes,
# coded indexes, or simple indexes into another metadata table.
TABLE_SPECS: Dict[str, Tuple[Tuple[str, str, str], ...]] = {
    "Module": (
        ("Generation", "u2", "Generation"),
        ("Name_StringIndex", "str", "Name"),
        ("Mvid_GuidIndex", "guid", "Mvid"),
        ("EncId_GuidIndex", "guid", "EncId"),
        ("EncBaseId_GuidIndex", "guid", "EncBaseId"),
    ),
    "TypeRef": (
        ("ResolutionScope_CodedIndex", "coded:ResolutionScope", "ResolutionScope"),
        ("TypeName_StringIndex", "str", "TypeName"),
        ("TypeNamespace_StringIndex", "str", "TypeNamespace"),
    ),
    "TypeDef": (
        ("Flags", "u4", "Flags"),
        ("TypeName_StringIndex", "str", "TypeName"),
        ("TypeNamespace_StringIndex", "str", "TypeNamespace"),
        ("Extends_CodedIndex", "coded:TypeDefOrRef", "Extends"),
        ("FieldList_Index", "table:Field", "FieldList"),
        ("MethodList_Index", "table:MethodDef", "MethodList"),
    ),
    "Field": (
        ("Flags", "u2", "Flags"),
        ("Name_StringIndex", "str", "Name"),
        ("Signature_BlobIndex", "blob", "Signature"),
    ),
    "MethodDef": (
        ("Rva", "u4", "Rva"),
        ("ImplFlags", "u2", "ImplFlags"),
        ("Flags", "u2", "Flags"),
        ("Name_StringIndex", "str", "Name"),
        ("Signature_BlobIndex", "blob", "Signature"),
        ("ParamList_Index", "table:Param", "ParamList"),
    ),
    "Param": (
        ("Flags", "u2", "Flags"),
        ("Sequence", "u2", "Sequence"),
        ("Name_StringIndex", "str", "Name"),
    ),
    "MemberRef": (
        ("Class_CodedIndex", "coded:MemberRefParent", "Class"),
        ("Name_StringIndex", "str", "Name"),
        ("Signature_BlobIndex", "blob", "Signature"),
    ),
    "CustomAttribute": (
        ("Parent_CodedIndex", "coded:HasCustomAttribute", "Parent"),
        ("Type_CodedIndex", "coded:CustomAttributeType", "Type"),
        ("Value_BlobIndex", "blob", "Value"),
    ),
    "TypeSpec": (
        ("Signature_BlobIndex", "blob", "Signature"),
    ),
    "Assembly": (
        ("HashAlgId", "u4", "HashAlgId"),
        ("MajorVersion", "u2", "MajorVersion"),
        ("MinorVersion", "u2", "MinorVersion"),
        ("BuildNumber", "u2", "BuildNumber"),
        ("RevisionNumber", "u2", "RevisionNumber"),
        ("Flags", "u4", "Flags"),
        ("PublicKey_BlobIndex", "blob", "PublicKey"),
        ("Name_StringIndex", "str", "Name"),
        ("Culture_StringIndex", "str", "Culture"),
    ),
    "AssemblyRef": (
        ("MajorVersion", "u2", "MajorVersion"),
        ("MinorVersion", "u2", "MinorVersion"),
        ("BuildNumber", "u2", "BuildNumber"),
        ("RevisionNumber", "u2", "RevisionNumber"),
        ("Flags", "u4", "Flags"),
        ("PublicKey_BlobIndex", "blob", "PublicKey"),
        ("Name_StringIndex", "str", "Name"),
        ("Culture_StringIndex", "str", "Culture"),
        ("HashValue_BlobIndex", "blob", "HashValue"),
    ),
}

TABLE_ROWS: Dict[str, int] = {
    "Module": 1,
    "TypeRef": 2,
    "TypeDef": 2,
    "Field": 2,
    "MethodDef": 2,
    "Param": 2,
    "MemberRef": 1,
    "CustomAttribute": 2,
    "TypeSpec": TYPESPEC_ROWS,
    "Assembly": 1,
    "AssemblyRef": 1,
}


@dataclass
class ExpectedField:
    name: str
    kind: str
    semantic: str
    offset: int
    size: int
    raw: bytes
    text: str = ""
    string_index: int = 0


@dataclass
class ExpectedRow:
    fields: List[ExpectedField]
    raw: bytes
    size: int


@dataclass
class SyntheticMetadata:
    tables: bytes
    strings: bytes
    blob: bytes
    blob_payload: bytes
    guid: bytes
    expected: Dict[str, List[ExpectedRow]]
    string_width: int


def _coded_index_width(name: str, row_counts: Dict[str, int]) -> int:
    tag_bits, candidate_names = CODED_INDEXES[name]
    max_rows = max(row_counts.get(candidate, 0) for candidate in candidate_names)
    # ECMA-335 II.24.2.6: a two-byte coded index is legal only while the
    # largest candidate table has fewer than 2 ** (16 - tag_bits) rows.
    return 2 if max_rows < 2 ** (16 - tag_bits) else 4


def _table_index_width(name: str, row_counts: Dict[str, int]) -> int:
    return 2 if row_counts.get(name, 0) < 0x10000 else 4


def _field_width(kind: str, row_counts: Dict[str, int], string_width: int) -> int:
    if kind == "str":
        return string_width
    if kind in ("guid", "blob"):
        return 2
    if kind.startswith("u"):
        return int(kind[1:])
    if kind.startswith("coded:"):
        return _coded_index_width(kind.split(":", 1)[1], row_counts)
    if kind.startswith("table:"):
        return _table_index_width(kind.split(":", 1)[1], row_counts)
    raise AssertionError(f"unknown field kind: {kind}")


def _coded_value(field_name: str, rid0: int) -> int:
    if field_name == "ResolutionScope_CodedIndex":
        return (1 << 2) | (0 if rid0 == 0 else 2)
    if field_name == "Extends_CodedIndex":
        return (1 << 2) | 1
    if field_name == "Class_CodedIndex":
        return (1 << 3) | 1
    if field_name == "Parent_CodedIndex":
        return ((1 if rid0 == 0 else 2) << 5) | (13 if rid0 == 0 else 3)
    if field_name == "Type_CodedIndex":
        return (1 << 3) | (2 if rid0 == 0 else 3)
    raise AssertionError(f"no coded value for: {field_name}")


def _integer_value(field_name: str, width: int, rid0: int, rng: random.Random) -> int:
    if field_name in ("Generation", "ImplFlags", "Flags"):
        return 0
    if field_name == "Sequence":
        return rid0 + 1
    if field_name in ("MajorVersion", "MinorVersion", "BuildNumber", "RevisionNumber"):
        return rng.randrange(1, 10)
    if field_name == "HashAlgId":
        return 0x8004
    return rng.randrange(0, 1 << (width * 8))


def _build_string_heap(rng: random.Random, strings_wide: bool) -> Tuple[bytes, Dict[Tuple[str, int, str], Tuple[str, int]]]:
    heap = bytearray(b"\x00")
    offsets: Dict[str, int] = {}
    refs: Dict[Tuple[str, int, str], Tuple[str, int]] = {}

    for table_name in sorted(TABLE_SPECS, key=lambda name: TABLE_NUMBERS[name]):
        for rid0 in range(TABLE_ROWS[table_name]):
            for field_name, kind, _semantic in TABLE_SPECS[table_name]:
                if kind != "str":
                    continue
                if field_name == "Culture_StringIndex":
                    text = ""
                else:
                    text = f"{table_name}.{rid0}.{field_name}.{rng.randrange(0x10000):04x}"
                if text not in offsets:
                    offsets[text] = len(heap)
                    heap.extend(text.encode("utf-8"))
                    heap.append(0)
                refs[(table_name, rid0, field_name)] = (text, offsets[text])

    if strings_wide:
        assert len(heap) < 0x10000
        # The referenced strings remain below 0x10000.  Only the heap grows,
        # so the four-byte encoding is required by the stream's declared size.
        heap.extend(b"\x00" * (0x10020 - len(heap)))
        assert all(index < 0x10000 for _text, index in refs.values())
    else:
        assert len(heap) <= 0xFFFF

    return bytes(heap), refs


def _build_fixture(strings_wide: bool, seed: int = SEED) -> SyntheticMetadata:
    rng = random.Random(seed)
    string_width = 4 if strings_wide else 2
    row_counts = dict(TABLE_ROWS)
    strings_data, string_refs = _build_string_heap(rng, strings_wide)

    blob_payload = bytes([rng.randrange(0x100)])
    blob_data = b"\x00" + bytes([len(blob_payload)]) + blob_payload
    guid_data = bytes(rng.randrange(0x100) for _ in range(16))

    expected: Dict[str, List[ExpectedRow]] = {}
    table_data = bytearray()
    for table_name in sorted(TABLE_SPECS, key=lambda name: TABLE_NUMBERS[name]):
        expected_rows: List[ExpectedRow] = []
        for rid0 in range(row_counts[table_name]):
            row = bytearray()
            fields: List[ExpectedField] = []
            for field_name, kind, semantic in TABLE_SPECS[table_name]:
                width = _field_width(kind, row_counts, string_width)

                if kind == "str":
                    text, value = string_refs[(table_name, rid0, field_name)]
                    field = ExpectedField(
                        field_name, kind, semantic, len(row), width, value.to_bytes(width, "little"),
                        text=text, string_index=value,
                    )
                else:
                    if kind == "guid":
                        value = 1 if field_name in ("Mvid_GuidIndex", "EncId_GuidIndex") else 0
                    elif kind == "blob":
                        value = 1
                    elif kind.startswith("coded:"):
                        value = _coded_value(field_name, rid0)
                    elif kind.startswith("table:"):
                        value = rid0 + 1
                    else:
                        value = _integer_value(field_name, width, rid0, rng)
                    field = ExpectedField(field_name, kind, semantic, len(row), width, value.to_bytes(width, "little"))

                row.extend(field.raw)
                fields.append(field)

            expected_rows.append(ExpectedRow(fields, bytes(row), len(row)))
            table_data.extend(row)
        expected[table_name] = expected_rows

    mask_valid = sum(1 << TABLE_NUMBERS[name] for name in TABLE_SPECS)
    header = struct.pack("<IBBBBQQ", 0, 2, 0, 1 if strings_wide else 0, 1, mask_valid, 0)
    row_counts_data = b"".join(
        struct.pack("<I", row_counts[name])
        for name in sorted(TABLE_SPECS, key=lambda name: TABLE_NUMBERS[name])
    )
    return SyntheticMetadata(
        header + row_counts_data + bytes(table_data), strings_data, blob_data, blob_payload, guid_data, expected, string_width
    )


def _stream_struct(name: bytes, offset: int, size: int) -> base.StreamStruct:
    stream_struct = base.StreamStruct(
        ("IMAGE_CLR_STREAM", ("I,Offset", "I,Size", f"{len(name)}s,Name")),
        file_offset=0,
    )
    stream_struct.Offset = offset
    stream_struct.Size = size
    stream_struct.Name = name
    return stream_struct


def _parse_fixture(fixture: SyntheticMetadata) -> Tuple[stream.StringsHeap, stream.MetaDataTables]:
    strings_heap = stream.StringsHeap(
        METADATA_RVA,
        _stream_struct(b"#Strings", 0x1000, len(fixture.strings)),
        fixture.strings,
    )
    guid_heap = stream.GuidHeap(
        METADATA_RVA,
        _stream_struct(b"#GUID", 0x12000, len(fixture.guid)),
        fixture.guid,
    )
    blob_heap = stream.BlobHeap(
        METADATA_RVA,
        _stream_struct(b"#Blob", 0x12100, len(fixture.blob)),
        fixture.blob,
    )
    mdtables = stream.MetaDataTables(
        METADATA_RVA,
        _stream_struct(b"#~", 0, len(fixture.tables)),
        fixture.tables,
    )
    for heap in (strings_heap, guid_heap, blob_heap, mdtables):
        heap.file_offset = 0
    mdtables.parse([strings_heap, guid_heap, blob_heap, mdtables])
    return strings_heap, mdtables


def _check_against_witness(strings_heap, mdtables, fixture: SyntheticMetadata) -> None:
    offset_mismatches: List[str] = []
    value_mismatches: List[str] = []

    for table_name in sorted(TABLE_SPECS, key=lambda name: TABLE_NUMBERS[name]):
        table = getattr(mdtables, table_name)
        expected_rows = fixture.expected[table_name]
        assert table is not None, f"metadata reader did not expose table {table_name}"
        assert table.num_rows == len(expected_rows), f"{table_name}: wrong declared row count"

        for rid0, expected_row in enumerate(expected_rows):
            row = table[rid0]
            if row is None:
                offset_mismatches.append(f"{table_name}[{rid0}] (RID {rid0 + 1}) row is missing")
                continue

            expected_names = [field.name for field in expected_row.fields]
            try:
                actual_starts = {name: row.struct.get_field_relative_offset(name) for name in expected_names}
            except KeyError as error:
                offset_mismatches.append(f"{table_name}[{rid0}] (RID {rid0 + 1}) column {error.args[0]!r} is missing")
                continue

            actual_row_size = row.struct.sizeof()
            for index, field in enumerate(expected_row.fields):
                actual_start = actual_starts[field.name]
                if index + 1 < len(expected_names):
                    actual_end = actual_starts[expected_names[index + 1]]
                else:
                    actual_end = actual_row_size
                expected_end = field.offset + field.size
                if (actual_start, actual_end) != (field.offset, expected_end):
                    offset_mismatches.append(
                        f"{table_name}[{rid0}] (RID {rid0 + 1}) column {field.name!r}: "
                        f"dnfile spans [{actual_start}, {actual_end}), "
                        f"witness expects [{field.offset}, {expected_end})"
                    )
                    continue

                actual_raw = getattr(row.struct, field.name, None)
                expected_raw = int.from_bytes(field.raw, "little")
                if actual_raw != expected_raw:
                    value_mismatches.append(
                        f"{table_name}[{rid0}] (RID {rid0 + 1}) column {field.name!r}: "
                        f"raw value {actual_raw!r} != witness {expected_raw!r}"
                    )

                if field.kind == "str":
                    item = getattr(row, field.semantic)
                    if item is None:
                        value_mismatches.append(
                            f"{table_name}[{rid0}] (RID {rid0 + 1}) column {field.name!r}: string was not resolved"
                        )
                    elif item.value != field.text:
                        value_mismatches.append(
                            f"{table_name}[{rid0}] (RID {rid0 + 1}) column {field.name!r}: "
                            f"string {item.value!r} != witness {field.text!r}"
                        )
                    elif item.value_bytes() != field.text.encode("utf-8"):
                        value_mismatches.append(
                            f"{table_name}[{rid0}] (RID {rid0 + 1}) column {field.name!r}: string bytes differ"
                        )
                    elif item.rva != strings_heap.rva + field.string_index:
                        value_mismatches.append(
                            f"{table_name}[{rid0}] (RID {rid0 + 1}) column {field.name!r}: "
                            f"string RVA 0x{item.rva:x} != witness 0x{strings_heap.rva + field.string_index:x}"
                        )
                elif field.kind == "blob":
                    item = getattr(row, field.semantic)
                    if item is None or item.value != fixture.blob_payload:
                        value_mismatches.append(
                            f"{table_name}[{rid0}] (RID {rid0 + 1}) column {field.name!r}: blob value differs"
                        )

            if actual_row_size != expected_row.size:
                offset_mismatches.append(
                    f"{table_name}[{rid0}] (RID {rid0 + 1}) row-size column: "
                    f"dnfile spans [0, {actual_row_size}), witness expects [0, {expected_row.size})"
                )

    if offset_mismatches:
        raise AssertionError("first column-offset mismatch: " + offset_mismatches[0])
    if value_mismatches:
        raise AssertionError("first field-value mismatch: " + value_mismatches[0])


@pytest.mark.parametrize("strings_wide", [False, True], ids=["strings-u2", "strings-u4"])
def test_wide_strings_indexes_follow_witness(strings_wide):
    fixture = _build_fixture(strings_wide)
    strings_heap, mdtables = _parse_fixture(fixture)

    expected_width = 4 if strings_wide else 2
    assert mdtables.strings_offset_size == fixture.string_width == expected_width
    if strings_wide:
        assert len(fixture.strings) > 0xFFFF
    else:
        assert len(fixture.strings) <= 0xFFFF

    # One row mixes a four-byte coded index (Parent) with a two-byte coded
    # index (Type) and a two-byte blob index.
    assert mdtables.CustomAttribute.row_size == 8
    custom_attribute = mdtables.CustomAttribute[0].struct
    assert custom_attribute.get_field_relative_offset("Parent_CodedIndex") == 0
    assert custom_attribute.get_field_relative_offset("Type_CodedIndex") == 4
    assert custom_attribute.get_field_relative_offset("Value_BlobIndex") == 6

    # TypeDef mixes two string indexes with two-byte Extends/FieldList/MethodList.
    assert mdtables.TypeDef.row_size == (18 if strings_wide else 14)

    _check_against_witness(strings_heap, mdtables, fixture)


def test_witness_reports_first_column_offset_row():
    fixture = _build_fixture(strings_wide=False)
    strings_heap, mdtables = _parse_fixture(fixture)

    # Move the witness for one early row and one later row.  The diagnostic
    # must name the earliest table row whose column span disagrees.
    fixture.expected["Module"][0].fields[1].offset += 1
    fixture.expected["TypeDef"][0].fields[3].offset += 1

    with pytest.raises(
        AssertionError,
        match=r"first column-offset mismatch: Module\[0\] \(RID 1\) column 'Name_StringIndex'",
    ):
        _check_against_witness(strings_heap, mdtables, fixture)
