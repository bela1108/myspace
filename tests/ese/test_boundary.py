from __future__ import annotations

from dissect.database.ese.boundary import (
    BoundaryReviewer,
    BoundaryState,
    KeyRange,
    LegacySortParams,
    build_synthetic_index,
    prefix_range,
)
from dissect.database.ese.c_ese import CODEPAGE, FIELDFLAG, IDBFLAG, JET_coltyp
from dissect.database.ese.table import Column


def test_prefix_range_keeps_extensions_and_excludes_first_non_prefixed_key() -> None:
    key_range = prefix_range(b"\x7fAB\x00")

    assert key_range.start_key == b"\x7fAB\x00"
    assert key_range.end_key == b"\x7fAB\xff"
    assert key_range.contains(b"\x7fAB\x00")
    assert key_range.contains(b"\x7fABC\x00")
    assert not key_range.contains(b"\x7fAC")

    all_ff = prefix_range(b"\xff\xff")
    assert all_ff.end_key == b"\xff\xff\xff"
    assert all_ff.contains(b"\xff\xff\x00")


def _columns() -> list[Column]:
    return [
        Column(128, "Name", JET_coltyp.Text, FIELDFLAG(0)),
        Column(1, "Id", JET_coltyp.Long, FIELDFLAG.NotNull),
    ]


class _CatalogRecordStub:
    """Minimal catalog record stand-in for :class:`Column` cached properties."""

    def __init__(self, encoding: CODEPAGE):
        self._encoding = encoding

    def get(self, name: str) -> int | None:
        return self._encoding if name == "PagesOrLocale" else None


def _name_column_encoding(column: Column, encoding: CODEPAGE) -> Column:
    column.record = _CatalogRecordStub(encoding)
    return column


def test_prefix_boundary_review_distinguishes_cokeys_nulls_and_missing_params() -> None:
    columns = _columns()
    columns[0] = _name_column_encoding(columns[0], CODEPAGE.ASCII)
    index = build_synthetic_index(
        "IxName_Id",
        columns,
        key_most=255,
        idb_flags=IDBFLAG.AllowSomeNulls | IDBFLAG.AllowFirstNull,
    )
    reviewer = BoundaryReviewer(index)

    # Prefix query over Name="ab" only. The exported seek keys cover just the
    # leading index column; the inclusive upper bound is the bare prefix + 0xFF.
    prefix_key = reviewer.build_key({"Name": "ab"})
    assert prefix_key == b"\x7fAB\x00"
    key_range = prefix_range(prefix_key)
    assert key_range.end_key == b"\x7fAB\xff"

    records = [
        # Encoding co-key: original values differ in case but normalize to one key.
        ("r1", {"Name": "ab", "Id": 1}),
        ("r2", {"Name": "AB", "Id": 2}),
        # Same prefix, longer string: still inside the inclusive upper bound.
        ("r3", {"Name": "abc", "Id": 3}),
        # Null value: allowed by the index and encoded as a low-sorting 0x00 segment.
        ("r4", {"Name": None, "Id": 4}),
        # First key that sorts past the "ab" prefix group.
        ("r5", {"Name": "ac", "Id": 5}),
        ("r6", {"Name": "zz", "Id": 6}),
    ]

    reviewed = reviewer.review_records(records, key_range)
    states = [entry.state for entry in reviewed]

    assert states == [
        BoundaryState.IN_RANGE,
        BoundaryState.IN_RANGE,
        BoundaryState.IN_RANGE,
        BoundaryState.BEFORE_START,
        BoundaryState.AFTER_END,
        BoundaryState.AFTER_END,
    ]

    # Encoding co-keys share the byte-identical leading prefix from different
    # originals; the trailing Id column still disambiguates the full keys.
    prefix_len = len(prefix_key)
    assert reviewed[0].key[:prefix_len] == reviewed[1].key[:prefix_len] == prefix_key
    assert reviewed[0].key != reviewed[1].key
    assert reviewed[0].values["Name"] == "ab"
    assert reviewed[1].values["Name"] == "AB"

    # Nulls are admitted and encoded with a low 0x00 prefix, then range-checked.
    null_entry = reviewed[3]
    assert null_entry.key[:1] == b"\x00"
    assert any("low-sorting null prefix (0x00)" in reason for reason in null_entry.reasons)
    assert any("before the exported start key" in reason for reason in null_entry.reasons)

    crossing = reviewer.first_upper_crossing(records, key_range)
    assert crossing is not None
    assert crossing.identifier == "r5"
    assert crossing.values == {"Name": "ac", "Id": 5}
    assert crossing.state is BoundaryState.AFTER_END


def test_null_not_indexed_is_excluded_from_range() -> None:
    columns = _columns()
    index = build_synthetic_index("IxNoNull", columns, idb_flags=IDBFLAG.NoNullSeg)
    reviewer = BoundaryReviewer(index)
    key = reviewer.build_key({"Name": "ab"})

    verdict = reviewer.review({"Name": None, "Id": 9}, KeyRange(key, key))

    assert verdict.state is BoundaryState.NULL_NOT_INDEXED
    assert verdict.in_range is False


def test_sort_nulls_high_reports_high_null_prefix() -> None:
    columns = _columns()
    index = build_synthetic_index(
        "IxNullHigh",
        columns,
        idb_flags=IDBFLAG.AllowSomeNulls | IDBFLAG.SortNullsHigh,
    )
    reviewer = BoundaryReviewer(index)
    key = reviewer.build_key({"Name": "ab"})

    verdict = reviewer.review({"Name": None, "Id": 9}, KeyRange(key, key))

    assert verdict.state is BoundaryState.AFTER_END
    assert any("high-sorting null prefix (0xc0)" in reason for reason in verdict.reasons)


def test_unicode_without_legacy_lcmap_flags_is_unverifiable() -> None:
    columns = _columns()
    columns[0] = _name_column_encoding(columns[0], CODEPAGE.UNICODE)
    index = build_synthetic_index("IxUnicode", columns, lcmap_flags=None)
    reviewer = BoundaryReviewer(index, LegacySortParams.unavailable())
    key = b"\x7fplaceholder"

    verdict = reviewer.review({"Name": "ab", "Id": 1}, KeyRange(key, key))

    assert verdict.state is BoundaryState.UNVERIFIABLE
    assert verdict.in_range is None
    assert any("no usable legacy sorting parameters" in reason for reason in verdict.reasons)
    assert any("LCMapFlags are unavailable" in reason for reason in verdict.reasons)
