"""Read-only boundary review for exported ESE prefix query history.

Evidence exports of a prefix (range) query sometimes only preserve the start and
end seek keys. Once the original record values and the index sorting parameters
are recovered later, this module re-encodes those original values with the same
normalization rules the index uses and determines whether they really fall
inside the range that the index key expressed at query time.

The module never opens a database for writing and never mutates an index. It only
reuses the :func:`~dissect.database.ese.index.encode_key` normalization logic on
in-memory values.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

from dissect.database.ese.c_ese import CODEPAGE, IDBFLAG, IDXFLAG
from dissect.database.ese.index import (
    Index,
    JET_cbKeyMost_OLD,
    bPrefixNull,
    bPrefixNullHigh,
    encode_key,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from dissect.database.ese.table import Column
    from dissect.database.ese.util import RecordValue


class BoundaryState(str, Enum):
    """Outcome of re-checking a single original value set against a range."""

    IN_RANGE = "in_range"
    BEFORE_START = "before_start"
    AFTER_END = "after_end"
    NULL_NOT_INDEXED = "null_not_indexed"
    UNVERIFIABLE = "unverifiable"


@dataclass(frozen=True)
class KeyRange:
    """The two seek keys preserved by an exported prefix query.

    An exported prefix query records two concrete seek keys. The review treats
    them as an inclusive closed interval on the raw byte ordering used by the
    ESE B+Tree: a record is inside when ``start_key <= K <= end_key``.

    For a prefix such as ``ab`` the database engine stops at the first key that
    is no longer prefixed by it (e.g. ``ac``). :func:`prefix_range` expresses
    that as an inclusive upper bound equal to the prefix widened with a trailing
    ``0xFF`` byte, so longer values like ``abc`` stay inside while ``ac`` is the
    first key to cross the bound.
    """

    start_key: bytes
    end_key: bytes

    def contains(self, key: bytes) -> bool:
        return self.start_key <= key <= self.end_key


def prefix_range(prefix_key: bytes) -> KeyRange:
    """Build the inclusive seek-key range for a normalized ``prefix_key``.

    The lower bound is the prefix itself. The inclusive upper bound is the bare
    prefix (any trailing ``0x00`` terminator or ``0xFF`` padding stripped)
    followed by a ``0xFF`` byte. Every key that extends the prefix compares at or
    below this bound, while the first non-prefixed key compares above it. For
    example ``AB\x00`` yields the upper bound ``AB\xff``.
    """
    upper = bytearray(prefix_key)
    if upper and upper[-1] == 0x00:
        upper.pop()
    while upper and upper[-1] == 0xFF:
        upper.pop()
    if not upper:
        # The prefix is entirely 0xFF (after stripping); append one more 0xFF so
        # every extension of the original prefix remains at or below the bound.
        return KeyRange(prefix_key, prefix_key + b"\xff")

    upper.append(0xFF)
    return KeyRange(prefix_key, bytes(upper))


@dataclass(frozen=True)
class LegacySortParams:
    """The sorting parameters recovered after the initial key-only export.

    ``available`` is explicit so that a recovered parameter set can be
    distinguished from an empty/default placeholder when no usable parameters
    exist for an index.
    """

    key_most: int = JET_cbKeyMost_OLD
    var_seg_mac: int | None = None
    lcmap_flags: int | None = None
    locale_name: str | None = None
    available: bool = True

    @classmethod
    def unavailable(cls) -> LegacySortParams:
        return cls(available=False)

    @classmethod
    def from_index(cls, index: Index) -> LegacySortParams:
        record = index.record
        if record is None:
            return cls.unavailable()

        key_most = record.get("KeyMost") or JET_cbKeyMost_OLD
        var_seg_mac = record.get("VarSegMac") or key_most
        lcmap_flags = record.get("LCMapFlags")
        locale = record.get("LocaleName")
        locale_name = locale.decode("utf-16-le") if locale is not None else None
        return cls(key_most=key_most, var_seg_mac=var_seg_mac, lcmap_flags=lcmap_flags, locale_name=locale_name)


@dataclass(frozen=True)
class BoundaryVerdict:
    """The reviewed range membership of one original record value set."""

    state: BoundaryState
    key: bytes | None
    reasons: tuple[str, ...] = field(default_factory=tuple)

    @property
    def in_range(self) -> bool | None:
        """Return ``True``/``False`` for a decidable verdict, else ``None``."""
        if self.state is BoundaryState.IN_RANGE:
            return True
        if self.state in (BoundaryState.BEFORE_START, BoundaryState.AFTER_END, BoundaryState.NULL_NOT_INDEXED):
            return False
        return None


@dataclass(frozen=True)
class ReviewedRecord:
    """An original record paired with the key derived from its values."""

    identifier: object
    values: Mapping[str, RecordValue]
    key: bytes | None
    state: BoundaryState
    reasons: tuple[str, ...] = field(default_factory=tuple)


class BoundaryReviewer:
    """Re-check original record values against an exported index range.

    Args:
        index: The index whose normalization and null ordering must be applied.
        sort_params: The recovered legacy sorting parameters. When omitted, the
            parameters are read from the index catalog record, if present.
    """

    def __init__(self, index: Index, sort_params: LegacySortParams | None = None):
        self.index = index
        self.sort_params = sort_params or LegacySortParams.from_index(index)

    def build_key(self, values: Mapping[str, RecordValue]) -> bytes:
        """Normalize original values into the key form used by this index.

        This reproduces :meth:`Index.make_key`, including the ``KeyMost``
        truncation, while keeping the recovered legacy parameters explicit.
        """
        key_parts = []
        key_remaining = self.sort_params.key_most
        max_segment = self.sort_params.var_seg_mac or self.sort_params.key_most

        for column in self.index.columns:
            if column.name not in values:
                break
            value = values[column.name]
            if value is None and self.index.idb_flags & IDBFLAG.SortNullsHigh:
                # The shared encoder always emits the low-null prefix (0x00);
                # a SortNullsHigh index stores the high-null prefix instead.
                key_part = bytes([bPrefixNullHigh])
            else:
                key_part = encode_key(self.index, column, value, max_segment)
            key_parts.append(key_part)
            key_remaining -= len(key_part)
            if key_remaining <= 0:
                break

        key = b"".join(key_parts)
        if key_remaining < 0:
            key = key[: self.sort_params.key_most]
        return key

    def review(self, values: Mapping[str, RecordValue], key_range: KeyRange) -> BoundaryVerdict:
        """Determine whether one set of original values lies inside ``key_range``."""
        null_reasons = self._null_reasons(values)
        if null_reasons is not None and not null_reasons[0]:
            # The index policy excludes this null segment; no key can exist for it.
            return BoundaryVerdict(BoundaryState.NULL_NOT_INDEXED, None, null_reasons[1])

        unverifiable = self._unverifiable_reasons(values)
        if unverifiable:
            return BoundaryVerdict(BoundaryState.UNVERIFIABLE, None, tuple(unverifiable))

        key = self.build_key(values)
        reasons = tuple(null_reasons[1]) if null_reasons is not None else ()
        if key < key_range.start_key:
            return BoundaryVerdict(
                BoundaryState.BEFORE_START,
                key,
                (*reasons, "key sorts before the exported start key"),
            )
        if not key_range.contains(key):
            return BoundaryVerdict(
                BoundaryState.AFTER_END,
                key,
                (*reasons, "key sorts past the exported end key group"),
            )
        return BoundaryVerdict(
            BoundaryState.IN_RANGE,
            key,
            (*reasons, "key falls inside the exported prefix range"),
        )

    def review_records(
        self,
        records: Sequence[tuple[object, Mapping[str, RecordValue]]],
        key_range: KeyRange,
    ) -> list[ReviewedRecord]:
        """Review an ordered sequence of ``(identifier, values)`` records."""
        reviewed = []
        for identifier, values in records:
            verdict = self.review(values, key_range)
            reviewed.append(
                ReviewedRecord(
                    identifier=identifier,
                    values=dict(values),
                    key=verdict.key,
                    state=verdict.state,
                    reasons=verdict.reasons,
                )
            )
        return reviewed

    def first_upper_crossing(
        self,
        records: Sequence[tuple[object, Mapping[str, RecordValue]]],
        key_range: KeyRange,
    ) -> ReviewedRecord | None:
        """Return the earliest record whose normalized key crosses the upper bound.

        Records are inspected in the given order. The first record with a
        decidable key that sorts past the inclusive end key is the earliest
        crossing record. Records before the start key and unverifiable records
        do not qualify as an upper-bound crossing.
        """
        for reviewed in self.review_records(records, key_range):
            if reviewed.state is BoundaryState.AFTER_END:
                return reviewed
        return None

    def _null_reasons(self, values: Mapping[str, RecordValue]) -> tuple[bool, tuple[str, ...]] | None:
        """Return ``(indexed, reasons)`` for records containing a null segment.

        ``indexed`` is ``False`` when the index policy rejects null segments.
        Otherwise the record is still encoded and range-checked normally; the
        reasons only document whether nulls sort low (0x00) or high (0xC0).
        """
        null_columns = [column for column in self.index.columns if values.get(column.name) is None]
        if not null_columns:
            return None

        flags = self.index.idb_flags
        null_flags = IDBFLAG.AllowAllNulls | IDBFLAG.AllowFirstNull | IDBFLAG.AllowSomeNulls
        nulls_allowed = bool(flags & null_flags) and not bool(flags & IDBFLAG.NoNullSeg)

        if not nulls_allowed:
            return False, ("null segment is excluded by the index null policy",)

        null_names = ", ".join(column.name for column in null_columns)
        if flags & IDBFLAG.SortNullsHigh:
            return True, (f"high-sorting null prefix (0x{bPrefixNullHigh:02x}) for: {null_names}",)

        return True, (f"low-sorting null prefix (0x{bPrefixNull:02x}) for: {null_names}",)

    def _unverifiable_reasons(self, values: Mapping[str, RecordValue]) -> list[str]:
        reasons = []
        if not self.sort_params.available:
            reasons.append("no usable legacy sorting parameters were recovered for this index")

        for column in self.index.columns:
            if column.name not in values:
                break
            value = values[column.name]
            if value is None:
                continue
            if self._needs_unicode_normalization(column) and self.sort_params.lcmap_flags is None:
                reasons.append(
                    f"column {column.name!r} is unicode text but LCMapFlags are unavailable, "
                    "so its normalized sort key cannot be reconstructed"
                )
        return reasons

    @staticmethod
    def _needs_unicode_normalization(column: Column) -> bool:
        return column.is_text and column.encoding == CODEPAGE.UNICODE


def build_synthetic_index(
    name: str,
    columns: Sequence[Column],
    *,
    key_most: int = JET_cbKeyMost_OLD,
    var_seg_mac: int | None = None,
    idb_flags: IDBFLAG | None = None,
    idx_flags: IDXFLAG | None = None,
    lcmap_flags: int | None = None,
    locale_name: str | None = None,
) -> Index:
    """Build an in-memory index for synthetic boundary review samples.

    Real :class:`Index` objects are normally backed by catalog records and B+Tree
    pages. A boundary review only needs the column definitions and sorting
    parameters, so this helper provides a minimal, page-free index that reuses
    the exact same :func:`encode_key` normalization as a real index.
    """
    idb_flags = IDBFLAG(0) if idb_flags is None else idb_flags
    idx_flags = IDXFLAG(0) if idx_flags is None else idx_flags

    index = Index.__new__(Index)
    index.table = None
    index.db = None
    index.record = _SyntheticRecord(
        key_most=key_most,
        var_seg_mac=var_seg_mac if var_seg_mac is not None else key_most,
        lcmap_flags=lcmap_flags,
        locale_name=locale_name.encode("utf-16-le") if locale_name is not None else None,
    )
    index.name = name
    index.idb_flags = idb_flags
    index.idx_flags = idx_flags
    index._key_most = key_most
    index._var_seg_mac = var_seg_mac if var_seg_mac is not None else key_most
    index.__dict__["columns"] = list(columns)
    return index


class _SyntheticRecord:
    def __init__(
        self,
        *,
        key_most: int,
        var_seg_mac: int,
        lcmap_flags: int | None,
        locale_name: bytes | None,
    ):
        self._values = {
            "KeyMost": key_most,
            "VarSegMac": var_seg_mac,
            "LCMapFlags": lcmap_flags,
            "LocaleName": locale_name,
        }

    def get(self, name: str) -> RecordValue:
        return self._values.get(name)
