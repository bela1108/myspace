from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from dissect.database.sqlite3.sqlite3 import Row, RowLocation, SQLite3, Table

if TYPE_CHECKING:
    from collections.abc import Hashable, Iterable, Sequence
    from typing import BinaryIO


_ROW_META_KEYS = {
    "table",
    "table_name",
    "rowid",
    "row_id",
    "key",
    "native_rowid",
    "native_id",
    "generation",
    "copy_generation",
    "snapshot",
    "copy",
    "evidence",
    "page",
    "page_number",
    "offset",
    "cell_offset",
    "source",
    "archive",
    "proven",
    "interval",
    "range",
    "start",
    "end",
    "values",
    "content",
    "data",
    "row",
}


def _freeze(value: Any) -> Any:
    """Return a hashable representation of a SQLite value."""
    if isinstance(value, memoryview):
        return bytes(value)
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, tuple):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, dict):
        return tuple(sorted((_freeze(key), _freeze(item)) for key, item in value.items()))
    return value


def _content_key(values: Sequence[Any]) -> tuple[Any, ...]:
    return tuple(_freeze(value) for value in values)


def _hashable(value: Any) -> Any:
    value = _freeze(value)
    try:
        hash(value)
    except TypeError:
        return repr(value)
    return value


def _normalize_interval(interval: Any) -> tuple[int | None, int | None]:
    if interval is None:
        return (None, None)

    if isinstance(interval, range):
        start = interval.start
        end = interval.stop - 1
        if interval.step != 1:
            raise ValueError("Only contiguous rowid intervals are supported")
        return (start, end)

    if isinstance(interval, slice):
        return (interval.start, interval.stop)

    if not isinstance(interval, (tuple, list)) or len(interval) != 2:
        raise ValueError(f"Invalid rowid interval: {interval!r}")

    start, end = interval
    if start is not None and end is not None and start > end:
        raise ValueError(f"Invalid rowid interval: start {start} is greater than end {end}")

    return (start, end)


def _in_interval(rowid: int, interval: tuple[int | None, int | None]) -> bool:
    start, end = interval
    return (start is None or rowid >= start) and (end is None or rowid <= end)


@dataclass(frozen=True)
class ObservedRow:
    """A row observed in one database copy.

    Args:
        table: Name of the table the row belongs to.
        rowid: Native row identifier in that database copy.
        values: The complete row content.
        generation: Evidence-backed generation of the database copy. Two
            observations with the same generation are copies of the same
            database state.
        evidence: Optional evidence that supports ``generation``.
        page: Optional page number of the native row location.
        offset: Optional cell offset of the native row location.
        source: Optional label for the archive that supplied the observation.
        proven: Whether ``generation`` may be used to prove identity. A row
            without a generation can never be proven to be a repeat capture.
    """

    table: str
    rowid: int
    values: tuple[Any, ...]
    generation: Hashable | None = None
    evidence: Any = None
    page: int | None = None
    offset: int | None = None
    source: str | None = None
    proven: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "values", tuple(self.values))
        object.__setattr__(self, "generation", _hashable(self.generation))
        if self.generation is None:
            object.__setattr__(self, "proven", False)

    @property
    def content(self) -> tuple[Any, ...]:
        """Return the row content in a hashable form."""
        return _content_key(self.values)

    @property
    def location(self) -> RowLocation:
        """Return the native location included with this observation."""
        return RowLocation(self.table, self.rowid, self.page, self.offset)

    @property
    def native_location(self) -> RowLocation:
        """Alias for :attr:`location`."""
        return self.location

    @classmethod
    def from_row(
        cls,
        row: Row,
        *,
        generation: Hashable | None = None,
        evidence: Any = None,
        source: str | None = None,
        proven: bool = True,
    ) -> ObservedRow:
        """Create an observation from a parsed SQLite row."""
        return cls(
            table=row._table.name,
            rowid=row.rowid,
            values=tuple(value for _, value in row),
            generation=generation,
            evidence=evidence,
            page=row.page,
            offset=row.offset,
            source=source,
            proven=proven,
        )


class Capture:
    """A partial capture of a SQLite table from one archive.

    A capture is bounded by an inclusive native ``rowid`` interval and is
    tagged with an evidence-backed database copy generation. Rows can either be
    supplied directly or be read from ``db`` using the table and interval.

    Args:
        rows: Rows that were submitted by the archive. These can be parsed
            :class:`~dissect.database.sqlite3.Row` objects, :class:`ObservedRow`
            objects, mappings or ``(rowid, values)`` tuples.
        table: Table name (or :class:`~dissect.database.sqlite3.Table`).
        generation: Evidence-backed database copy generation.
        interval: Inclusive ``(start, end)`` native rowid interval.
        start: Alternative inclusive interval start.
        end: Alternative inclusive interval end.
        evidence: Evidence supporting the generation claim.
        source: Archive label.
        db: Optional database copy to read rows from when ``rows`` is omitted.
        proven: Whether the generation is evidence-backed. Defaults to
            ``generation is not None``.
    """

    def __init__(
        self,
        rows: Iterable[Any] | None = None,
        *,
        table: str | Table | None = None,
        generation: Hashable | None = None,
        interval: Any = None,
        rowid_range: Any = None,
        start: int | None = None,
        end: int | None = None,
        evidence: Any = None,
        source: str | None = None,
        db: Any = None,
        proven: bool | None = None,
    ):
        if isinstance(table, Table):
            if db is None:
                db = table
            table = table.name

        if interval is None and rowid_range is not None:
            interval = rowid_range

        if interval is None and (start is not None or end is not None):
            interval = (start, end)

        self.rows = tuple(rows) if rows is not None else None
        self.table = table
        self.generation = _hashable(generation)
        self.interval = _normalize_interval(interval)
        self.evidence = evidence
        self.source = source
        self.db = db
        self.proven = generation is not None if proven is None else bool(proven)

    def __repr__(self) -> str:
        return (
            f"<Capture table={self.table} generation={self.generation!r} "
            f"interval={self.interval} rows={None if self.rows is None else len(self.rows)}>"
        )

    @property
    def rowid_range(self) -> tuple[int | None, int | None]:
        """Alias for :attr:`interval`."""
        return self.interval

    @classmethod
    def from_mapping(cls, mapping: Mapping[str, Any]) -> Capture:
        """Create a capture from a mapping."""
        rows = mapping.get("rows", mapping.get("records", mapping.get("observations")))
        table = mapping.get("table", mapping.get("table_name"))
        generation = mapping.get(
            "generation",
            mapping.get("copy_generation", mapping.get("snapshot", mapping.get("copy"))),
        )
        interval = mapping.get("interval", mapping.get("rowid_range", mapping.get("row_range", mapping.get("range"))))
        evidence = mapping.get("evidence")
        source = mapping.get("source", mapping.get("archive"))
        db = mapping.get("db", mapping.get("database", mapping.get("path")))
        proven = mapping.get("proven")

        row_like = any(key in mapping for key in ("rowid", "row_id", "native_rowid", "values", "content"))
        capture_like = any(
            key in mapping
            for key in (
                "rows",
                "records",
                "observations",
                "db",
                "database",
                "path",
                "generation",
                "copy_generation",
                "snapshot",
                "interval",
                "rowid_range",
                "row_range",
                "range",
                "start",
                "end",
            )
        )
        if rows is None and row_like and not capture_like:
            rows = (mapping,)

        return cls(
            rows=rows,
            table=table,
            generation=generation,
            interval=interval,
            start=mapping.get("start"),
            end=mapping.get("end"),
            evidence=evidence,
            source=source,
            db=db,
            proven=proven,
        )

    def observations(self, db: SQLite3 | Table | None = None, table: str | None = None) -> tuple[ObservedRow, ...]:
        """Return all observations in this capture, filtered to the interval."""
        capture_table = self.table or table

        if self.rows is None:
            source = self.db if self.db is not None else db
            if source is None:
                return ()

            table_obj = _table_from_source(source, capture_table)
            rows: Iterable[Any] = table_obj.rows()
        else:
            rows = self.rows

        observations = []
        for item in rows:
            observation = _coerce_observation(item, self, capture_table)
            if _in_interval(observation.rowid, self.interval):
                observations.append(observation)

        return tuple(observations)


def _coerce_observation(item: Any, capture: Capture, table: str | None) -> ObservedRow:
    if isinstance(item, ObservedRow):
        if item.generation is None and capture.generation is not None:
            return ObservedRow(
                table=item.table or table or "",
                rowid=item.rowid,
                values=item.values,
                generation=capture.generation,
                evidence=item.evidence if item.evidence is not None else capture.evidence,
                page=item.page,
                offset=item.offset,
                source=item.source or capture.source,
                proven=capture.proven,
            )
        return item

    if isinstance(item, Row):
        return ObservedRow.from_row(
            item,
            generation=capture.generation,
            evidence=capture.evidence,
            source=capture.source,
            proven=capture.proven,
        )

    if isinstance(item, Mapping):
        item_table = item.get("table", item.get("table_name", table or capture.table or ""))
        rowid = _first_present(item, ("rowid", "row_id", "native_rowid", "native_id", "key", "id"))
        if rowid is None:
            raise ValueError(f"Row observation has no native rowid: {item!r}")

        if "values" in item:
            values = item["values"]
        elif "content" in item:
            values = item["content"]
        elif "data" in item:
            values = item["data"]
        elif "row" in item:
            values = item["row"]
        else:
            values = tuple(value for key, value in item.items() if key not in _ROW_META_KEYS)

        if not isinstance(values, (tuple, list)):
            values = (values,)

        generation = _first_present(item, ("generation", "copy_generation", "snapshot", "copy"), capture.generation)
        evidence = item.get("evidence", capture.evidence)
        proven = item.get("proven", capture.proven)

        return ObservedRow(
            table=str(item_table),
            rowid=int(rowid),
            values=tuple(values),
            generation=generation,
            evidence=evidence,
            page=item.get("page", item.get("page_number")),
            offset=item.get("offset", item.get("cell_offset")),
            source=item.get("source", item.get("archive", capture.source)),
            proven=bool(proven),
        )

    if isinstance(item, (tuple, list)):
        if len(item) == 2 and isinstance(item[1], (tuple, list, Mapping)):
            rowid, values = item
            meta = {}
        elif len(item) == 3 and isinstance(item[2], Mapping):
            rowid, values, meta = item
        else:
            rowid, values, meta = item[0], item[1:], {}

        if isinstance(values, Mapping):
            values = tuple(values.values())
        elif not isinstance(values, (tuple, list)):
            values = (values,)

        return ObservedRow(
            table=str(meta.get("table", table or capture.table or "")),
            rowid=int(rowid),
            values=tuple(values),
            generation=meta.get("generation", capture.generation),
            evidence=meta.get("evidence", capture.evidence),
            page=meta.get("page"),
            offset=meta.get("offset"),
            source=meta.get("source", capture.source),
            proven=bool(meta.get("proven", capture.proven)),
        )

    if isinstance(item, int):
        return ObservedRow(
            table=str(table or capture.table or ""),
            rowid=item,
            values=(),
            generation=capture.generation,
            evidence=capture.evidence,
            source=capture.source,
            proven=capture.proven,
        )

    raise TypeError(f"Unsupported row observation: {item!r}")


def _first_present(mapping: Mapping[str, Any], keys: Iterable[str], default: Any = None) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return default


def _table_from_source(source: Any, table: str | None) -> Table:
    if isinstance(source, Table):
        return source

    if isinstance(source, SQLite3):
        if table is not None:
            table_obj = source.table(table)
            if table_obj is None:
                raise KeyError(table)
            return table_obj

        tables = list(source.tables())
        if len(tables) != 1:
            raise ValueError("A table name is required when the database has zero or multiple tables")
        return tables[0]

    raise TypeError(f"Unsupported database source: {source!r}")


def _is_source(value: Any) -> bool:
    if isinstance(value, (SQLite3, Table, Path, str)):
        return True
    return hasattr(value, "read") and hasattr(value, "seek")


def _coerce_capture(value: Any) -> Capture:
    if isinstance(value, Capture):
        return value

    if isinstance(value, Mapping):
        return Capture.from_mapping(value)

    if isinstance(value, (Row, ObservedRow)):
        return Capture(rows=(value,))

    if isinstance(value, (tuple, list)):
        if len(value) == 3:
            generation, start, end = value
            return Capture(generation=generation, interval=(start, end))
        if len(value) == 4:
            generation, start, end, rows = value
            return Capture(rows=rows, generation=generation, interval=(start, end))
        if len(value) == 2:
            generation, rows = value
            return Capture(rows=rows, generation=generation)

    raise TypeError(f"Unsupported capture: {value!r}")


def _ensure_captures(value: Any) -> Iterable[Any]:
    if isinstance(value, (Capture, Mapping, Row, ObservedRow)):
        return (value,)
    return value


def _sort_observation(observation: ObservedRow) -> tuple[Any, ...]:
    return (
        str(observation.table),
        observation.rowid,
        observation.page is None,
        observation.page or 0,
        observation.offset is None,
        observation.offset or 0,
        str(observation.generation),
        observation.proven,
        repr(_freeze(observation.evidence)),
        observation.source or "",
        repr(observation.content),
    )


@dataclass(frozen=True)
class RowAudit:
    """Reconciliation result for all observations of one native row."""

    table: str
    rowid: int
    observations: tuple[ObservedRow, ...]
    duplicate_rows: tuple[ObservedRow, ...]
    generations: tuple[Hashable, ...]
    contents: tuple[tuple[Any, ...], ...]
    minimum: int
    maximum: int
    ambiguous: bool
    conflict: bool = False

    @property
    def location(self) -> RowLocation:
        first = self.observations[0]
        return first.location

    @property
    def duplicate_captures(self) -> int:
        return len(self.duplicate_rows)

    @property
    def lower_bound(self) -> int:
        return self.minimum

    @property
    def upper_bound(self) -> int:
        return self.maximum

    @property
    def min_count(self) -> int:
        return self.minimum

    @property
    def max_count(self) -> int:
        return self.maximum

    @property
    def count(self) -> tuple[int, int]:
        return (self.minimum, self.maximum)

    @property
    def bounds(self) -> tuple[int, int]:
        return self.count


@dataclass(frozen=True)
class ReviewResult:
    """The result of reviewing partial table captures.

    ``minimum`` and ``maximum`` are the bounds on the number of distinct
    native rows represented by the observations. They differ when two
    observations reference the same rowid in different database copy
    generations and it cannot be proven whether that rowid still identifies
    the same physical row.

    ``duplicate_rows`` only contains observations that are proven repeat
    captures: the same rowid in the same evidence-backed generation.
    """

    observations: tuple[ObservedRow, ...]
    rows: tuple[RowAudit, ...]
    minimum: int
    maximum: int
    duplicate_rows: tuple[ObservedRow, ...]
    ambiguous_rows: tuple[RowAudit, ...]
    same_content_groups: tuple[tuple[str, tuple[Any, ...], tuple[int, ...]], ...]
    same_content_rows: int
    value_dedup_count: int
    value_collapsed_rows: int
    conflicts: tuple[RowAudit, ...]

    def __repr__(self) -> str:
        return (
            f"<ReviewResult observations={len(self.observations)} minimum={self.minimum} "
            f"maximum={self.maximum} duplicate_captures={len(self.duplicate_rows)}>"
        )

    @property
    def total_observations(self) -> int:
        return len(self.observations)

    @property
    def lower_bound(self) -> int:
        return self.minimum

    @property
    def upper_bound(self) -> int:
        return self.maximum

    @property
    def lower(self) -> int:
        return self.minimum

    @property
    def upper(self) -> int:
        return self.maximum

    @property
    def min_count(self) -> int:
        return self.minimum

    @property
    def max_count(self) -> int:
        return self.maximum

    @property
    def count(self) -> tuple[int, int]:
        return (self.minimum, self.maximum)

    @property
    def bounds(self) -> tuple[int, int]:
        return self.count

    @property
    def duplicate_captures(self) -> int:
        return len(self.duplicate_rows)

    @property
    def proven_duplicate_captures(self) -> int:
        return len(self.duplicate_rows)

    @property
    def duplicate_count(self) -> int:
        return len(self.duplicate_rows)

    @property
    def ambiguous_groups(self) -> int:
        return len(self.ambiguous_rows)

    @property
    def ambiguous_count(self) -> int:
        return len(self.ambiguous_rows)

    @property
    def distinct_references(self) -> int:
        """Return the number of distinct ``(generation, native rowid)`` references."""
        return len(self.observations) - len(self.duplicate_rows)

    @property
    def distinct_rows(self) -> int:
        """Return the minimum number of distinct native rows."""
        return self.minimum

    @property
    def distinct_count(self) -> int:
        """Alias for :attr:`distinct_rows`."""
        return self.minimum

    @property
    def same_content_count(self) -> int:
        """Alias for :attr:`same_content_rows`."""
        return self.same_content_rows

    @property
    def rowids(self) -> tuple[int, ...]:
        """Return all observed native rowids in ascending order."""
        return tuple(sorted({observation.rowid for observation in self.observations}))

    @property
    def effective_interval(self) -> tuple[int | None, int | None]:
        """Return the inclusive interval covered by the observations."""
        rowids = self.rowids
        return (rowids[0], rowids[-1]) if rowids else (None, None)

    @property
    def interval(self) -> tuple[int | None, int | None]:
        """Alias for :attr:`effective_interval`."""
        return self.effective_interval

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly summary of the review."""
        return {
            "observations": self.total_observations,
            "minimum": self.minimum,
            "maximum": self.maximum,
            "duplicate_captures": len(self.duplicate_rows),
            "distinct_references": self.distinct_references,
            "ambiguous_groups": len(self.ambiguous_rows),
            "same_content_rows": self.same_content_rows,
            "rowids": list(self.rowids),
            "interval": list(self.effective_interval),
            "value_dedup_count": self.value_dedup_count,
            "value_collapsed_rows": self.value_collapsed_rows,
            "conflicts": len(self.conflicts),
        }

    def to_dict(self) -> dict[str, Any]:
        """Alias for :meth:`as_dict`."""
        return self.as_dict()


def _build_result(observations: Iterable[ObservedRow]) -> ReviewResult:
    observations = tuple(sorted(observations, key=_sort_observation))
    if not observations:
        return ReviewResult((), (), 0, 0, (), (), (), 0, 0, 0, ())

    groups: dict[tuple[str, int], list[ObservedRow]] = {}
    for observation in observations:
        groups.setdefault((observation.table, observation.rowid), []).append(observation)

    rows = []
    duplicate_rows = []
    ambiguous_rows = []
    conflicts = []

    for (table, rowid), group in sorted(groups.items(), key=lambda item: (item[0][0], item[0][1])):
        group = tuple(sorted(group, key=_sort_observation))

        generation_groups: dict[Hashable, list[ObservedRow]] = {}
        unproven = []
        for observation in group:
            if observation.proven and observation.generation is not None:
                generation_groups.setdefault(observation.generation, []).append(observation)
            else:
                unproven.append(observation)

        group_duplicates = []
        for generation_observations in generation_groups.values():
            if len(generation_observations) > 1:
                group_duplicates.extend(generation_observations[1:])

        contents = tuple(dict.fromkeys(observation.content for observation in group))
        conflict = any(
            len({observation.content for observation in generation_observations}) > 1
            for generation_observations in generation_groups.values()
        )

        maximum = len(generation_groups) + len(unproven)
        minimum = 1
        ambiguous = maximum > minimum

        audit = RowAudit(
            table=table,
            rowid=rowid,
            observations=group,
            duplicate_rows=tuple(group_duplicates),
            generations=tuple(dict.fromkeys(observation.generation for observation in group)),
            contents=contents,
            minimum=minimum,
            maximum=maximum,
            ambiguous=ambiguous,
            conflict=conflict,
        )

        rows.append(audit)
        duplicate_rows.extend(group_duplicates)
        if ambiguous:
            ambiguous_rows.append(audit)
        if conflict:
            conflicts.append(audit)

    content_groups: dict[tuple[str, tuple[Any, ...]], set[int]] = {}
    for observation in observations:
        content_groups.setdefault((observation.table, observation.content), set()).add(observation.rowid)

    same_content_groups = []
    same_content_rows = 0
    value_collapsed_rows = 0
    for (table, content), rowids in sorted(content_groups.items(), key=lambda item: (item[0][0], repr(item[0][1]))):
        if len(rowids) > 1:
            ordered_rowids = tuple(sorted(rowids))
            same_content_groups.append((table, content, ordered_rowids))
            same_content_rows += len(ordered_rowids)
            value_collapsed_rows += len(ordered_rowids) - 1

    return ReviewResult(
        observations=observations,
        rows=tuple(rows),
        minimum=sum(row.minimum for row in rows),
        maximum=sum(row.maximum for row in rows),
        duplicate_rows=tuple(duplicate_rows),
        ambiguous_rows=tuple(ambiguous_rows),
        same_content_groups=tuple(same_content_groups),
        same_content_rows=same_content_rows,
        value_dedup_count=len(content_groups),
        value_collapsed_rows=value_collapsed_rows,
        conflicts=tuple(conflicts),
    )


def review(
    source: SQLite3 | Table | Path | str | BinaryIO | Iterable[Any] | None = None,
    table: str | Table | Iterable[Any] | None = None,
    captures: Iterable[Any] | None = None,
    *,
    db: SQLite3 | Table | Path | str | BinaryIO | None = None,
) -> ReviewResult:
    """Review one or more partial captures of a SQLite table.

    The function accepts either a database source or an iterable of captures.
    A database source is a :class:`~dissect.database.sqlite3.SQLite3`, a
    :class:`~dissect.database.sqlite3.Table`, a path or a binary file handle.

    Examples:
        >>> result = review(db, "roster", [Capture(generation=1, interval=(1, 10))])
        >>> result = review([Capture(rows=rows, generation=1, interval=(1, 10))])

    Args:
        source: Database source or an iterable of captures.
        table: Table name, table object, or an iterable of captures.
        captures: Iterable of :class:`Capture` objects (or compatible values).
        db: Alternative keyword for the database source.

    Returns:
        A :class:`ReviewResult` with proven duplicate captures, distinct-row
        bounds and same-content/different-row accounting.
    """
    source_db = db
    table_name: str | None = None
    input_captures = captures

    if _is_source(source):
        if source_db is None:
            source_db = source
    elif source is not None:
        if input_captures is not None:
            raise TypeError("Captures were provided both positionally and by keyword")
        input_captures = source

    if isinstance(table, Table):
        if source_db is None:
            source_db = table
        table_name = table.name
    elif isinstance(table, str):
        table_name = table
    elif table is not None:
        if input_captures is not None:
            raise TypeError("Captures were provided both as the table argument and by keyword")
        input_captures = table

    if isinstance(source_db, Table):
        table_name = table_name or source_db.name

    if input_captures is None:
        raise TypeError("At least one capture is required")

    opened = []
    source: SQLite3 | Table | None
    if isinstance(source_db, (str, Path)):
        source = SQLite3(Path(source_db))
        opened.append(source)
    elif isinstance(source_db, (SQLite3, Table)):
        source = source_db
    elif source_db is not None and hasattr(source_db, "read"):
        source = SQLite3(source_db)
    else:
        source = None

    try:
        observations = []
        for value in _ensure_captures(input_captures):
            capture = _coerce_capture(value)

            capture_db = capture.db
            if isinstance(capture_db, (str, Path)):
                capture_db = SQLite3(Path(capture_db))
                opened.append(capture_db)
            elif capture_db is not None and not isinstance(capture_db, (SQLite3, Table)):
                capture_db = SQLite3(capture_db)

            if capture_db is not None:
                capture.db = capture_db
            observations.extend(capture.observations(capture_db or source, table_name))

        return _build_result(observations)
    finally:
        for database in opened:
            database.close()


def reconcile(*args: Any, **kwargs: Any) -> ReviewResult:
    """Alias for :func:`review`."""
    return review(*args, **kwargs)


def audit(*args: Any, **kwargs: Any) -> ReviewResult:
    """Alias for :func:`review`."""
    return review(*args, **kwargs)


def review_captures(*args: Any, **kwargs: Any) -> ReviewResult:
    """Alias for :func:`review`."""
    return review(*args, **kwargs)


def review_table(*args: Any, **kwargs: Any) -> ReviewResult:
    """Alias for :func:`review`."""
    return review(*args, **kwargs)


def audit_table(*args: Any, **kwargs: Any) -> ReviewResult:
    """Alias for :func:`review`."""
    return review(*args, **kwargs)


def reconcile_captures(*args: Any, **kwargs: Any) -> ReviewResult:
    """Alias for :func:`review`."""
    return review(*args, **kwargs)


def capture_table(
    source: SQLite3 | Table | Path | str | BinaryIO,
    table: str | None = None,
    *,
    generation: Hashable | None = None,
    interval: Any = None,
    start: int | None = None,
    end: int | None = None,
    evidence: Any = None,
    source_name: str | None = None,
) -> Capture:
    """Create a capture that reads rows from a database source."""
    return Capture(
        table=table,
        generation=generation,
        interval=interval,
        start=start,
        end=end,
        evidence=evidence,
        source=source_name,
        db=source,
    )


def compare(
    left: SQLite3 | Table | Path | str | BinaryIO,
    right: SQLite3 | Table | Path | str | BinaryIO,
    table: str | Table | None = None,
    *,
    left_generation: Hashable | None = None,
    right_generation: Hashable | None = None,
    left_interval: Any = None,
    right_interval: Any = None,
    left_evidence: Any = None,
    right_evidence: Any = None,
) -> ReviewResult:
    """Review two database copies as a pair of captures."""
    return review(
        [
            Capture(
                table=table,
                db=left,
                generation=left_generation,
                interval=left_interval,
                evidence=left_evidence,
            ),
            Capture(
                table=table,
                db=right,
                generation=right_generation,
                interval=right_interval,
                evidence=right_evidence,
            ),
        ]
    )


def _parse_interval(value: str) -> tuple[int | None, int | None]:
    value = value.strip()
    if not value:
        return (None, None)
    for separator in ("..", "-", ","):
        if separator in value:
            start, end = value.split(separator, 1)
            return (int(start) if start.strip() else None, int(end) if end.strip() else None)
    raise argparse.ArgumentTypeError(f"Invalid interval: {value!r}")


def _load_manifest(path: str) -> tuple[list[Any], str | None]:
    data = json.load(sys.stdin) if path == "-" else json.loads(Path(path).read_text())

    if isinstance(data, list):
        return data, None

    if isinstance(data, dict):
        captures = data.get("captures", data.get("records"))
        if captures is None:
            captures = [data]
        return list(captures), data.get("table")

    raise ValueError("Manifest must be a capture, a list of captures or an object with captures")


def main(argv: list[str] | None = None) -> int:
    """Command line entry point for reviewing captured SQLite rows."""
    parser = argparse.ArgumentParser(description="Review partial SQLite table captures without collapsing equal values")
    parser.add_argument("--table", help="table name")
    parser.add_argument("--manifest", help="JSON capture manifest, or - for stdin")
    parser.add_argument(
        "--capture",
        action="append",
        default=[],
        help="capture as JSON object (may be repeated)",
    )
    parser.add_argument("--database", help="database copy for a single inline capture")
    parser.add_argument("--generation", help="evidence-backed generation for a single inline capture")
    parser.add_argument("--interval", type=_parse_interval, help="inclusive native rowid interval, e.g. 1..20")
    parser.add_argument("--details", action="store_true", help="include per-row review details")
    args = parser.parse_args(argv)

    captures: list[Any] = []
    table = args.table

    if args.manifest:
        manifest_captures, manifest_table = _load_manifest(args.manifest)
        captures.extend(manifest_captures)
        table = table or manifest_table

    captures.extend(json.loads(value) for value in args.capture)

    if args.database:
        captures.append(
            Capture(
                table=table,
                db=args.database,
                generation=args.generation,
                interval=args.interval,
            )
        )

    if not captures:
        parser.error("provide --manifest, --capture or --database")

    result = review(captures=captures, table=table)
    output = result.as_dict()
    output["table"] = table

    if args.details:
        output["rows"] = [
            {
                "table": row.table,
                "rowid": row.rowid,
                "minimum": row.minimum,
                "maximum": row.maximum,
                "duplicate_captures": row.duplicate_captures,
                "ambiguous": row.ambiguous,
                "generations": [str(generation) for generation in row.generations],
                "contents": [list(content) for content in row.contents],
            }
            for row in result.rows
        ]

    print(json.dumps(output, default=str, sort_keys=True))
    return 0


__all__ = [
    "AuditResult",
    "Capture",
    "ObservedRow",
    "Reconciliation",
    "ReviewReport",
    "ReviewResult",
    "RowAudit",
    "RowObservation",
    "Snapshot",
    "audit",
    "audit_table",
    "capture_table",
    "compare",
    "main",
    "reconcile",
    "reconcile_captures",
    "review",
    "review_captures",
    "review_table",
]


Snapshot = Capture
AuditResult = ReviewResult
ReviewReport = ReviewResult
Reconciliation = ReviewResult
RowObservation = ObservedRow


if __name__ == "__main__":
    raise SystemExit(main())
