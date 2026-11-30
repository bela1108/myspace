"""Time-directed table lineage analysis for SQLite snapshot sequences.

SQLite reuses rowids, root pages and table names after ``DROP TABLE``. Those observations are therefore
evidence, not identity. This module correlates the same table name across snapshots ordered oldest to
newest and keeps every reasonable interpretation of each transition:

* the catalog declaration and normalized field layout explain whether the table continued or was rebuilt;
* row content, declared primary keys and rowids explain which individual rows can be followed;
* matching root pages add a small amount of corroboration, but never decide a transition on their own;
* a table absent from an intermediate snapshot creates a gap, so both a drop/recreate and an unobserved
  continuation remain possible.

The result is a :class:`LineageReport`. Table transitions expose ranked candidates, while
:meth:`TableLineage.trace` and :meth:`LineageReport.trace_row` follow a concrete row observation and stop
with a structured :class:`Witness` when no confirmable identity remains.

Example:
    .. code-block:: python

        report = analyze_lineage([old_bytes, middle_bytes, final_bytes])
        lineage = report.table("accounts")
        assert lineage.transitions[-1].preferred.kind == "recreation"

        trace = report.trace_row("accounts", snapshot=0, rowid=1)
        assert trace.reaches_final is False
        assert "table.recreated" in trace.codes
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from io import BytesIO
from itertools import pairwise
from pathlib import Path
from typing import TYPE_CHECKING, Any

from dissect.database.sqlite3.sqlite3 import Column, SQLite3
from dissect.database.sqlite3.util import parse_table_columns_constraints, split_sql_list

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Sequence
    from datetime import datetime
    from typing import BinaryIO

    from dissect.database.sqlite3.sqlite3 import Row, Table


CONTINUATION = "continuation"
RECREATION = "recreation"

CONFIRMED = "confirmed"
PROBABLE = "probable"
NO_ROW_IDENTITY = "no_row_identity"
TABLE_RECREATED = "table_recreated"
SNAPSHOT_GAP = "snapshot_gap"

_CONSTRAINT_SPLIT = re.compile(
    r"\s+(?=(?:PRIMARY|NOT|UNIQUE|CHECK|DEFAULT|COLLATE|REFERENCES|GENERATED|AS)\b)",
    re.IGNORECASE,
)
_WHITESPACE = re.compile(r"\s+")


@dataclass(frozen=True, slots=True)
class Snapshot:
    """A timestamped SQLite image in a lineage sequence.

    Snapshots are ordered oldest to newest by their position in the sequence passed to
    :func:`analyze_lineage`. The optional ``timestamp`` is metadata only; it is not used to reorder the
    sequence, so callers remain in control of the time direction.
    """

    label: str
    database: SQLite3
    timestamp: datetime | float | str | None = None

    @classmethod
    def from_bytes(
        cls,
        label: str,
        data: bytes | bytearray | memoryview,
        *,
        timestamp: datetime | float | str | None = None,
    ) -> Snapshot:
        """Create a snapshot from an in-memory SQLite database image."""
        return cls(label, SQLite3(BytesIO(bytes(data))), timestamp)


@dataclass(frozen=True, slots=True)
class ColumnLayout:
    """The declared layout and affinity of a single column."""

    name: str
    declared_type: str
    affinity: str
    not_null: bool
    default: Any
    primary_key: bool


@dataclass(frozen=True, slots=True)
class RowIdentity:
    """A row observed at one point in time.

    ``rowid`` is the b-tree key (the physical rowid for rowid tables). It is deliberately kept separate
    from ``primary_key`` and ``digest``: a reused rowid is an observation, not an identity.
    """

    snapshot: str
    snapshot_index: int
    table: str
    rowid: int | None
    page: int
    cell_offset: int
    columns: tuple[str, ...]
    values: tuple[Any, ...]
    primary_key: tuple[tuple[str, Any], ...]
    digest: str
    extra: tuple[Any, ...] = ()

    @property
    def uid(self) -> tuple[str, int, str, int, int, str]:
        """A stable reference to this exact observation."""
        return (self.snapshot, self.snapshot_index, self.table, self.page, self.cell_offset, self.digest)

    @property
    def key_columns(self) -> tuple[str, ...]:
        return tuple(name.casefold() for name, _ in self.primary_key)

    @property
    def key_values(self) -> tuple[Any, ...]:
        return tuple(value for _, value in self.primary_key)

    @property
    def key_digest(self) -> str | None:
        if not self.primary_key:
            return None
        return _digest([[name, _token(value)] for name, value in self.primary_key])

    @property
    def key_description(self) -> str:
        if not self.primary_key:
            return "<no declared primary key>"
        return "(" + ", ".join(f"{name}={value!r}" for name, value in self.primary_key) + ")"

    def value(self, name: str) -> Any:
        for column, value in zip(self.columns, self.values, strict=True):
            if column.casefold() == name.casefold():
                return value
        raise KeyError(name)

    def __repr__(self) -> str:
        return (
            f"<RowIdentity snapshot={self.snapshot!r} table={self.table!r} rowid={self.rowid!r} "
            f"key={self.key_description} page={self.page}>"
        )


@dataclass(frozen=True, slots=True)
class TableVersion:
    """One appearance of a table name in one snapshot."""

    snapshot: Snapshot
    snapshot_index: int
    name: str
    root_page: int
    sql: str
    columns: tuple[ColumnLayout, ...]
    primary_key: tuple[str, ...]
    table_constraints: tuple[str, ...]
    without_rowid: bool
    strict: bool
    layout_digest: str
    schema_digest: str
    sql_digest: str
    rows: tuple[RowIdentity, ...]
    schema_cookie: int
    change_counter: int
    page_count: int

    @property
    def column_names(self) -> tuple[str, ...]:
        return tuple(column.name for column in self.columns)

    @property
    def label(self) -> str:
        return f"{self.name}@{self.snapshot.label}"

    def row_by_rowid(self, rowid: int) -> RowIdentity | None:
        for row in self.rows:
            if row.rowid == rowid:
                return row
        return None

    def row_by_primary_key(self, *values: Any) -> RowIdentity | None:
        if len(values) != len(self.primary_key):
            raise ValueError(f"Expected {len(self.primary_key)} primary key values, got {len(values)}")

        wanted = _digest(
            [[name.casefold(), _token(value)] for name, value in zip(self.primary_key, values, strict=True)]
        )
        for row in self.rows:
            if row.key_digest == wanted:
                return row
        return None

    def __repr__(self) -> str:
        return f"<TableVersion {self.label} root_page={self.root_page} rows={len(self.rows)}>"


@dataclass(frozen=True, slots=True)
class Evidence:
    """One observation supporting a table-lineage candidate."""

    code: str
    detail: str
    supports: str
    weight: float


@dataclass(frozen=True, slots=True)
class RowMatch:
    """A row-level correspondence between two table versions."""

    earlier: RowIdentity
    later: RowIdentity
    basis: tuple[str, ...]
    shared_columns: tuple[str, ...]
    missing_earlier: tuple[str, ...]
    missing_later: tuple[str, ...]
    content_equal: bool
    key_equal: bool
    rowid_equal: bool
    confirmed: bool
    probable: bool

    @property
    def codes(self) -> tuple[str, ...]:
        codes = []
        if self.confirmed:
            codes.append("row.identity_confirmed")
        elif self.probable:
            codes.append("row.identity_probable")
        elif self.key_equal:
            codes.append("row.key_reused_content_changed")
        elif self.rowid_equal:
            codes.append("row.rowid_reused_content_changed")
        else:
            codes.append("row.content_changed")

        if self.missing_earlier:
            codes.append("row.columns_removed")
        if self.missing_later:
            codes.append("row.columns_added")
        return tuple(codes)

    def __repr__(self) -> str:
        return (
            f"<RowMatch {self.earlier.snapshot!r}->{self.later.snapshot!r} basis={self.basis} "
            f"confirmed={self.confirmed} probable={self.probable}>"
        )


@dataclass(frozen=True, slots=True)
class TableCandidate:
    """A plausible explanation for one table-name transition."""

    kind: str
    confidence: float
    evidence: tuple[Evidence, ...]
    row_matches: tuple[RowMatch, ...]
    matched_earlier: int
    matched_later: int

    @property
    def codes(self) -> tuple[str, ...]:
        return tuple(item.code for item in self.evidence)

    @property
    def reasons(self) -> tuple[str, ...]:
        return tuple(item.detail for item in self.evidence)

    def __repr__(self) -> str:
        return f"<TableCandidate kind={self.kind!r} confidence={self.confidence:.2f}>"


@dataclass(frozen=True, slots=True)
class TableTransition:
    """A forward-only transition between two appearances of the same table name."""

    earlier: TableVersion
    later: TableVersion
    candidates: tuple[TableCandidate, ...]
    skipped: tuple[str, ...] = ()

    @property
    def preferred(self) -> TableCandidate:
        return self.candidates[0]

    @property
    def row_matches(self) -> tuple[RowMatch, ...]:
        return self.preferred.row_matches

    @property
    def ambiguous(self) -> bool:
        """Whether a non-trivial alternative explanation is close to the preferred one."""
        if len(self.candidates) < 2:
            return False
        top, second = self.candidates[0], self.candidates[1]
        return second.confidence >= 0.15 and (top.confidence - second.confidence) <= 0.35

    def __repr__(self) -> str:
        return (
            f"<TableTransition {self.earlier.label}->{self.later.label} "
            f"preferred={self.preferred.kind!r} ambiguous={self.ambiguous}>"
        )


@dataclass(frozen=True, slots=True)
class Witness:
    """A concrete reason that a lineage step succeeded or failed."""

    code: str
    detail: str

    def __repr__(self) -> str:
        return f"<Witness {self.code}: {self.detail}>"


@dataclass(frozen=True, slots=True)
class RowStep:
    transition: TableTransition
    candidate: TableCandidate
    match: RowMatch | None
    status: str
    witness: tuple[Witness, ...]

    def __repr__(self) -> str:
        return f"<RowStep {self.transition.earlier.label}->{self.transition.later.label} status={self.status!r}>"


@dataclass(frozen=True, slots=True)
class RowLineage:
    """The forward trace of a single row observation."""

    table: str
    start: RowIdentity
    steps: tuple[RowStep, ...]
    end: RowIdentity | None
    reaches_final: bool
    confirmed_path: bool

    @property
    def witness(self) -> tuple[Witness, ...]:
        return tuple(item for step in self.steps for item in step.witness)

    @property
    def codes(self) -> tuple[str, ...]:
        return tuple(item.code for item in self.witness)

    @property
    def summary(self) -> str:
        route = " -> ".join([self.start.snapshot] + [step.transition.later.snapshot.label for step in self.steps])
        if self.reaches_final:
            verdict = "confirmed" if self.confirmed_path else "probable"
        else:
            verdict = "not connected to the final snapshot"
        return f"{self.table} rowid={self.start.rowid}: {route} ({verdict})"

    def __repr__(self) -> str:
        return f"<RowLineage table={self.table!r} reaches_final={self.reaches_final} steps={len(self.steps)}>"


@dataclass(frozen=True, slots=True)
class TableLineage:
    """All observed versions and forward transitions for one table name."""

    name: str
    versions: tuple[TableVersion, ...]
    transitions: tuple[TableTransition, ...]

    @property
    def oldest(self) -> TableVersion:
        return self.versions[0]

    @property
    def newest(self) -> TableVersion:
        return self.versions[-1]

    @property
    def continuous(self) -> bool:
        return bool(self.transitions) and all(
            transition.preferred.kind == CONTINUATION and not transition.skipped for transition in self.transitions
        )

    @property
    def candidates(self) -> tuple[TableCandidate, ...]:
        return tuple(candidate for transition in self.transitions for candidate in transition.candidates)

    @property
    def gaps(self) -> tuple[TableTransition, ...]:
        return tuple(transition for transition in self.transitions if transition.skipped)

    def version(self, snapshot: int | str | Snapshot) -> TableVersion | None:
        if isinstance(snapshot, Snapshot):
            database = snapshot.database
            for version in self.versions:
                if version.snapshot.database is database:
                    return version
            return None

        for version in self.versions:
            if isinstance(snapshot, int) and version.snapshot_index == snapshot:
                return version
            if isinstance(snapshot, str) and version.snapshot.label == snapshot:
                return version
        return None

    def row(
        self,
        snapshot: int | str | Snapshot,
        *,
        rowid: int | None = None,
        primary_key: Mapping[str, Any] | Sequence[Any] | None = None,
        digest: str | None = None,
    ) -> RowIdentity | None:
        version = self.version(snapshot)
        if version is None:
            return None

        if rowid is not None:
            return version.row_by_rowid(rowid)

        if primary_key is not None:
            if isinstance(primary_key, Mapping):
                lookup = {name.casefold(): value for name, value in primary_key.items()}
                wanted = tuple((name.casefold(), lookup[name.casefold()]) for name in version.primary_key)
                wanted_digest = _digest([[name, _token(value)] for name, value in wanted])
            else:
                wanted_digest = _digest(
                    [
                        [name.casefold(), _token(value)]
                        for name, value in zip(version.primary_key, primary_key, strict=True)
                    ]
                )
            for row in version.rows:
                if row.key_digest == wanted_digest:
                    return row
            return None

        if digest is not None:
            for row in version.rows:
                if row.digest == digest:
                    return row
            return None

        if len(version.rows) == 1:
            return version.rows[0]

        raise ValueError("Specify rowid, primary_key or digest when a table version has multiple rows")

    def trace(self, row: RowIdentity, *, require_confirmed: bool = False) -> RowLineage:
        """Trace ``row`` forward through the preferred table interpretations.

        A confirmed content + layout match always continues. A probable match (shared columns agree, but the
        layout changed) only continues when ``require_confirmed`` is false. Rowid or primary-key reuse alone never
        continues a trace.
        """
        if row.table.casefold() != self.name.casefold():
            raise ValueError(f"Row belongs to {row.table!r}, not {self.name!r}")

        current = row
        steps = []
        for transition in self.transitions:
            if transition.earlier.snapshot_index < row.snapshot_index:
                continue
            if transition.earlier.snapshot_index > row.snapshot_index and not steps:
                break
            if transition.earlier.snapshot_index != current.snapshot_index:
                break

            candidate = transition.preferred
            if transition.skipped:
                witness = (
                    Witness(
                        "snapshot.table_absent",
                        f"table {self.name!r} is absent from {', '.join(transition.skipped)}; the gap permits "
                        "both a drop/recreate and an unobserved continuation",
                    ),
                )
                steps.append(RowStep(transition, candidate, None, SNAPSHOT_GAP, witness))
                break

            if candidate.kind == RECREATION:
                witness = self._recreation_witness(transition, candidate, current)
                steps.append(RowStep(transition, candidate, None, TABLE_RECREATED, witness))
                break

            match = next((item for item in transition.row_matches if item.earlier.uid == current.uid), None)
            if match is None:
                witness = self._missing_row_witness(transition, current)
                steps.append(RowStep(transition, candidate, None, NO_ROW_IDENTITY, witness))
                break

            if match.confirmed:
                witness = (
                    Witness(
                        "row.identity_confirmed",
                        f"rowid {current.rowid!r} with primary key {current.key_description} has identical "
                        "field values and layout in both versions",
                    ),
                )
                steps.append(RowStep(transition, candidate, match, CONFIRMED, witness))
                current = match.later
                continue

            if match.probable and not require_confirmed:
                witness = (
                    Witness(
                        "row.identity_probable",
                        f"primary key {current.key_description} and all shared fields agree, but the field layout "
                        f"changed (removed={match.missing_earlier!r}, added={match.missing_later!r})",
                    ),
                )
                steps.append(RowStep(transition, candidate, match, PROBABLE, witness))
                current = match.later
                continue

            witness = self._missing_row_witness(transition, current, match)
            steps.append(RowStep(transition, candidate, match, NO_ROW_IDENTITY, witness))
            break

        final_version = self.newest
        reaches_final = current.snapshot_index == final_version.snapshot_index and (
            not steps or steps[-1].status in (CONFIRMED, PROBABLE)
        )
        confirmed_path = reaches_final and all(step.status == CONFIRMED for step in steps)
        return RowLineage(self.name, row, tuple(steps), current, reaches_final, confirmed_path)

    def _recreation_witness(
        self, transition: TableTransition, candidate: TableCandidate, row: RowIdentity
    ) -> tuple[Witness, ...]:
        witness = [
            Witness(
                "table.recreated",
                f"table {self.name!r} is interpreted as recreated between {transition.earlier.snapshot.label} "
                f"and {transition.later.snapshot.label}",
            )
        ]
        witness.extend(_row_reuse_witness(transition, row))
        witness.extend(_evidence_witness(candidate, ("catalog.layout_changed", "catalog.declaration_changed")))
        return tuple(witness)

    def _missing_row_witness(
        self,
        transition: TableTransition,
        row: RowIdentity,
        match: RowMatch | None = None,
    ) -> tuple[Witness, ...]:
        witness = [
            Witness(
                "row.no_identity",
                f"no row in {transition.later.snapshot.label} carries a confirmable identity for "
                f"rowid {row.rowid!r} with primary key {row.key_description}",
            )
        ]
        witness.extend(_row_reuse_witness(transition, row, match))
        if transition.earlier.root_page == transition.later.root_page:
            witness.append(
                Witness(
                    "page.root_reused",
                    f"root page {transition.earlier.root_page} is reused; page numbers are only partial corroboration",
                )
            )
        return tuple(witness)

    def __repr__(self) -> str:
        return f"<TableLineage name={self.name!r} versions={len(self.versions)} transitions={len(self.transitions)}>"


@dataclass(frozen=True, slots=True)
class LineageReport:
    """Time-directed lineage for all tables observed in a snapshot sequence."""

    snapshots: tuple[Snapshot, ...]
    tables: dict[str, TableLineage]

    @property
    def transitions(self) -> tuple[TableTransition, ...]:
        return tuple(item for lineage in self.tables.values() for item in lineage.transitions)

    @property
    def candidates(self) -> tuple[TableCandidate, ...]:
        return tuple(candidate for lineage in self.tables.values() for candidate in lineage.candidates)

    def __iter__(self) -> Iterator[TableLineage]:
        return iter(self.tables.values())

    def __len__(self) -> int:
        return len(self.tables)

    def __getitem__(self, name: str) -> TableLineage | None:
        return self.table(name)

    def table(self, name: str) -> TableLineage | None:
        wanted = name.casefold()
        for table_name, lineage in self.tables.items():
            if table_name.casefold() == wanted:
                return lineage
        return None

    def trace_row(
        self,
        table: str,
        *,
        snapshot: int | str | Snapshot = 0,
        rowid: int | None = None,
        primary_key: Mapping[str, Any] | Sequence[Any] | None = None,
        digest: str | None = None,
        require_confirmed: bool = False,
    ) -> RowLineage | None:
        lineage = self.table(table)
        if lineage is None:
            return None
        row = lineage.row(snapshot, rowid=rowid, primary_key=primary_key, digest=digest)
        if row is None:
            return None
        return lineage.trace(row, require_confirmed=require_confirmed)


def analyze_lineage(
    snapshots: Iterable[SQLite3 | Snapshot | bytes | bytearray | memoryview | Path | str | BinaryIO],
    *,
    include_internal: bool = False,
    include_rows: bool = True,
) -> LineageReport:
    """Build a forward-only table lineage report for an ordered snapshot sequence.

    The iterable must be ordered oldest to newest. Each item can be a :class:`Snapshot`, a :class:`SQLite3`
    instance, a raw SQLite image, or a binary file handle. Tables are correlated by case-insensitive name; the
    catalog declaration, normalized field layout, root page and row identities are recorded as evidence rather
    than treated as proof. When a table is absent from an intermediate snapshot the transition records a gap and
    keeps both a drop/recreate and an unobserved-continuation explanation available.

    Args:
        snapshots: SQLite snapshots ordered oldest to newest.
        include_internal: Include ``sqlite_*`` internal tables in the report.
        include_rows: Materialize row identities. Disable for a schema-only report.

    Returns:
        A :class:`LineageReport` containing table versions, candidate transitions and row tracing helpers.
    """
    coerced = tuple(_coerce_snapshot(item, index) for index, item in enumerate(snapshots))
    if not coerced:
        raise ValueError("At least one snapshot is required")

    versions_by_name: dict[str, list[TableVersion]] = {}
    for index, snapshot in enumerate(coerced):
        for table in snapshot.database.tables():
            if not include_internal and table.name.casefold().startswith("sqlite_"):
                continue
            version = _table_version(snapshot, index, table, include_rows=include_rows)
            versions_by_name.setdefault(table.name.casefold(), []).append(version)

    tables = {}
    for versions in versions_by_name.values():
        ordered = sorted(versions, key=lambda version: version.snapshot_index)
        present = {version.snapshot_index for version in ordered}
        transitions = []
        for earlier, later in pairwise(ordered):
            skipped = tuple(
                snapshot.label
                for index, snapshot in enumerate(coerced)
                if earlier.snapshot_index < index < later.snapshot_index and index not in present
            )
            transitions.append(_transition(earlier, later, skipped))

        display_name = ordered[-1].name
        tables[display_name] = TableLineage(display_name, tuple(ordered), tuple(transitions))

    return LineageReport(coerced, tables)


def table_lineage(
    snapshots: Iterable[SQLite3 | Snapshot | bytes | bytearray | memoryview | Path | str | BinaryIO],
    table: str,
    **kwargs: Any,
) -> TableLineage | None:
    """Convenience wrapper returning the lineage for a single table name."""
    return analyze_lineage(snapshots, **kwargs).table(table)


def trace_row(
    snapshots: Iterable[SQLite3 | Snapshot | bytes | bytearray | memoryview | Path | str | BinaryIO],
    table: str,
    *,
    snapshot: int | str | Snapshot = 0,
    rowid: int | None = None,
    primary_key: Mapping[str, Any] | Sequence[Any] | None = None,
    digest: str | None = None,
    require_confirmed: bool = False,
    **analysis_kwargs: Any,
) -> RowLineage | None:
    """Convenience wrapper for :meth:`LineageReport.trace_row`."""
    report = analyze_lineage(snapshots, **analysis_kwargs)
    return report.trace_row(
        table,
        snapshot=snapshot,
        rowid=rowid,
        primary_key=primary_key,
        digest=digest,
        require_confirmed=require_confirmed,
    )


analyze_table_lineage = analyze_lineage


def _coerce_snapshot(
    item: SQLite3 | Snapshot | bytes | bytearray | memoryview | Path | str | BinaryIO,
    index: int,
) -> Snapshot:
    if isinstance(item, Snapshot):
        return item
    if isinstance(item, SQLite3):
        return Snapshot(f"snapshot-{index}", item)
    if isinstance(item, (bytes, bytearray, memoryview)):
        return Snapshot.from_bytes(f"snapshot-{index}", item)
    if isinstance(item, (Path, str)):
        return Snapshot(f"snapshot-{index}", SQLite3(Path(item)))
    if hasattr(item, "read"):
        return Snapshot(f"snapshot-{index}", SQLite3(item))
    raise TypeError(f"Unsupported snapshot type: {type(item)!r}")


def _table_version(
    snapshot: Snapshot,
    snapshot_index: int,
    table: Table,
    *,
    include_rows: bool,
) -> TableVersion:
    sql = table.sql or ""
    if sql:
        primary_key, parsed_columns, constraints = parse_table_columns_constraints(sql)
    else:
        primary_key, parsed_columns, constraints = None, [(column.name, "") for column in table.columns], []
    primary_keys = _primary_key_columns(primary_key, parsed_columns, constraints)
    primary_key_set = {name.casefold() for name in primary_keys}
    columns = tuple(_column_layout(name, description, primary_key_set) for name, description in parsed_columns)
    without_rowid = bool(re.search(r"\bWITHOUT\s+ROWID\b", sql, re.IGNORECASE))
    strict = bool(re.search(r"\bSTRICT\b\s*;?\s*$", sql, re.IGNORECASE))
    layout_digest = _digest(
        {
            "columns": [[column.name.casefold(), column.affinity] for column in columns],
            "without_rowid": without_rowid,
        }
    )
    schema_digest = _digest(
        {
            "columns": [
                [
                    column.name.casefold(),
                    _normalize_name(column.declared_type),
                    column.affinity,
                    column.not_null,
                    _token(column.default),
                    column.primary_key,
                ]
                for column in columns
            ],
            "primary_key": [name.casefold() for name in primary_keys],
            "constraints": sorted(_normalize_sql(item) for item in constraints),
            "without_rowid": without_rowid,
            "strict": strict,
        }
    )
    sql_digest = _digest(_normalize_sql(sql))

    rows = ()
    if include_rows:
        rows = tuple(
            _row_identity(snapshot, snapshot_index, table.name, columns, primary_keys, row) for row in table.rows()
        )

    return TableVersion(
        snapshot=snapshot,
        snapshot_index=snapshot_index,
        name=table.name,
        root_page=table.page,
        sql=sql,
        columns=columns,
        primary_key=primary_keys,
        table_constraints=tuple(constraints),
        without_rowid=without_rowid,
        strict=strict,
        layout_digest=layout_digest,
        schema_digest=schema_digest,
        sql_digest=sql_digest,
        rows=rows,
        schema_cookie=snapshot.database.header.schema_cookie,
        change_counter=snapshot.database.header.change_counter,
        page_count=snapshot.database.page_count,
    )


def _column_layout(name: str, description: str, primary_key: set[str]) -> ColumnLayout:
    declared_type = _declared_type(description)
    return ColumnLayout(
        name=name,
        declared_type=declared_type,
        affinity=_affinity(declared_type),
        not_null="NOT NULL" in description.upper(),
        default=_default_value(description),
        primary_key=name.casefold() in primary_key,
    )


def _default_value(description: str) -> Any:
    return Column("", description).default_value


def _declared_type(description: str) -> str:
    declared = _CONSTRAINT_SPLIT.split(description.strip(), maxsplit=1)[0].strip()
    return _WHITESPACE.sub(" ", declared)


def _affinity(declared_type: str) -> str:
    upper = declared_type.upper()
    if "INT" in upper:
        return "INTEGER"
    if any(item in upper for item in ("CHAR", "CLOB", "TEXT")):
        return "TEXT"
    if "BLOB" in upper or not upper:
        return "BLOB"
    if any(item in upper for item in ("REAL", "FLOA", "DOUB")):
        return "REAL"
    return "NUMERIC"


def _primary_key_columns(
    primary_key: str | None,
    columns: list[tuple[str, str]],
    constraints: list[str],
) -> tuple[str, ...]:
    if primary_key:
        name = next((name for name, _ in columns if name.casefold() == primary_key.casefold()), primary_key)
        return (name,)

    column_names = {name.casefold(): name for name, _ in columns}
    for constraint in constraints:
        if not re.search(r"\bPRIMARY\s+KEY\b", constraint, re.IGNORECASE):
            continue
        match = re.search(r"\bPRIMARY\s+KEY\s*\((.+)\)", constraint, flags=re.DOTALL | re.IGNORECASE)
        if not match:
            continue
        result = []
        for item in split_sql_list(match.group(1)):
            name = item.split(maxsplit=1)[0].strip("'\"`[]")
            result.append(column_names.get(name.casefold(), name))
        return tuple(result)
    return ()


def _row_identity(
    snapshot: Snapshot,
    snapshot_index: int,
    table_name: str,
    columns: tuple[ColumnLayout, ...],
    primary_keys: tuple[str, ...],
    row: Row,
) -> RowIdentity:
    values = tuple(row[column.name] for column in columns)
    extra = tuple(getattr(row, "_unknowns", ()) or ())
    primary_key = tuple((name, row[name]) for name in primary_keys)
    digest = _digest(
        {
            "columns": [[column.name.casefold(), _token(value)] for column, value in zip(columns, values, strict=True)],
            "extra": [_token(value) for value in extra],
        }
    )
    return RowIdentity(
        snapshot=snapshot.label,
        snapshot_index=snapshot_index,
        table=table_name,
        rowid=row._cell.key,
        page=row._cell.page.num,
        cell_offset=row._cell.offset,
        columns=tuple(column.name for column in columns),
        values=values,
        primary_key=primary_key,
        digest=digest,
        extra=extra,
    )


def _transition(earlier: TableVersion, later: TableVersion, skipped: tuple[str, ...]) -> TableTransition:
    matches = _match_rows(earlier, later)
    candidates = _candidates(earlier, later, matches, skipped)
    return TableTransition(earlier, later, candidates, skipped)


def _match_rows(earlier: TableVersion, later: TableVersion) -> tuple[RowMatch, ...]:
    matches = []
    used_earlier: set[int] = set()
    used_later: set[int] = set()

    # First try full-content uniqueness. This is the strongest row identity and does not depend on rowid.
    earlier_digests = _unique_digests(earlier.rows, used_earlier)
    later_digests = _unique_digests(later.rows, used_later)
    for digest in earlier_digests.keys() & later_digests.keys():
        earlier_index = earlier_digests[digest]
        later_index = later_digests[digest]
        used_earlier.add(earlier_index)
        used_later.add(later_index)
        matches.append(
            _row_match(
                earlier,
                later,
                earlier.rows[earlier_index],
                later.rows[later_index],
                ("content_unique",),
                content_unique=True,
            )
        )

    # Then match on the columns that both layouts share. This keeps rows observable through added/removed
    # columns without treating the primary key alone as content.
    shared_columns = tuple(
        name for name in earlier.column_names if name.casefold() in {item.casefold() for item in later.column_names}
    )
    primary_key_names = {name.casefold() for name in earlier.primary_key}
    shared_non_key = tuple(name for name in shared_columns if name.casefold() not in primary_key_names)
    if shared_non_key:
        earlier_shared = _unique_shared_digests(earlier.rows, used_earlier, shared_columns)
        later_shared = _unique_shared_digests(later.rows, used_later, shared_columns)
        for digest in earlier_shared.keys() & later_shared.keys():
            earlier_index = earlier_shared[digest]
            later_index = later_shared[digest]
            used_earlier.add(earlier_index)
            used_later.add(later_index)
            matches.append(
                _row_match(
                    earlier,
                    later,
                    earlier.rows[earlier_index],
                    later.rows[later_index],
                    ("content_shared",),
                    content_unique=True,
                )
            )

    # Pair remaining rows by declared primary key. A differing content digest is retained as a witness, not
    # silently promoted to an identity.
    earlier_keys = _unique_keys(earlier.rows, used_earlier)
    later_keys = _unique_keys(later.rows, used_later)
    for digest in earlier_keys.keys() & later_keys.keys():
        earlier_index = earlier_keys[digest]
        later_index = later_keys[digest]
        used_earlier.add(earlier_index)
        used_later.add(later_index)
        matches.append(
            _row_match(
                earlier,
                later,
                earlier.rows[earlier_index],
                later.rows[later_index],
                ("primary_key",),
                content_unique=False,
            )
        )

    # Finally record rowid reuse without accepting it as identity.
    earlier_rowids = _unique_rowids(earlier.rows, used_earlier)
    later_rowids = _unique_rowids(later.rows, used_later)
    for rowid in earlier_rowids.keys() & later_rowids.keys():
        earlier_index = earlier_rowids[rowid]
        later_index = later_rowids[rowid]
        used_earlier.add(earlier_index)
        used_later.add(later_index)
        matches.append(
            _row_match(
                earlier,
                later,
                earlier.rows[earlier_index],
                later.rows[later_index],
                ("rowid",),
                content_unique=False,
            )
        )

    return tuple(matches)


def _unique_digests(rows: tuple[RowIdentity, ...], used: set[int]) -> dict[str, int]:
    result: dict[str, int] = {}
    counts: dict[str, int] = {}
    for index, row in enumerate(rows):
        if index in used:
            continue
        counts[row.digest] = counts.get(row.digest, 0) + 1
        result[row.digest] = index
    return {digest: index for digest, index in result.items() if counts[digest] == 1}


def _unique_shared_digests(rows: tuple[RowIdentity, ...], used: set[int], columns: tuple[str, ...]) -> dict[str, int]:
    result: dict[str, int] = {}
    counts: dict[str, int] = {}
    for index, row in enumerate(rows):
        if index in used:
            continue
        digest = _shared_digest(row, columns)
        counts[digest] = counts.get(digest, 0) + 1
        result[digest] = index
    return {digest: index for digest, index in result.items() if counts[digest] == 1}


def _unique_keys(rows: tuple[RowIdentity, ...], used: set[int]) -> dict[str, int]:
    result: dict[str, int] = {}
    for index, row in enumerate(rows):
        if index in used or row.key_digest is None:
            continue
        result.setdefault(row.key_digest, index)
    return result


def _unique_rowids(rows: tuple[RowIdentity, ...], used: set[int]) -> dict[int, int]:
    result: dict[int, int] = {}
    for index, row in enumerate(rows):
        if index in used or row.rowid is None:
            continue
        result.setdefault(row.rowid, index)
    return result


def _row_match(
    earlier: TableVersion,
    later: TableVersion,
    earlier_row: RowIdentity,
    later_row: RowIdentity,
    basis: tuple[str, ...],
    *,
    content_unique: bool,
) -> RowMatch:
    later_columns = {name.casefold(): name for name in later_row.columns}
    earlier_columns = {name.casefold(): name for name in earlier_row.columns}
    shared = tuple(name for name in earlier_row.columns if name.casefold() in later_columns)
    missing_earlier = tuple(name for name in earlier_row.columns if name.casefold() not in later_columns)
    missing_later = tuple(name for name in later_row.columns if name.casefold() not in earlier_columns)
    shared_non_key = tuple(
        name for name in shared if name.casefold() not in {item.casefold() for item in earlier.primary_key}
    )

    content_equal = bool(shared) and all(
        _token(earlier_row.value(name)) == _token(later_row.value(name)) for name in shared
    )
    if not shared_non_key and earlier.layout_digest != later.layout_digest:
        content_equal = False

    key_equal = (
        earlier_row.key_digest is not None
        and earlier_row.key_digest == later_row.key_digest
        and earlier_row.key_columns == later_row.key_columns
    )
    rowid_equal = earlier_row.rowid is not None and earlier_row.rowid == later_row.rowid
    same_layout = earlier.layout_digest == later.layout_digest
    confirmed = content_equal and same_layout and (key_equal or content_unique)
    probable = content_equal and (key_equal or content_unique) and not confirmed

    basis_items = set(basis)
    if key_equal:
        basis_items.add("primary_key")
    if content_equal:
        basis_items.add("content")
    if rowid_equal:
        basis_items.add("rowid")
    ordered_basis = tuple(
        item for item in ("primary_key", "content", "content_unique", "content_shared", "rowid") if item in basis_items
    )

    return RowMatch(
        earlier=earlier_row,
        later=later_row,
        basis=ordered_basis,
        shared_columns=shared,
        missing_earlier=missing_earlier,
        missing_later=missing_later,
        content_equal=content_equal,
        key_equal=key_equal,
        rowid_equal=rowid_equal,
        confirmed=confirmed,
        probable=probable,
    )


def _candidates(
    earlier: TableVersion,
    later: TableVersion,
    matches: tuple[RowMatch, ...],
    skipped: tuple[str, ...],
) -> tuple[TableCandidate, ...]:
    confirmed = tuple(item for item in matches if item.confirmed)
    probable = tuple(item for item in matches if item.probable)
    strong = confirmed + probable
    matched_earlier = len({item.earlier.uid for item in strong})
    matched_later = len({item.later.uid for item in strong})
    earlier_rows = len(earlier.rows)
    later_rows = len(later.rows)
    content_ratio = matched_earlier / earlier_rows if earlier_rows else 0.0
    later_ratio = matched_later / later_rows if later_rows else 0.0
    key_reused = tuple(item for item in matches if item.key_equal and not item.content_equal)
    rowid_reused = tuple(item for item in matches if item.rowid_equal and not item.key_equal and not item.content_equal)

    schema_equal = earlier.schema_digest == later.schema_digest
    layout_equal = earlier.layout_digest == later.layout_digest
    sql_equal = earlier.sql_digest == later.sql_digest
    primary_key_equal = tuple(item.casefold() for item in earlier.primary_key) == tuple(
        item.casefold() for item in later.primary_key
    )
    page_equal = earlier.root_page == later.root_page
    cookie_equal = earlier.schema_cookie == later.schema_cookie

    continuation_score = 0.0
    continuation_evidence = []
    if schema_equal:
        continuation_score += 0.35
        continuation_evidence.append(
            Evidence(
                "catalog.schema_identical",
                "normalized catalog declaration and field layout are identical",
                CONTINUATION,
                0.35,
            )
        )
    elif layout_equal:
        continuation_score += 0.20
        continuation_evidence.append(
            Evidence("catalog.layout_identical", "column names, affinities and order are identical", CONTINUATION, 0.20)
        )
    else:
        earlier_names = {column.name.casefold() for column in earlier.columns}
        later_names = {column.name.casefold() for column in later.columns}
        shared_names = earlier_names & later_names
        shared_ratio = len(shared_names) / max(len(earlier_names), len(later_names), 1)
        if shared_names:
            continuation_score += 0.15 * shared_ratio
            continuation_evidence.append(
                Evidence(
                    "catalog.layout_overlap",
                    f"{len(shared_names)} column name(s) are shared, but the field layout is not identical",
                    CONTINUATION,
                    0.15 * shared_ratio,
                )
            )
    if sql_equal:
        continuation_score += 0.05
        continuation_evidence.append(
            Evidence("catalog.declaration_identical", "the sqlite_schema SQL text is identical", CONTINUATION, 0.05)
        )
    if primary_key_equal:
        continuation_score += 0.05
        continuation_evidence.append(
            Evidence("catalog.primary_key_identical", "the declared primary key is identical", CONTINUATION, 0.05)
        )
    if page_equal:
        continuation_score += 0.05
        continuation_evidence.append(
            Evidence(
                "page.root_reused",
                f"root page {earlier.root_page} is reused; this is only partial corroboration",
                CONTINUATION,
                0.05,
            )
        )
    if cookie_equal:
        continuation_score += 0.10
        continuation_evidence.append(
            Evidence("header.schema_cookie_unchanged", "the schema cookie did not change", CONTINUATION, 0.10)
        )
    continuation_score += 0.35 * content_ratio + 0.05 * min(content_ratio, later_ratio)
    if strong:
        continuation_evidence.append(
            Evidence(
                "row.content_matches",
                f"{matched_earlier} of {earlier_rows} earlier rows have a confirmable content identity",
                CONTINUATION,
                0.35 * content_ratio,
            )
        )
    continuation_score = min(continuation_score, 1.0)

    recreation_score = 0.0
    recreation_evidence = []
    if not layout_equal:
        recreation_score += 0.25
        recreation_evidence.append(
            Evidence("catalog.layout_changed", "column names, affinities or order changed", RECREATION, 0.25)
        )
    if not sql_equal:
        recreation_score += 0.10
        recreation_evidence.append(
            Evidence("catalog.declaration_changed", "the sqlite_schema SQL text changed", RECREATION, 0.10)
        )
    if not schema_equal:
        recreation_score += 0.05
        recreation_evidence.append(
            Evidence("catalog.schema_changed", "the normalized catalog declaration changed", RECREATION, 0.05)
        )
    if not cookie_equal:
        recreation_score += 0.15
        recreation_evidence.append(
            Evidence(
                "header.schema_cookie_changed",
                "the schema cookie changed between snapshots; DDL occurred somewhere in the database",
                RECREATION,
                0.15,
            )
        )
    if page_equal:
        recreation_score += 0.05
        recreation_evidence.append(
            Evidence(
                "page.root_reused",
                f"root page {earlier.root_page} is reused; SQLite can recycle a dropped table's root page",
                RECREATION,
                0.05,
            )
        )
    if earlier_rows and later_rows and not confirmed:
        recreation_score += 0.30 * (1.0 - content_ratio)
        recreation_evidence.append(
            Evidence(
                "row.content_disjoint",
                f"no confirmed row identity survives ({matched_earlier} of {earlier_rows} content matches)",
                RECREATION,
                0.30 * (1.0 - content_ratio),
            )
        )
    if key_reused:
        recreation_score += 0.10
        recreation_evidence.append(
            Evidence(
                "row.key_reused_content_changed",
                f"{len(key_reused)} primary key value(s) are reused with different row content",
                RECREATION,
                0.10,
            )
        )
    if rowid_reused:
        recreation_score += 0.05
        recreation_evidence.append(
            Evidence(
                "row.rowid_reused_content_changed",
                f"{len(rowid_reused)} rowid value(s) are reused with different row content",
                RECREATION,
                0.05,
            )
        )
    if earlier_rows and later_rows and matched_earlier == 0:
        recreation_score += 0.10
        recreation_evidence.append(
            Evidence("row.all_content_changed", "no content-addressed row survives", RECREATION, 0.10)
        )
    if skipped:
        recreation_score += 0.40
        recreation_evidence.append(
            Evidence(
                "snapshot.gap",
                f"table is absent from {', '.join(skipped)}; an unobserved drop/recreate is possible",
                RECREATION,
                0.40,
            )
        )
    recreation_score = min(recreation_score, 1.0)

    total = continuation_score + recreation_score
    if total <= 0:
        continuation_confidence = recreation_confidence = 0.5
    else:
        continuation_confidence = continuation_score / total
        recreation_confidence = recreation_score / total

    candidates = [
        TableCandidate(
            CONTINUATION,
            continuation_confidence,
            tuple(continuation_evidence),
            matches,
            matched_earlier,
            matched_later,
        ),
        TableCandidate(
            RECREATION,
            recreation_confidence,
            tuple(recreation_evidence),
            matches,
            matched_earlier,
            matched_later,
        ),
    ]
    candidates.sort(key=lambda item: (-item.confidence, item.kind))
    return tuple(candidates)


def _row_reuse_witness(
    transition: TableTransition,
    row: RowIdentity,
    match: RowMatch | None = None,
) -> list[Witness]:
    witness = []
    if match is not None and match.key_equal and not match.content_equal:
        witness.append(
            Witness(
                "row.key_reused_content_changed",
                f"rowid {row.rowid!r} and primary key {row.key_description} are reused, but the row content differs",
            )
        )
    elif match is not None and match.rowid_equal and not match.key_equal and not match.content_equal:
        witness.append(
            Witness(
                "row.rowid_reused_content_changed",
                f"rowid {row.rowid!r} is reused, but the row content differs and there is no matching primary key",
            )
        )
    else:
        later_row = next(
            (item for item in transition.later.rows if row.rowid is not None and item.rowid == row.rowid), None
        )
        if later_row is not None and later_row.digest != row.digest:
            witness.append(
                Witness(
                    "row.rowid_reused_content_changed",
                    f"rowid {row.rowid!r} is reused by different content in {transition.later.snapshot.label}",
                )
            )
        later_key = next(
            (
                item
                for item in transition.later.rows
                if row.key_digest is not None and item.key_digest == row.key_digest
            ),
            None,
        )
        if later_key is not None and later_key.digest != row.digest:
            witness.append(
                Witness(
                    "row.key_reused_content_changed",
                    f"primary key {row.key_description} is reused by different content in "
                    f"{transition.later.snapshot.label}",
                )
            )
    if transition.earlier.root_page == transition.later.root_page:
        witness.append(
            Witness(
                "page.root_reused",
                f"root page {transition.earlier.root_page} is reused; page numbers are only partial corroboration",
            )
        )
    return witness


def _evidence_witness(candidate: TableCandidate, codes: tuple[str, ...]) -> list[Witness]:
    return [Witness(item.code, item.detail) for item in candidate.evidence if item.code in codes]


def _normalize_sql(sql: str) -> str:
    return _WHITESPACE.sub(" ", sql.strip().rstrip(";")).casefold()


def _normalize_name(name: str) -> str:
    return _WHITESPACE.sub(" ", name.strip()).casefold()


def _shared_digest(row: RowIdentity, columns: tuple[str, ...]) -> str:
    return _digest([[name.casefold(), _token(row.value(name))] for name in columns])


def _token(value: Any) -> list[Any]:
    if value is None:
        return ["null"]
    if isinstance(value, bool):
        return ["bool", value]
    if isinstance(value, int):
        return ["int", str(value)]
    if isinstance(value, float):
        if math.isnan(value):
            return ["float", "nan"]
        if math.isinf(value):
            return ["float", "inf" if value > 0 else "-inf"]
        return ["float", value.hex()]
    if isinstance(value, str):
        return ["text", value]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return ["blob", bytes(value).hex()]
    return ["repr", repr(value)]


def _digest(value: Any) -> str:
    payload = json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode()
    return hashlib.sha256(payload).hexdigest()


__all__ = [
    "CONFIRMED",
    "CONTINUATION",
    "NO_ROW_IDENTITY",
    "PROBABLE",
    "RECREATION",
    "SNAPSHOT_GAP",
    "TABLE_RECREATED",
    "ColumnLayout",
    "Evidence",
    "LineageReport",
    "RowIdentity",
    "RowLineage",
    "RowMatch",
    "RowStep",
    "Snapshot",
    "TableCandidate",
    "TableLineage",
    "TableTransition",
    "TableVersion",
    "Witness",
    "analyze_lineage",
    "analyze_table_lineage",
    "table_lineage",
    "trace_row",
]
