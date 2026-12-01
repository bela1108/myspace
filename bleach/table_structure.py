"""Optional table-structure parsing and auditing for :mod:`bleach`.

The sanitizer is deliberately an allow-list HTML filter.  It does not try to
infer what a table means.  That is a problem for tables that carry reviewed
data: removing a ``colspan`` or merging adjacent cells can leave the values in
the right textual order while changing which header owns which value.

This module provides an opt-in structure check.  It parses the HTML with the
same HTML5 parser Bleach uses, materializes the effective table grid (including
``rowspan``/``colspan``), and records the relation between every cell and the
header cells that apply to it.  A table is only considered approved when that
complete structure matches the supplied review record.

The functions here are independent of the sanitizer so they can also be used
to audit already-cleaned content.  :class:`bleach.sanitizer.Cleaner` wires the
check into ``clean()`` when ``table_structure`` is supplied.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import re
from typing import Any, Mapping

from bleach import html5lib_shim


#: Tags that make up the table structure.  They are opt-in: enabling the
#: structure check adds these to the caller's allow-list.
TABLE_TAGS = frozenset(
    {
        "table",
        "caption",
        "colgroup",
        "col",
        "thead",
        "tbody",
        "tfoot",
        "tr",
        "th",
        "td",
    }
)


#: Attributes needed to describe the effective grid and header relations.
TABLE_ATTRIBUTES = {
    "table": (),
    "caption": (),
    "colgroup": ("span",),
    "col": ("span",),
    "thead": (),
    "tbody": (),
    "tfoot": (),
    "tr": (),
    "th": ("abbr", "colspan", "headers", "id", "rowspan", "scope"),
    "td": ("colspan", "headers", "id", "rowspan"),
}


_ROW_GROUP_TAGS = frozenset({"thead", "tbody", "tfoot"})
_CELL_TAGS = frozenset({"th", "td"})
_VALID_SCOPES = frozenset({"row", "col", "rowgroup", "colgroup"})
_WHITESPACE_RE = re.compile(r"\s+")
_MAX_COLSPAN = 1000
_MAX_ROWSPAN = 65534


class TableStructureError(ValueError):
    """Raised when an effective table structure cannot be determined."""


@dataclass(frozen=True)
class TableCell:
    """A cell in the effective table grid.

    ``row`` and ``column`` are zero-based coordinates after HTML5 repairs and
    span materialization.  ``headers`` contains the coordinates of the header
    cells that apply to this cell.
    """

    row: int
    column: int
    rowspan: int
    colspan: int
    tag: str
    text: str
    group: int
    id: str | None = None
    scope: str | None = None
    headers: tuple[tuple[int, int], ...] = ()

    @property
    def is_header(self) -> bool:
        return self.tag == "th"

    @property
    def end_row(self) -> int:
        return self.row + self.rowspan

    @property
    def end_column(self) -> int:
        return self.column + self.colspan

    def to_dict(self) -> dict[str, Any]:
        return {
            "row": self.row,
            "column": self.column,
            "rowspan": self.rowspan,
            "colspan": self.colspan,
            "tag": self.tag,
            "text": self.text,
            "id": self.id,
            "scope": self.scope,
            "headers": [{"row": row, "column": column} for row, column in self.headers],
        }

    as_dict = to_dict


@dataclass(frozen=True)
class TableStructure:
    """The parsed, effective structure of one table."""

    cells: tuple[TableCell, ...]
    height: int
    width: int
    caption: str = ""

    @property
    def rows(self) -> tuple[tuple[str | None, ...], ...]:
        """Effective rows with spanning cells repeated in each covered slot."""

        grid: list[list[str | None]] = [
            [None for _ in range(self.width)] for _ in range(self.height)
        ]
        for cell in self.cells:
            for row in range(cell.row, min(cell.end_row, self.height)):
                for column in range(cell.column, min(cell.end_column, self.width)):
                    grid[row][column] = cell.text
        return tuple(tuple(row) for row in grid)

    @property
    def signature(self) -> tuple[Any, ...]:
        """A hashable description of cells, spans, and header relations."""

        return (
            ("caption", self.caption),
            ("size", self.height, self.width),
            tuple(
                (
                    cell.row,
                    cell.column,
                    cell.rowspan,
                    cell.colspan,
                    cell.tag,
                    cell.text,
                    cell.headers,
                )
                for cell in self.cells
            ),
        )

    def to_record(self) -> dict[str, Any]:
        """Return a plain-data record suitable for storing with an approval."""

        return {
            "caption": self.caption,
            "height": self.height,
            "width": self.width,
            "rows": [list(row) for row in self.rows],
            "cells": [cell.to_dict() for cell in self.cells],
            "signature": self.signature,
        }

    as_dict = to_record


@dataclass(frozen=True)
class TableAuditResult:
    """Result of comparing parsed tables with a review record."""

    ok: bool
    reason: str = ""
    tables: tuple[TableStructure, ...] = ()

    def __bool__(self) -> bool:
        return self.ok


def _local_name(tag: Any) -> str:
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1].lower()


def _new_parser():
    return html5lib_shim.BleachHTMLParser(
        tags=None,
        strip=False,
        consume_entities=True,
        namespaceHTMLElements=False,
    )


def _parse_fragment(text: str):
    return _new_parser().parseFragment(text)


def _iter_elements(element):
    yield element
    for child in element:
        yield from _iter_elements(child)


def _text_of(element) -> str:
    parts = []

    def collect(node):
        if node.text:
            parts.append(node.text)
        for child in node:
            # Keep nested-table text out of the owning cell's text.  The nested
            # table is audited as its own effective table.
            if _local_name(child.tag) != "table":
                collect(child)
            if child.tail:
                parts.append(child.tail)

    collect(element)
    return _normalize_text("".join(parts))


def _normalize_text(text: str) -> str:
    return _WHITESPACE_RE.sub(" ", text).strip()


def _parse_span(value: str | None, name: str, *, zero_allowed: bool) -> int:
    if value is None:
        return 1

    value = value.strip()
    if not value or not value.isdigit():
        raise TableStructureError(f"invalid {name}: {value!r}")

    span = int(value)
    if span == 0 and zero_allowed:
        return 0
    if span < 1:
        raise TableStructureError(f"invalid {name}: {value!r}")
    if name == "colspan" and span > _MAX_COLSPAN:
        raise TableStructureError(f"invalid {name}: {value!r}")
    if name == "rowspan" and span > _MAX_ROWSPAN:
        raise TableStructureError(f"invalid {name}: {value!r}")
    return span


def _row_groups(table_element) -> list[tuple[str, list[Any]]]:
    groups: list[tuple[str, list[Any]]] = []
    loose_rows: list[Any] = []

    for child in table_element:
        child_tag = _local_name(child.tag)
        if child_tag in _ROW_GROUP_TAGS:
            rows = [row for row in child if _local_name(row.tag) == "tr"]
            if rows:
                groups.append((child_tag, rows))
        elif child_tag == "tr":
            loose_rows.append(child)

    if loose_rows:
        groups.append(("", loose_rows))

    return groups


def _rows_overlap(left: TableCell, right: TableCell) -> bool:
    return left.row < right.end_row and right.row < left.end_row


def _columns_overlap(left: TableCell, right: TableCell) -> bool:
    return left.column < right.end_column and right.column < left.end_column


def _is_row_header(cell: TableCell, rows_with_data: frozenset[int]) -> bool:
    if not cell.is_header:
        return False
    if cell.scope in ("row", "rowgroup"):
        return True
    if cell.scope in ("col", "colgroup"):
        return False
    return any(row in rows_with_data for row in range(cell.row, cell.end_row))


def _resolve_headers(
    cells: list[TableCell], explicit_header_ids: dict[int, tuple[str, ...]]
) -> tuple[TableCell, ...]:
    cells_by_id: dict[str, TableCell] = {}
    for cell in cells:
        if not cell.id:
            continue
        if cell.id in cells_by_id:
            raise TableStructureError(f"duplicate cell id: {cell.id!r}")
        cells_by_id[cell.id] = cell

    rows_with_data = frozenset(
        row
        for cell in cells
        if cell.tag == "td"
        for row in range(cell.row, cell.end_row)
    )

    resolved = []
    for cell in cells:
        explicit_ids = explicit_header_ids.get(id(cell), ())
        if explicit_ids:
            refs = []
            for header_id in explicit_ids:
                header = cells_by_id.get(header_id)
                if header is None:
                    raise TableStructureError(
                        f"cell at ({cell.row}, {cell.column}) references unknown "
                        f"header id: {header_id!r}"
                    )
                refs.append((header.row, header.column))
            headers = tuple(sorted(set(refs)))
        else:
            refs = []
            for candidate in cells:
                if candidate is cell or not candidate.is_header:
                    continue

                is_row_header = _is_row_header(candidate, rows_with_data)

                # Column headers apply to cells below them when their effective
                # column ranges intersect.  This is what makes a spanning
                # header apply to every column it covers, but not to a sibling
                # column with the same visible header text.
                if (
                    not is_row_header
                    and candidate.row < cell.row
                    and _columns_overlap(candidate, cell)
                ):
                    refs.append((candidate.row, candidate.column))

                # Row headers apply to cells to their right in the same row
                # or row group.
                if is_row_header and candidate.column < cell.column and (
                    (
                        candidate.group == cell.group
                        and _rows_overlap(candidate, cell)
                    )
                    or (
                        candidate.group == cell.group
                        and candidate.scope == "rowgroup"
                    )
                ):
                    refs.append((candidate.row, candidate.column))

            headers = tuple(sorted(set(refs)))

        resolved.append(replace(cell, headers=headers))

    return tuple(resolved)


def _parse_table_element(table_element) -> TableStructure:
    caption = ""
    for child in table_element:
        if _local_name(child.tag) == "caption":
            caption = _text_of(child)
            break

    groups = _row_groups(table_element)
    if not groups:
        raise TableStructureError("table has no rows")

    occupied: dict[tuple[int, int], bool] = {}
    cells: list[TableCell] = []
    explicit_header_ids: dict[int, tuple[str, ...]] = {}
    row_cursor = 0

    for group_index, (_group_tag, rows) in enumerate(groups):
        group_start = row_cursor
        group_end = group_start + len(rows)

        for local_row, row_element in enumerate(rows):
            row_index = group_start + local_row
            column = 0

            for cell_element in row_element:
                cell_tag = _local_name(cell_element.tag)
                if cell_tag not in _CELL_TAGS:
                    continue

                attrs = cell_element.attrib
                raw_rowspan = attrs.get("rowspan")
                raw_colspan = attrs.get("colspan")
                rowspan = _parse_span(raw_rowspan, "rowspan", zero_allowed=True)
                colspan = _parse_span(raw_colspan, "colspan", zero_allowed=False)

                while (row_index, column) in occupied:
                    column += 1

                if rowspan == 0:
                    rowspan = group_end - row_index
                else:
                    rowspan = min(rowspan, group_end - row_index)
                if rowspan < 1:
                    raise TableStructureError(
                        f"cell at ({row_index}, {column}) has no effective rows"
                    )

                scope = attrs.get("scope")
                if scope is not None:
                    scope = scope.strip().lower()
                    if scope not in _VALID_SCOPES:
                        raise TableStructureError(f"invalid scope: {scope!r}")

                header_ids = tuple(
                    token
                    for token in _WHITESPACE_RE.split(attrs.get("headers", "").strip())
                    if token
                )

                for span_row in range(row_index, row_index + rowspan):
                    for span_column in range(column, column + colspan):
                        key = (span_row, span_column)
                        if key in occupied:
                            raise TableStructureError(
                                f"overlapping cell at ({span_row}, {span_column})"
                            )
                        occupied[key] = True

                cell = TableCell(
                    row=row_index,
                    column=column,
                    rowspan=rowspan,
                    colspan=colspan,
                    tag=cell_tag,
                    text=_text_of(cell_element),
                    group=group_index,
                    id=attrs.get("id"),
                    scope=scope,
                )
                cells.append(cell)
                explicit_header_ids[id(cell)] = header_ids
                column += colspan

        row_cursor = group_end

    if not cells:
        raise TableStructureError("table has no cells")

    resolved = _resolve_headers(cells, explicit_header_ids)

    height = max(cell.end_row for cell in resolved)
    width = max(cell.end_column for cell in resolved)

    return TableStructure(
        cells=tuple(sorted(resolved, key=lambda cell: (cell.row, cell.column))),
        height=height,
        width=width,
        caption=caption,
    )


def parse_tables(text: str) -> tuple[TableStructure, ...]:
    """Parse every table in *text* and return their effective structures.

    :raises TableStructureError: if any table's structure is ambiguous or
        invalid.
    :raises TypeError: if *text* is not a text type.
    """

    if not isinstance(text, str):
        raise TypeError("text must be a string")

    if not text:
        return ()

    try:
        document = _parse_fragment(text)
    except Exception as exc:  # html5lib may raise on truly broken input
        raise TableStructureError(f"could not parse table HTML: {exc}") from exc

    tables = []
    for element in _iter_elements(document):
        if _local_name(element.tag) == "table":
            try:
                tables.append(_parse_table_element(element))
            except TableStructureError:
                raise
            except Exception as exc:
                raise TableStructureError(
                    f"could not determine table structure: {exc}"
                ) from exc
    return tuple(tables)


def parse_table(text: str) -> TableStructure | None:
    """Parse a fragment that contains at most one table.

    Returns ``None`` when the fragment has no table.  Raises
    :class:`TableStructureError` when more than one table is present; use
    :func:`parse_tables` when multiple tables are expected.
    """

    tables = parse_tables(text)
    if len(tables) > 1:
        raise TableStructureError("fragment contains more than one table")
    return tables[0] if tables else None


get_table_structure = parse_table
analyze_table = parse_table
analyze_tables = parse_tables


def table_signature(text: str) -> tuple[Any, ...] | tuple[tuple[Any, ...], ...]:
    """Return the structure signature for the table(s) in *text*.

    One table returns one signature.  Multiple tables return a tuple of
    signatures in document order.
    """

    tables = parse_tables(text)
    signatures = tuple(table.signature for table in tables)
    if len(signatures) == 1:
        return signatures[0]
    return signatures


get_table_signature = table_signature


def _build_structure_from_cells(
    cells: list[Mapping[str, Any]], caption: str = ""
) -> TableStructure:
    parsed = []
    for index, cell in enumerate(cells):
        if isinstance(cell, TableCell):
            parsed.append(replace(cell, text=_normalize_text(cell.text)))
            continue

        try:
            row = int(cell["row"])
            column = int(cell["column"])
            rowspan = int(cell.get("rowspan", 1))
            colspan = int(cell.get("colspan", 1))
        except (KeyError, TypeError, ValueError) as exc:
            raise TableStructureError(f"invalid cell record at index {index}") from exc

        tag = str(cell.get("tag", "td")).lower()
        if tag not in _CELL_TAGS:
            raise TableStructureError(f"invalid cell tag: {tag!r}")
        if row < 0 or column < 0 or rowspan < 1 or colspan < 1:
            raise TableStructureError(f"invalid cell geometry at index {index}")

        raw_headers = cell.get("headers", ()) or ()
        refs = []
        for header in raw_headers:
            if isinstance(header, Mapping):
                refs.append((int(header["row"]), int(header["column"])))
            else:
                refs.append((int(header[0]), int(header[1])))

        parsed.append(
            TableCell(
                row=row,
                column=column,
                rowspan=rowspan,
                colspan=colspan,
                tag=tag,
                text=_normalize_text(str(cell.get("text", ""))),
                group=int(cell.get("group", 0)),
                id=cell.get("id") or None,
                scope=cell.get("scope") or None,
                headers=tuple(sorted(set(refs))),
            )
        )

    if not parsed:
        raise TableStructureError("cell record is empty")

    return TableStructure(
        cells=tuple(sorted(parsed, key=lambda cell: (cell.row, cell.column))),
        height=max(cell.end_row for cell in parsed),
        width=max(cell.end_column for cell in parsed),
        caption=_normalize_text(str(caption or "")),
    )


def _build_structure_from_rows(rows: list[Any], caption: str = "") -> TableStructure:
    cells = []
    for row_index, row in enumerate(rows):
        if isinstance(row, (str, bytes)) or not isinstance(row, (list, tuple)):
            raise TableStructureError(f"row {row_index} is not a sequence")
        for column_index, value in enumerate(row):
            if isinstance(value, Mapping):
                cell = dict(value)
                cell.setdefault("row", row_index)
                cell.setdefault("column", column_index)
                # A mapping in a row matrix may describe its own spans.
                if "text" not in cell and "value" in cell:
                    cell["text"] = cell["value"]
                if "tag" not in cell:
                    cell["tag"] = "td"
                cells.append(cell)
            else:
                if value is None:
                    continue
                cells.append(
                    {
                        "row": row_index,
                        "column": column_index,
                        "text": str(value),
                        "tag": "td",
                    }
                )

    return _build_structure_from_cells(cells, caption=caption)


def _structure_from_record(record: Mapping[str, Any]) -> TableStructure:
    caption = record.get("caption", "")
    if "cells" in record:
        return _build_structure_from_cells(list(record["cells"]), caption=caption)
    if "rows" in record:
        return _build_structure_from_rows(list(record["rows"]), caption=caption)

    raise TableStructureError("review record has no cells, rows, or signature")


def _looks_like_signature(value: Any) -> bool:
    if not isinstance(value, tuple) or len(value) != 3:
        return False
    caption, size, cells = value
    return (
        isinstance(caption, tuple)
        and len(caption) == 2
        and caption[0] == "caption"
        and isinstance(size, tuple)
        and len(size) == 3
        and size[0] == "size"
        and isinstance(cells, tuple)
    )


def _tupleify(value: Any) -> Any:
    if isinstance(value, (list, tuple)):
        return tuple(_tupleify(item) for item in value)
    return value


def _record_signatures(record: Any) -> tuple[tuple[Any, ...], ...] | None:
    """Normalize a review record into signatures, when it carries enough data."""

    if isinstance(record, TableStructure):
        return (record.signature,)

    if isinstance(record, str):
        tables = parse_tables(record)
        if not tables:
            raise TableStructureError("review record contains no table")
        return tuple(table.signature for table in tables)

    if isinstance(record, Mapping):
        for key in ("table", "approved", "approved_table"):
            if key in record:
                return _record_signatures(record[key])

        if "tables" in record:
            tables = record["tables"]
            if not isinstance(tables, (list, tuple)):
                raise TableStructureError("tables record must be a sequence")
            signatures = []
            for table_record in tables:
                table_signatures = _record_signatures(table_record)
                if table_signatures is None:
                    raise TableStructureError("table record has no structure data")
                signatures.extend(table_signatures)
            return tuple(signatures)

        if "signature" in record:
            signature = _tupleify(record["signature"])
            if _looks_like_signature(signature):
                return (signature,)

        if "cells" not in record and "rows" in record:
            rows = record["rows"]
            if not any(
                isinstance(value, Mapping)
                for row in rows
                for value in row
            ):
                # A bare row matrix does not carry header/span information, so
                # compare it as a matrix below instead of inventing cell tags.
                return None

        structure = _structure_from_record(record)
        return (structure.signature,)

    signature = getattr(record, "signature", None)
    if isinstance(signature, tuple):
        return (signature,)

    signature = _tupleify(record)
    if _looks_like_signature(signature):
        return (signature,)

    if isinstance(record, (list, tuple)):
        if not record:
            raise TableStructureError("review record is empty")

        if all(_looks_like_signature(item) for item in record):
            return tuple(record)

        if all(
            isinstance(item, (str, TableStructure))
            or _looks_like_signature(item)
            for item in record
        ):
            signatures = []
            for item in record:
                item_signatures = _record_signatures(item)
                if item_signatures is None:
                    raise TableStructureError("table record has no structure data")
                signatures.extend(item_signatures)
            return tuple(signatures)

        if all(isinstance(item, Mapping) for item in record):
            if all("row" in item and "column" in item for item in record):
                return (_build_structure_from_cells(list(record)).signature,)
            if all(
                "cells" in item or "rows" in item or "signature" in item
                for item in record
            ):
                signatures = []
                for item in record:
                    item_signatures = _record_signatures(item)
                    if item_signatures is None:
                        raise TableStructureError("table record has no structure data")
                    signatures.extend(item_signatures)
                return tuple(signatures)

        if all(isinstance(item, (list, tuple)) for item in record):
            if any(
                isinstance(value, Mapping)
                for row in record
                for value in row
            ):
                return (_build_structure_from_rows(list(record)).signature,)
            return None

    return None


def _expected_rows(record: Any) -> list[tuple[tuple[str | None, ...], ...]]:
    """Return row matrices when the record only provides rows."""

    def normalize_rows(rows):
        return tuple(
            tuple(
                None if value is None else _normalize_text(str(value))
                for value in row
            )
            for row in rows
        )

    if isinstance(record, Mapping) and "rows" in record and "cells" not in record:
        rows = record["rows"]
        if isinstance(rows, (list, tuple)):
            return [normalize_rows(rows)]
    if (
        isinstance(record, (list, tuple))
        and record
        and all(isinstance(row, (list, tuple)) for row in record)
    ):
        return [normalize_rows(record)]
    return []


def audit_tables(text: str, record: Any = True) -> TableAuditResult:
    """Audit the effective table structure in *text* against *record*.

    *record* may be approved HTML, a :class:`TableStructure`, a plain record
    produced by :meth:`TableStructure.to_record`, a signature, or a callable
    receiving parsed tables and returning a truthy value or a
    :class:`TableAuditResult`.

    A fragment with no table is approved when *record* is ``True`` (or
    ``None``).  If a specific review record is supplied, the absence of a table
    is reported as a mismatch.
    """

    try:
        tables = parse_tables(text)
    except TableStructureError as exc:
        return TableAuditResult(False, str(exc))

    if not tables:
        if record is None or record is True:
            return TableAuditResult(True, "no tables")
        return TableAuditResult(False, "no table found for the review record")

    if record is None or record is True:
        return TableAuditResult(True, "table structure is unambiguous", tables)

    if callable(record):
        try:
            value = record(tables[0] if len(tables) == 1 else tables)
        except TableStructureError as exc:
            return TableAuditResult(False, str(exc), tables)
        if isinstance(value, TableAuditResult):
            return value
        if value:
            return TableAuditResult(True, "approved by callback", tables)
        return TableAuditResult(False, "rejected by callback", tables)

    try:
        signatures = _record_signatures(record)
    except TableStructureError as exc:
        return TableAuditResult(False, str(exc), tables)

    actual_signatures = tuple(table.signature for table in tables)
    if signatures is not None:
        if actual_signatures != signatures:
            return TableAuditResult(
                False, "table structure does not match the review record", tables
            )
        return TableAuditResult(
            True, "table structure matches the review record", tables
        )

    expected_rows = _expected_rows(record)
    if expected_rows:
        actual_rows = [table.rows for table in tables]
        if actual_rows != expected_rows:
            return TableAuditResult(
                False, "table rows do not match the review record", tables
            )
        return TableAuditResult(True, "table rows match the review record", tables)

    return TableAuditResult(False, "unrecognized review record", tables)


audit_table = audit_tables
audit_table_structure = audit_tables


def check_table_structure(text: str, record: Any = True) -> bool:
    """Return ``True`` when the table structure is unambiguous and approved."""

    return audit_tables(text, record).ok


validate_table_structure = check_table_structure


class TableStructureAuditor:
    """Reusable object that audits fragments against one review record."""

    def __init__(self, record=True):
        self.record = record

    def audit(self, text):
        return audit_tables(text, self.record)

    __call__ = audit

    def check(self, text):
        return self.audit(text).ok


def clean_tables(text, record=True, **kwargs):
    """Run :func:`bleach.clean` with the optional table audit enabled."""

    from bleach.sanitizer import Cleaner

    cleaner = Cleaner(table_structure=record, **kwargs)
    return cleaner.clean(text)


clean_with_table_structure = clean_tables
clean_table = clean_tables
clean_with_table_audit = clean_tables


# Convenient aliases for callers that prefer the short names.
Cell = TableCell
Table = TableStructure
TableGrid = TableStructure
AuditResult = TableAuditResult


__all__ = [
    "AuditResult",
    "Cell",
    "TABLE_ATTRIBUTES",
    "TABLE_TAGS",
    "Table",
    "TableAuditResult",
    "TableCell",
    "TableGrid",
    "TableStructure",
    "TableStructureAuditor",
    "TableStructureError",
    "analyze_table",
    "analyze_tables",
    "audit_table",
    "audit_table_structure",
    "audit_tables",
    "check_table_structure",
    "clean_table",
    "clean_tables",
    "clean_with_table_audit",
    "clean_with_table_structure",
    "get_table_signature",
    "get_table_structure",
    "parse_table",
    "parse_tables",
    "table_signature",
    "validate_table_structure",
]
