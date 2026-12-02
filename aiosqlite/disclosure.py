# Copyright Amethyst Reese
# Licensed under the MIT license

"""Column disclosure contracts for exports.

The contract uses the cursor description as the authoritative list of columns
returned by a query.  The query text is only used to establish provenance for
each returned column; an alias in the query (or a label chosen by the caller)
is a display name, never proof that a column is safe to disclose.

Declarations are held by a :class:`~aiosqlite.Connection`, not by this module.
That keeps two connections with different export permissions independent.
"""

import csv
import enum
import io
import os
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from typing import Any, Optional, Tuple, Union

__all__ = [
    "AmbiguousColumnError",
    "ColumnContract",
    "ColumnDecision",
    "ColumnDisclosureError",
    "ColumnPolicy",
    "DisclosureContract",
    "DisclosurePolicy",
    "ExportColumn",
    "UnresolvedColumnsError",
    "build_column_contract",
]


class ColumnDecision(enum.Enum):
    """The disclosure decision for one column returned by a cursor."""

    CONFIRMED = "confirmed"
    UNAPPROVED = "unapproved"
    UNRESOLVED = "unresolved"
    REJECTED = "rejected"


class ColumnDisclosureError(Exception):
    """Base class for errors raised while building or using a contract."""


class AmbiguousColumnError(ColumnDisclosureError):
    """Raised when a column name refers to more than one result position."""


class UnresolvedColumnsError(ColumnDisclosureError):
    """Raised when an export still contains columns needing a caller decision."""

    def __init__(self, columns: Iterable["ExportColumn"]) -> None:
        self.columns = tuple(columns)
        names = ", ".join(column.header for column in self.columns)
        super().__init__(
            "column disclosure requires an explicit decision for: " + names
        )


@dataclass(frozen=True)
class ExportColumn:
    """One position in a cursor result and its disclosure provenance.

    ``name`` is the name from ``cursor.description`` (normally the query alias).
    ``source`` is the single source column when the expression is a direct
    reference.  ``sources`` contains every column referenced by an expression.
    """

    index: int
    name: str
    expression: Optional[str]
    source: Optional[str]
    sources: Tuple[str, ...]
    derived: bool
    decision: ColumnDecision
    reason: str
    display: Optional[str] = None
    description: Optional[Tuple[Any, ...]] = None

    @property
    def label(self) -> str:
        """The result name reported by the cursor."""

        return self.name

    @property
    def header(self) -> str:
        """The display name to use for the column in an export."""

        return self.display if self.display is not None else self.name

    @property
    def confirmed(self) -> bool:
        return self.decision is ColumnDecision.CONFIRMED

    @property
    def unresolved(self) -> bool:
        return self.decision is ColumnDecision.UNRESOLVED

    @property
    def unapproved(self) -> bool:
        return self.decision is ColumnDecision.UNAPPROVED

    @property
    def rejected(self) -> bool:
        return self.decision is ColumnDecision.REJECTED


class ColumnPolicy:
    """Connection-scoped disclosure declarations.

    ``fields`` approves source columns.  It may be an iterable of names or a
    mapping of ``source -> display label``.  ``aliases`` maps an output alias
    (a display name chosen by the caller/operator) to its source column; the
    source is therefore approved as well.  ``derived`` explicitly approves
    derived output names whose provenance cannot be proven from approved
    fields.  That explicit decision is the caller's escape hatch.

    ``on_unresolved`` may be supplied to decide unresolved columns while a
    contract is built.  It receives an :class:`ExportColumn` and may return
    ``True`` to confirm it, ``False`` to reject it, ``None`` to leave it for
    later, or a string to confirm it with that display name.
    """

    def __init__(
        self,
        fields: Union[Iterable[str], Mapping[str, Optional[str]]] = (),
        *,
        aliases: Optional[Mapping[str, str]] = None,
        derived: Iterable[str] = (),
        labels: Optional[Mapping[str, str]] = None,
        on_unresolved: Optional[Callable[[ExportColumn], Any]] = None,
        row_getter: Optional[Callable[[Any, ExportColumn], Any]] = None,
    ) -> None:
        self.fields: dict[str, Optional[str]] = {}
        if isinstance(fields, Mapping):
            for source, label in fields.items():
                self.fields[str(source).casefold()] = (
                    None if label is None else str(label)
                )
        else:
            for source in fields:
                self.fields[str(source).casefold()] = None

        self.aliases: dict[str, Tuple[str, str]] = {
            str(alias).casefold(): (str(alias), str(source).casefold())
            for alias, source in (aliases or {}).items()
        }
        self.derived: frozenset[str] = frozenset(
            str(name).casefold() for name in derived
        )
        self.labels: dict[str, str] = {
            str(source).casefold(): str(label)
            for source, label in (labels or {}).items()
        }
        self.on_unresolved = on_unresolved
        self.row_getter = row_getter

        approved = set(self.fields)
        approved.update(source for _, source in self.aliases.values())
        self.approved_sources = frozenset(approved)

        if on_unresolved is not None and not callable(on_unresolved):
            raise TypeError("on_unresolved must be callable")
        if row_getter is not None and not callable(row_getter):
            raise TypeError("row_getter must be callable")

    def approves(self, source: str) -> bool:
        return source.casefold() in self.approved_sources

    def alias_source(self, alias: str) -> Optional[str]:
        entry = self.aliases.get(alias.casefold())
        return None if entry is None else entry[1]

    def label_for(self, source: Optional[str]) -> Optional[str]:
        if source is None:
            return None
        source = source.casefold()
        if source in self.labels:
            return self.labels[source]
        if source in self.fields and self.fields[source] is not None:
            return self.fields[source]
        aliases = [alias for alias, target in self.aliases.values() if target == source]
        return aliases[0] if len(aliases) == 1 else None

    def explicitly_derived(self, name: str) -> bool:
        return name.casefold() in self.derived


class ColumnContract:
    """A verified set of result columns that may be exported.

    The contract is built from ``cursor.description``, the SQL that produced
    the cursor, and the connection policy.  It never changes ``fetch*`` return
    values.  Use :meth:`project` or :meth:`write_csv` to select the confirmed
    positions from tuple, ``sqlite3.Row``, mapping, or custom row objects.
    """

    def __init__(
        self,
        columns: Iterable[ExportColumn],
        *,
        policy: Optional[ColumnPolicy] = None,
        sql: Optional[str] = None,
        row_getter: Optional[Callable[[Any, ExportColumn], Any]] = None,
    ) -> None:
        self._columns = list(columns)
        self.policy = policy
        self.sql = sql
        self.row_getter = row_getter

    @property
    def columns(self) -> Tuple[ExportColumn, ...]:
        return tuple(self._columns)

    @property
    def confirmed(self) -> Tuple[ExportColumn, ...]:
        return tuple(
            column
            for column in self._columns
            if column.decision is ColumnDecision.CONFIRMED
        )

    @property
    def confirmed_columns(self) -> Tuple[ExportColumn, ...]:
        return self.confirmed

    @property
    def unresolved(self) -> Tuple[ExportColumn, ...]:
        return tuple(
            column
            for column in self._columns
            if column.decision is ColumnDecision.UNRESOLVED
        )

    @property
    def unresolved_columns(self) -> Tuple[ExportColumn, ...]:
        return self.unresolved

    @property
    def unapproved(self) -> Tuple[ExportColumn, ...]:
        return tuple(
            column
            for column in self._columns
            if column.decision is ColumnDecision.UNAPPROVED
        )

    @property
    def rejected(self) -> Tuple[ExportColumn, ...]:
        return tuple(
            column
            for column in self._columns
            if column.decision is ColumnDecision.REJECTED
        )

    @property
    def header(self) -> Tuple[str, ...]:
        """Display names for the confirmed columns, in result order."""

        return tuple(column.header for column in self.confirmed)

    @property
    def confirmed_scope(self) -> Tuple[str, ...]:
        """The confirmed result names, in result order."""

        return tuple(column.name for column in self.confirmed)

    @property
    def control_scope(self) -> Tuple[str, ...]:
        """Alias for :attr:`confirmed_scope`."""

        return self.confirmed_scope

    def _find(self, key: Any) -> ExportColumn:
        if isinstance(key, ExportColumn):
            for column in self._columns:
                if column.index == key.index:
                    return column
            raise KeyError(key)

        if isinstance(key, int):
            for column in self._columns:
                if column.index == key:
                    return column
            raise KeyError(key)

        name = str(key).casefold()
        matches = [column for column in self._columns if column.name.casefold() == name]
        if not matches:
            raise KeyError(key)
        if len(matches) > 1:
            raise AmbiguousColumnError(
                f"column name {key!r} matches result positions "
                + ", ".join(str(column.index) for column in matches)
                + "; use an index or ExportColumn"
            )
        return matches[0]

    def confirm(
        self, key: Any, *, display: Optional[str] = None, reason: Optional[str] = None
    ) -> "ColumnContract":
        """Explicitly confirm a result column."""

        column = self._find(key)
        self._replace(
            column,
            decision=ColumnDecision.CONFIRMED,
            display=display if display is not None else column.display,
            reason=reason or "confirmed by caller",
        )
        return self

    def reject(self, key: Any, *, reason: Optional[str] = None) -> "ColumnContract":
        """Explicitly reject a result column."""

        column = self._find(key)
        self._replace(
            column,
            decision=ColumnDecision.REJECTED,
            reason=reason or "rejected by caller",
        )
        return self

    def resolve(
        self,
        key: Any,
        *,
        approve: bool = True,
        display: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> "ColumnContract":
        """Explicitly dispose of one unresolved column."""

        if approve:
            return self.confirm(key, display=display, reason=reason)
        return self.reject(key, reason=reason)

    def _replace(self, column: ExportColumn, **changes: Any) -> None:
        for index, current in enumerate(self._columns):
            if current.index == column.index:
                self._columns[index] = replace(current, **changes)
                return
        raise KeyError(column.index)

    def require_resolved(self) -> None:
        """Raise if caller decisions are still outstanding."""

        if self.unresolved:
            raise UnresolvedColumnsError(self.unresolved)

    def value(self, row: Any, column: ExportColumn) -> Any:
        """Read one result value without depending on the row representation."""

        getter = self.row_getter
        if getter is None and self.policy is not None:
            getter = self.policy.row_getter
        if getter is not None:
            return getter(row, column)

        if isinstance(row, Mapping):
            same_name = [
                item
                for item in self._columns
                if item.name.casefold() == column.name.casefold()
            ]
            if len(same_name) > 1:
                raise AmbiguousColumnError(
                    f"row mapping lost the result position for duplicate name "
                    f"{column.name!r}; use a positional row or row_getter"
                )
            if column.name in row:
                return row[column.name]
            for key, value in row.items():
                if str(key).casefold() == column.name.casefold():
                    return value
            raise KeyError(column.name)

        try:
            return row[column.index]
        except (IndexError, KeyError, TypeError) as exc:
            try:
                return getattr(row, column.name)
            except AttributeError:
                raise ColumnDisclosureError(
                    f"cannot read result position {column.index} ({column.name!r})"
                ) from exc

    def project(self, row: Any) -> Tuple[Any, ...]:
        """Return only confirmed values from ``row``, in result order."""

        return tuple(self.value(row, column) for column in self.confirmed)

    def rows(self, rows: Iterable[Any]) -> Iterator[Tuple[Any, ...]]:
        for row in rows:
            yield self.project(row)

    def write_csv(self, file: Any, rows: Iterable[Any], **kwargs: Any) -> None:
        """Write a CSV containing only confirmed columns.

        Unresolved columns must be explicitly confirmed or rejected first.
        Proven-unapproved and caller-rejected columns are omitted.
        """

        self.require_resolved()
        if isinstance(file, (str, bytes, os.PathLike)):
            with open(file, "w", newline="", encoding="utf-8") as output:
                self._write_csv(output, rows, **kwargs)
            return
        self._write_csv(file, rows, **kwargs)

    def _write_csv(self, file: Any, rows: Iterable[Any], **kwargs: Any) -> None:
        writer = csv.writer(file, **kwargs)
        writer.writerow(self.header)
        for row in rows:
            writer.writerow(self.project(row))

    def to_csv(self, rows: Iterable[Any], **kwargs: Any) -> str:
        output = io.StringIO()
        self.write_csv(output, rows, **kwargs)
        return output.getvalue()


DisclosureContract = ColumnContract
DisclosurePolicy = ColumnPolicy


@dataclass(frozen=True)
class _Token:
    kind: str
    value: str
    start: int
    end: int
    depth: int


@dataclass(frozen=True)
class _SelectItem:
    expression: str
    alias: Optional[str]
    source: Optional[str]
    sources: Tuple[str, ...]
    derived: bool
    wildcard: Optional[str] = None


def build_column_contract(
    description: Optional[Iterable[Tuple[Any, ...]]],
    sql: Optional[str],
    policy: Optional[ColumnPolicy] = None,
    *,
    on_unresolved: Optional[Callable[[ExportColumn], Any]] = None,
    row_getter: Optional[Callable[[Any, ExportColumn], Any]] = None,
) -> ColumnContract:
    """Build a disclosure contract from a cursor description and its SQL."""

    described = tuple(description or ())
    callback = (
        on_unresolved
        if on_unresolved is not None
        else (None if policy is None else policy.on_unresolved)
    )

    columns: list[ExportColumn] = []
    items, parse_error = _parse_select_items(sql or "")
    aligned = _align_items(items, len(described), parse_error)

    for index, raw_description in enumerate(described):
        name = str(raw_description[0]) if raw_description[0] is not None else ""
        item = aligned[index] if index < len(aligned) else None
        if policy is None:
            column = ExportColumn(
                index=index,
                name=name,
                expression=None if item is None else item.expression,
                source=None if item is None else item.source,
                sources=() if item is None else item.sources,
                derived=False if item is None else item.derived,
                decision=ColumnDecision.UNRESOLVED,
                reason="no column policy declared on this connection",
                description=raw_description,
            )
            columns.append(column)
            continue

        column = _decide_column(index, name, item, raw_description, policy)
        columns.append(column)

    contract = ColumnContract(columns, policy=policy, sql=sql, row_getter=row_getter)

    if callback is not None:
        for column in contract.unresolved:
            decision = callback(column)
            if decision is True or decision is ColumnDecision.CONFIRMED:
                contract.confirm(column.index, reason="confirmed by caller")
            elif isinstance(decision, str):
                contract.confirm(column.index, display=decision)
            elif (
                decision is False
                or decision is ColumnDecision.UNAPPROVED
                or decision is ColumnDecision.REJECTED
            ):
                contract.reject(column.index, reason="rejected by caller")

    return contract


def _decide_column(
    index: int,
    name: str,
    item: Any,
    raw_description: Tuple[Any, ...],
    policy: ColumnPolicy,
) -> ExportColumn:
    expression = None if item is None else item.expression

    if item is None:
        return ExportColumn(
            index=index,
            name=name,
            expression=expression,
            source=None,
            sources=(),
            derived=False,
            decision=ColumnDecision.UNRESOLVED,
            reason="could not match this result position to the query select list",
            description=raw_description,
        )

    if item.wildcard is not None:
        if item.wildcard == "?":
            return ExportColumn(
                index=index,
                name=name,
                expression=item.expression,
                source=None,
                sources=(),
                derived=False,
                decision=ColumnDecision.UNRESOLVED,
                reason=(
                    "wildcard has more than one possible source; caller must "
                    "confirm or reject it"
                ),
                description=raw_description,
            )
        source = name
        decision = (
            ColumnDecision.CONFIRMED
            if policy.approves(source)
            else ColumnDecision.UNAPPROVED
        )
        reason = (
            "wildcard column maps to an approved source"
            if decision is ColumnDecision.CONFIRMED
            else "wildcard column source is not approved"
        )
        return ExportColumn(
            index=index,
            name=name,
            expression=item.expression,
            source=source,
            sources=(source,),
            derived=False,
            decision=decision,
            reason=reason,
            display=policy.label_for(source),
            description=raw_description,
        )

    if not item.derived:
        source = item.source
        if source is None:
            return ExportColumn(
                index=index,
                name=name,
                expression=expression,
                source=None,
                sources=item.sources,
                derived=False,
                decision=ColumnDecision.UNRESOLVED,
                reason="could not prove a source column",
                description=raw_description,
            )
        decision = (
            ColumnDecision.CONFIRMED
            if policy.approves(source)
            else ColumnDecision.UNAPPROVED
        )
        reason = (
            "direct reference to an approved source"
            if decision is ColumnDecision.CONFIRMED
            else "direct reference to a source that is not approved"
        )
        return ExportColumn(
            index=index,
            name=name,
            expression=expression,
            source=source,
            sources=item.sources,
            derived=False,
            decision=decision,
            reason=reason,
            display=policy.label_for(source),
            description=raw_description,
        )

    if policy.explicitly_derived(name):
        return ExportColumn(
            index=index,
            name=name,
            expression=expression,
            source=item.source,
            sources=item.sources,
            derived=True,
            decision=ColumnDecision.CONFIRMED,
            reason="derived column explicitly approved by the caller",
            display=policy.label_for(item.source),
            description=raw_description,
        )

    if item.sources and all(policy.approves(source) for source in item.sources):
        return ExportColumn(
            index=index,
            name=name,
            expression=expression,
            source=item.source,
            sources=item.sources,
            derived=True,
            decision=ColumnDecision.CONFIRMED,
            reason="derived from approved sources: " + ", ".join(item.sources),
            display=policy.label_for(item.source),
            description=raw_description,
        )

    used = ", ".join(item.sources) if item.sources else "no source columns"
    return ExportColumn(
        index=index,
        name=name,
        expression=expression,
        source=item.source,
        sources=item.sources,
        derived=True,
        decision=ColumnDecision.UNRESOLVED,
        reason=(
            "cannot prove the expression derives only from approved fields "
            f"({used}); caller must confirm or reject it"
        ),
        description=raw_description,
    )


def _align_items(
    items: Iterable[_SelectItem], length: int, parse_error: Optional[str]
) -> Tuple[Any, ...]:
    items = tuple(items)
    if parse_error is not None or not items:
        return ()

    stars = [index for index, item in enumerate(items) if item.wildcard is not None]
    if not stars:
        return items if len(items) == length else ()
    if len(stars) > 1:
        return ()

    fixed = len(items) - 1
    if length < fixed:
        return ()
    expanded = []
    star_count = length - fixed
    for item in items:
        if item.wildcard is None:
            expanded.append(item)
        else:
            expanded.extend(
                [
                    _SelectItem(
                        expression="*",
                        alias=None,
                        source=None,
                        sources=(),
                        derived=False,
                        wildcard=item.wildcard,
                    )
                ]
                * star_count
            )
    return tuple(expanded)


def _parse_select_items(sql: str) -> Tuple[Tuple[_SelectItem, ...], Optional[str]]:
    tokens = _tokenize(sql)
    if not tokens:
        return (), "empty query"

    select = None
    for index, token in enumerate(tokens):
        if (
            token.kind == "word"
            and token.depth == 0
            and token.value.casefold() == "select"
        ):
            select = index
            break
    if select is None:
        return (), "query has no SELECT list"

    start = select + 1
    end = len(tokens)
    for index in range(start, len(tokens)):
        token = tokens[index]
        if (
            token.depth == 0
            and token.kind == "word"
            and token.value.casefold()
            in {
                "from",
                "where",
                "group",
                "having",
                "window",
                "order",
                "limit",
                "union",
                "except",
                "intersect",
                "returning",
            }
        ):
            end = index
            break

    if start >= end:
        return (), "query has an empty SELECT list"

    while (
        start < end
        and tokens[start].kind == "word"
        and tokens[start].value.casefold() in {"all", "distinct"}
    ):
        start += 1

    if start >= end:
        return (), "query has an empty SELECT list"

    from_index = None
    if end < len(tokens):
        clause = tokens[end]
        if (
            clause.depth == 0
            and clause.kind == "word"
            and clause.value.casefold() == "from"
        ):
            from_index = end

    groups = []
    group_start = start
    for index in range(start, end):
        token = tokens[index]
        if token.kind == "punct" and token.value == "," and token.depth == 0:
            groups.append(tokens[group_start:index])
            group_start = index + 1
    groups.append(tokens[group_start:end])

    items = []
    for group in groups:
        if not group:
            continue
        item = _parse_select_item(group, sql)
        if item.wildcard == "" and from_index is not None:
            if _multiple_from_sources(tokens, from_index):
                item = replace(item, wildcard="?")
        items.append(item)
    return tuple(items), None


def _multiple_from_sources(tokens: Tuple[_Token, ...], from_index: int) -> bool:
    for token in tokens[from_index + 1 :]:
        if token.depth != 0:
            continue
        if token.kind == "word" and token.value.casefold() in {
            "where",
            "group",
            "having",
            "window",
            "order",
            "limit",
            "union",
            "except",
            "intersect",
            "returning",
        }:
            break
        if token.kind == "word" and token.value.casefold() == "join":
            return True
        if token.kind == "punct" and token.value in {",", "("}:
            return True
    return False


def _parse_select_item(group: Tuple[_Token, ...], sql: str) -> _SelectItem:
    group = tuple(
        token for token in group if not (token.kind == "punct" and token.value == ";")
    )
    if not group:
        return _SelectItem("", None, None, (), False)

    alias = None
    expression_tokens = group
    last = group[-1]

    if last.kind == "ident" or (last.kind == "word" and not _is_keyword(last.value)):
        if len(group) >= 3 and _is_as(group[-2]):
            alias = last.value
            expression_tokens = group[:-2]
        elif len(group) >= 2 and _can_precede_alias(group[-2]):
            alias = last.value
            expression_tokens = group[:-1]

    if not expression_tokens:
        return _SelectItem(
            sql[group[0].start : group[-1].end].strip(), alias, None, (), False
        )

    start = expression_tokens[0].start
    end = expression_tokens[-1].end
    expression = sql[start:end].strip()

    wildcard = _wildcard(expression_tokens)
    if wildcard is not None:
        return _SelectItem(expression, alias, None, (), False, wildcard)

    direct = _direct_source(expression_tokens)
    sources = _column_sources(expression_tokens)
    if direct is not None:
        return _SelectItem(expression, alias, direct, (direct,), False)

    return _SelectItem(expression, alias, None, sources, True)


def _wildcard(tokens: Tuple[_Token, ...]) -> Optional[str]:
    if len(tokens) == 1 and tokens[0].value == "*":
        return ""
    if (
        len(tokens) >= 3
        and tokens[-1].kind in {"op", "punct"}
        and tokens[-1].value == "*"
        and tokens[-2].kind == "punct"
        and tokens[-2].value == "."
        and tokens[-3].kind in {"word", "ident"}
    ):
        return tokens[-3].value
    return None


def _direct_source(tokens: Tuple[_Token, ...]) -> Optional[str]:
    parts = _identifier_parts(tokens)
    if parts is None:
        return None
    return parts[-1]


def _identifier_parts(tokens: Tuple[_Token, ...]) -> Optional[Tuple[str, ...]]:
    if not tokens:
        return None

    if len(tokens) >= 2 and tokens[0].kind == "punct" and tokens[0].value == "(":
        if tokens[-1].kind == "punct" and tokens[-1].value == ")":
            inner = tokens[1:-1]
            if inner:
                return _identifier_parts(inner)
        return None

    parts = []
    expect_identifier = True
    for token in tokens:
        if expect_identifier:
            if token.kind not in {"word", "ident"}:
                return None
            if token.kind == "word" and _is_keyword(token.value):
                return None
            parts.append(token.value)
            expect_identifier = False
        else:
            if token.kind != "punct" or token.value != ".":
                return None
            expect_identifier = True
    if expect_identifier:
        return None
    return tuple(parts)


def _column_sources(tokens: Tuple[_Token, ...]) -> Tuple[str, ...]:
    sources = []
    for index, token in enumerate(tokens):
        if token.kind not in {"word", "ident"}:
            continue
        if token.kind == "word" and _is_keyword(token.value):
            continue

        previous = tokens[index - 1] if index else None
        following = tokens[index + 1] if index + 1 < len(tokens) else None

        if previous is not None and previous.kind == "punct" and previous.value == ".":
            if (
                following is not None
                and following.kind == "punct"
                and following.value == "."
            ):
                continue
            _append_unique(sources, token.value)
            continue

        if following is not None and following.kind == "punct":
            if following.value in {"(", "."}:
                continue
        if following is not None and following.kind == "string":
            continue
        if following is not None and following.kind == "param":
            continue
        if previous is not None and previous.kind == "word":
            previous_low = previous.value.casefold()
            if previous_low in {"collate", "as"}:
                continue

        _append_unique(sources, token.value)
    return tuple(sources)


def _append_unique(values: list, value: str) -> None:
    low = value.casefold()
    if all(existing.casefold() != low for existing in values):
        values.append(value)


def _is_as(token: _Token) -> bool:
    return token.kind == "word" and token.value.casefold() == "as"


def _can_precede_alias(token: _Token) -> bool:
    if token.kind in {"op", "param"}:
        return False
    if token.kind == "punct":
        return token.value == ")"
    if token.kind == "word":
        return token.value.casefold() not in _NON_ALIAS_WORDS
    return False


_NON_ALIAS_WORDS = frozenset("""
    and as between collate else end escape glob in is like match not null or
    regexp then true false when
    """.split())


_KEYWORDS = frozenset("""
    abort action add after all alter always analyze and as asc attach
    autoincrement before begin between by cascade case cast check collate
    column commit conflict constraint create cross current current_date
    current_time current_timestamp database default deferrable deferred delete
    desc detach distinct do drop each else end escape except exclude exclusive
    exists explain fail filter first following for foreign from full generated
    glob group groups having if ignore immediate in index indexed initially inner
    insert instead intersect into is isnull join key last left like limit
    match materialized natural no not nothing notnull null nulls of offset on or
    order others outer over partition plan pragma preceding primary query raise
    range recursive references regexp reindex release rename replace restrict
    returning right rollback row rows savepoint select set table temp temporary
    then ties to transaction trigger true unbounded union unique update using
    vacuum values view virtual when where window with without
    blob integer real text numeric boolean date datetime varchar char decimal
    double float int bigint smallint tinyint money
    """.split())


def _is_keyword(value: str) -> bool:
    return value.casefold() in _KEYWORDS


def _tokenize(sql: str) -> Tuple[_Token, ...]:
    tokens = []
    index = 0
    depth = 0
    length = len(sql)

    while index < length:
        char = sql[index]
        if char.isspace():
            index += 1
            continue

        if sql.startswith("--", index):
            newline = sql.find("\n", index + 2)
            index = length if newline < 0 else newline + 1
            continue

        if sql.startswith("/*", index):
            end = sql.find("*/", index + 2)
            index = length if end < 0 else end + 2
            continue

        if char == "'":
            start = index
            index += 1
            value = []
            while index < length:
                if sql[index] == "'":
                    if index + 1 < length and sql[index + 1] == "'":
                        value.append("'")
                        index += 2
                        continue
                    index += 1
                    break
                value.append(sql[index])
                index += 1
            tokens.append(_Token("string", "".join(value), start, index, depth))
            continue

        if char in {'"', "`", "["}:
            start = index
            closing = "]" if char == "[" else char
            index += 1
            value = []
            while index < length:
                if sql[index] == closing:
                    if (
                        closing != "]"
                        and index + 1 < length
                        and sql[index + 1] == closing
                    ):
                        value.append(closing)
                        index += 2
                        continue
                    index += 1
                    break
                value.append(sql[index])
                index += 1
            tokens.append(_Token("ident", "".join(value), start, index, depth))
            continue

        if char.isdigit() or (
            char == "." and index + 1 < length and sql[index + 1].isdigit()
        ):
            start = index
            index += 1
            while index < length and (sql[index].isalnum() or sql[index] in "._"):
                index += 1
            tokens.append(_Token("number", sql[start:index], start, index, depth))
            continue

        if char.isalpha() or char == "_":
            start = index
            index += 1
            while index < length and (sql[index].isalnum() or sql[index] in "_$"):
                index += 1
            tokens.append(_Token("word", sql[start:index], start, index, depth))
            continue

        if char in "?:@$":
            start = index
            index += 1
            while index < length and (sql[index].isalnum() or sql[index] in "_$"):
                index += 1
            tokens.append(_Token("param", sql[start:index], start, index, depth))
            continue

        two = sql[index : index + 2]
        if two in {"<=", ">=", "<>", "!=", "==", "||", "->", "<<", ">>"}:
            tokens.append(_Token("op", two, index, index + 2, depth))
            index += 2
            continue

        if char == "(":
            tokens.append(_Token("punct", char, index, index + 1, depth))
            depth += 1
            index += 1
            continue

        if char == ")":
            tokens.append(_Token("punct", char, index, index + 1, depth))
            depth = max(0, depth - 1)
            index += 1
            continue

        kind = "op" if char in "+-*/%&|~=<>" else "punct"
        tokens.append(_Token(kind, char, index, index + 1, depth))
        index += 1

    return tuple(tokens)
