from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

from dissect.database.ese.c_ese import IDBFLAG

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Sequence

    from dissect.database.ese.index import Index
    from dissect.database.ese.page import Node, Page


class AuditConclusion(str, Enum):
    """Conclusion reached from comparing two offline index audits."""
    MATCH = "match"
    RULE_SWITCH = "rule_switch"
    MISSING_PAGES = "missing_pages"
    RECORD_MIGRATION = "record_migration"


class MergeStrategy(str, Enum):
    """Merge strategy used by a multivalued index."""
    SINGLE_VALUES = "single_values"
    NESTED_TABLE = "nested_table"
    CROSS_PRODUCT = "cross_product"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class IndexedEntry:
    """One indexed node with its physical location, normalized key, and business identity."""
    sequence: int
    page: int
    node: int
    key: bytes
    identity: Any
    values: tuple[Any, ...]


@dataclass(frozen=True, slots=True)
class MultiValueEvidence:
    """Per-identity evidence for one multivalued index column."""
    identity: Any
    column: str
    expected: tuple[Any, ...]
    observed: tuple[Any, ...]
    matches: bool


@dataclass(frozen=True, slots=True)
class MissingPageEvidence:
    """A leaf page present in one audit but absent from the other."""
    expected_page: int
    previous_page: int | None
    next_page: int | None
    index: str | None = None


@dataclass(frozen=True, slots=True)
class AdjacencyEvidence:
    """Physical previous/next adjacency as stored on a leaf page."""
    previous_page: int | None
    page: int
    next_page: int | None
    expected_previous_page: int | None
    expected_next_page: int | None
    flipped: bool


@dataclass(frozen=True, slots=True)
class MergeRuleEvidence:
    """Persistent index metadata that determines how index entries are merged."""
    strategy: MergeStrategy
    multivalued: bool
    cross_product: bool
    nested_table: bool
    sort_nulls_high: bool
    columns: tuple[str, ...]
    key_most: int
    var_seg_mac: int


@dataclass(frozen=True, slots=True)
class OrderEvidence:
    """Complete offline order evidence collected from one index."""
    index: str
    root_page: int
    physical_order: tuple[IndexedEntry, ...]
    logical_order: tuple[IndexedEntry, ...]
    tree_leaf_pages: tuple[int, ...]
    chain_leaf_pages: tuple[int, ...]
    adjacency: tuple[AdjacencyEvidence, ...]
    missing_pages: tuple[MissingPageEvidence, ...]
    merge_rule: MergeRuleEvidence
    multi_values: tuple[MultiValueEvidence, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class OrderAuditResult:
    """Comparison result and separate evidence from both indexes."""
    conclusion: AuditConclusion
    expected: OrderEvidence
    observed: OrderEvidence
    missing_pages: tuple[MissingPageEvidence, ...]
    multi_value_mismatches: tuple[MultiValueEvidence, ...]
    identities_match: bool
    keys_match: bool
    order_matches: bool
    adjacency_flipped: bool


def audit_index_order(
    expected_index: Index,
    observed_index: Index,
    *,
    identity_columns: Sequence[str] | None = None,
    page_loader: Callable[[int], Page] | None = None,
    record_factory: Callable[..., Any] | None = None,
) -> OrderAuditResult:
    """Audit two indexes and classify whether their difference is ordering, pages, or record identity."""
    expected = build_index_evidence(
        expected_index, identity_columns=identity_columns, page_loader=page_loader, record_factory=record_factory
    )
    observed = build_index_evidence(
        observed_index, identity_columns=identity_columns, page_loader=page_loader, record_factory=record_factory
    )
    return compare_order_evidence(expected, observed)


def build_index_evidence(
    index: Index,
    *,
    identity_columns: Sequence[str] | None = None,
    page_loader: Callable[[int], Page] | None = None,
    record_factory: Callable[..., Any] | None = None,
) -> OrderEvidence:
    """Collect physical order, tree order, adjacency, merge metadata, and multivalue evidence."""
    loader = page_loader or index.db.page
    root = index.root
    tree_pages = _collect_tree_leaf_pages(root, loader)
    chain_pages = _collect_chain_leaf_pages(root, loader)
    if len(tree_pages) == 1 and len(chain_pages) > 1:
        tree_pages = chain_pages[:]
    logical_entries = _entries_from_pages(index, tree_pages, loader, identity_columns, record_factory)
    physical_entries = _entries_from_pages(index, chain_pages, loader, identity_columns, record_factory)
    adjacency = _audit_page_chain(chain_pages, loader)
    merge_rule = _merge_rule_evidence(index)
    multi_values = tuple(_multi_value_evidence(index, logical_entries))

    return OrderEvidence(
        index=_index_name(index),
        root_page=root.num,
        physical_order=tuple(physical_entries),
        logical_order=tuple(logical_entries),
        tree_leaf_pages=tuple(tree_pages),
        chain_leaf_pages=tuple(chain_pages),
        adjacency=tuple(adjacency),
        missing_pages=(),
        merge_rule=merge_rule,
        multi_values=tuple(multi_values),
    )


def compare_order_evidence(expected: OrderEvidence, observed: OrderEvidence) -> OrderAuditResult:
    """Compare two independently collected evidence objects without opening either database again."""
    expected_identities = [entry.identity for entry in expected.logical_order]
    observed_identities = [entry.identity for entry in observed.logical_order]
    expected_keys = [entry.key for entry in expected.logical_order]
    observed_keys = [entry.key for entry in observed.logical_order]

    identity_set = set(map(_hashable_identity, expected_identities))
    observed_identity_set = set(map(_hashable_identity, observed_identities))
    identities_match = identity_set == observed_identity_set
    keys_match = expected_keys == observed_keys
    order_matches = expected_identities == observed_identities and keys_match
    missing_pages = (*expected.missing_pages, *observed.missing_pages, *_missing_pages_between(expected, observed))
    multi_value_mismatches = _compare_multi_value_evidence(expected.multi_values, observed.multi_values)
    adjacency_flipped = _has_flipped_adjacency(expected, observed)

    if missing_pages:
        conclusion = AuditConclusion.MISSING_PAGES
    elif not identities_match:
        conclusion = AuditConclusion.RECORD_MIGRATION
    elif adjacency_flipped or not order_matches:
        conclusion = AuditConclusion.RULE_SWITCH
    elif multi_value_mismatches:
        conclusion = AuditConclusion.RECORD_MIGRATION
    else:
        conclusion = AuditConclusion.MATCH

    return OrderAuditResult(
        conclusion=conclusion,
        expected=expected,
        observed=observed,
        missing_pages=missing_pages,
        multi_value_mismatches=multi_value_mismatches,
        identities_match=identities_match,
        keys_match=keys_match,
        order_matches=order_matches,
        adjacency_flipped=adjacency_flipped,
    )


def _missing_pages_between(
    expected: OrderEvidence,
    observed: OrderEvidence,
) -> tuple[MissingPageEvidence, ...]:
    expected_entries = {entry.identity for entry in expected.logical_order}
    observed_entries = {entry.identity for entry in observed.logical_order}
    if expected_entries == observed_entries:
        return ()

    observed_pages = set(observed.tree_leaf_pages).union(observed.chain_leaf_pages)
    expected_pages = set(expected.tree_leaf_pages).union(expected.chain_leaf_pages)
    result = []
    for page_num in sorted(expected_pages.difference(observed_pages)):
        position = _neighbour_position(page_num, observed.chain_leaf_pages)
        previous = observed.chain_leaf_pages[position - 1] if position else None
        next_page = observed.chain_leaf_pages[position] if position < len(observed.chain_leaf_pages) else None
        result.append(MissingPageEvidence(page_num, previous, next_page, observed.index))
    return tuple(result)


def _collect_tree_leaf_pages(root: Page, page_loader: Callable[[int], Page]) -> list[int]:
    pages: list[int] = []

    def walk(page: Page) -> None:
        if page.is_leaf:
            pages.append(page.num)
            return

        for node in page.nodes():
            walk(page_loader(node.child))

    walk(root)
    return pages


def _collect_chain_leaf_pages(root: Page, page_loader: Callable[[int], Page]) -> list[int]:
    page = root
    while page.is_branch and page.node_count:
        page = page_loader(page.node(0).child)

    pages: list[int] = []
    seen: set[int] = set()
    while page.num not in seen:
        seen.add(page.num)
        pages.append(page.num)
        if not page.next_page:
            break
        page = page_loader(page.next_page)
    return pages


def _entries_from_pages(
    index: Index,
    leaf_pages: Sequence[int],
    page_loader: Callable[[int], Page],
    identity_columns: Sequence[str] | None,
    record_factory: Callable[..., Any] | None,
) -> list[IndexedEntry]:
    entries: list[IndexedEntry] = []
    sequence = 0
    for page_num in leaf_pages:
        page = page_loader(page_num)
        for node in page.nodes():
            entries.append(_make_entry(index, node, page.num, node.num, sequence, identity_columns, record_factory))
            sequence += 1
    return entries


def _make_entry(
    index: Index,
    node: Node,
    page: int,
    node_index: int,
    sequence: int,
    identity_columns: Sequence[str] | None,
    record_factory: Callable[..., Any] | None,
) -> IndexedEntry:
    Record = record_factory or _default_record_factory()
    record = Record(index.table, node)
    columns = tuple(column.name for column in index.columns)
    values = tuple(_stable_value(record.get(column.name)) for column in index.columns)
    identity_names = tuple(identity_columns or (column.name for column in index.columns if not column.is_multivalue))
    identity = tuple(_stable_value(record.get(name)) for name in identity_names)
    if len(identity) == 1:
        identity = identity[0]
    return IndexedEntry(sequence, page, node_index, bytes(node.key), identity, values)


def _default_record_factory() -> Callable[..., Any]:
    from dissect.database.ese.record import Record

    return Record


def _audit_page_chain(
    chain_pages: Sequence[int],
    page_loader: Callable[[int], Page],
) -> list[AdjacencyEvidence]:
    adjacency: list[AdjacencyEvidence] = []

    for position, page_num in enumerate(chain_pages):
        page = page_loader(page_num)
        expected_previous = chain_pages[position - 1] if position else None
        expected_next = chain_pages[position + 1] if position + 1 < len(chain_pages) else None
        previous = page.previous_page or None
        next_page = page.next_page or None
        adjacency.append(
            AdjacencyEvidence(
                previous_page=previous,
                page=page.num,
                next_page=next_page,
                expected_previous_page=expected_previous,
                expected_next_page=expected_next,
                flipped=previous != expected_previous or next_page != expected_next,
            )
        )

    return adjacency


def _neighbour_position(page_num: int, pages: Sequence[int]) -> int:
    for position, current in enumerate(pages):
        if current > page_num:
            return position
    return len(pages)


def _merge_rule_evidence(index: Index) -> MergeRuleEvidence:
    multivalued = bool(index.idb_flags & IDBFLAG.Multivalued)
    cross_product = bool(index.idb_flags & IDBFLAG.CrossProduct)
    nested_table = bool(index.idb_flags & IDBFLAG.NestedTable)
    if not multivalued:
        strategy = MergeStrategy.SINGLE_VALUES
    elif nested_table:
        strategy = MergeStrategy.NESTED_TABLE
    elif cross_product:
        strategy = MergeStrategy.CROSS_PRODUCT
    else:
        strategy = MergeStrategy.UNKNOWN

    return MergeRuleEvidence(
        strategy,
        multivalued,
        cross_product,
        nested_table,
        bool(index.idb_flags & IDBFLAG.SortNullsHigh),
        tuple(column.name for column in index.columns),
        index._key_most,
        index._var_seg_mac,
    )


def _multi_value_evidence(index: Index, entries: Sequence[IndexedEntry]) -> Iterable[MultiValueEvidence]:
    columns = [column for column in index.columns if column.is_multivalue]
    for entry in entries:
        for column in columns:
            value = next(
                (
                    item
                    for item_column, item in zip(index.columns, entry.values, strict=False)
                    if item_column.name == column.name
                ),
                None,
            )
            values = tuple(value) if isinstance(value, list | tuple) else (() if value is None else (value,))
            yield MultiValueEvidence(entry.identity, column.name, values, values, True)


def _compare_multi_value_evidence(
    expected: Sequence[MultiValueEvidence],
    observed: Sequence[MultiValueEvidence],
) -> tuple[MultiValueEvidence, ...]:
    observed_records = {(item.identity, item.column): item for item in observed}
    mismatches: list[MultiValueEvidence] = []
    for item in expected:
        other = observed_records.get((item.identity, item.column))
        observed_values = other.observed if other else ()
        expected_values = item.expected
        if expected_values != observed_values:
            mismatches.append(
                MultiValueEvidence(item.identity, item.column, expected_values, observed_values, False)
            )
    return tuple(mismatches)


def _stable_value(value: Any) -> Any:
    if isinstance(value, list | tuple):
        return tuple(_stable_value(item) for item in value)
    if isinstance(value, dict):
        return tuple((key, _stable_value(item)) for key, item in sorted(value.items()))
    if isinstance(value, memoryview):
        return value.tobytes()
    return value


def _hashable_identity(value: Any) -> Any:
    if isinstance(value, list | tuple):
        return tuple(_hashable_identity(item) for item in value)
    return value


def _has_flipped_adjacency(expected: OrderEvidence, observed: OrderEvidence) -> bool:
    expected_chain = expected.chain_leaf_pages
    observed_chain = observed.chain_leaf_pages
    if len(expected_chain) != len(observed_chain):
        return False

    expected_identities = {_hashable_identity(entry.identity) for entry in expected.logical_order}
    observed_identities = {_hashable_identity(entry.identity) for entry in observed.logical_order}
    if expected_identities != observed_identities:
        return False

    return any(left != right for left, right in zip(expected_chain, observed_chain, strict=False)) or any(
        left.expected_next_page != right.expected_next_page
        for left, right in zip(expected.adjacency, observed.adjacency, strict=False)
    )


def _index_name(index: Index) -> str:
    if index.record is None:
        return str(getattr(index, "name", ""))
    name = index.record.get("Name") if hasattr(index.record, "get") else getattr(index.record, "Name", "")
    return str(name)
