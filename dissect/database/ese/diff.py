from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Sequence

    from dissect.database.ese.cursor import Cursor, RawCursor
    from dissect.database.ese.ese import ESE
    from dissect.database.ese.index import Index
    from dissect.database.ese.page import Node, Page


__all__ = [
    "DiffStatus",
    "IndexComparison",
    "IndexDiff",
    "IndexSnapshot",
    "KeyDiff",
    "KeyDifference",
    "KeyRange",
    "KeyStatus",
    "PageCoverage",
    "compare",
    "compare_cursors",
    "compare_index",
    "compare_indexes",
    "diff_ese_indexes",
    "diff_index",
    "diff_indexes",
    "page_coverage",
    "snapshot",
    "snapshot_from_entries",
]


class KeyStatus(str, enum.Enum):
    """The comparison status of a key in two index images."""

    UNCHANGED = "unchanged"
    MOVED = "moved"
    DELETED = "deleted"
    ADDED = "added"
    UNKNOWN = "unknown"

    # Descriptive aliases for the three forensic outcomes.
    PRESENT = "unchanged"
    MIGRATED = "moved"
    CONFIRMED_DELETED = "deleted"
    INDETERMINATE = "unknown"
    UNDECIDABLE = "unknown"

    def __str__(self) -> str:
        return self.value


DiffStatus = KeyStatus


@dataclass(frozen=True)
class KeyRange:
    """A half-open interval of index keys.

    ``None`` means unbounded on that side. The default interval is ``[lower, upper)``,
    matching how ESE branch entries partition the key space.

    Args:
        lower: The lower bound of the interval, or ``None`` for negative infinity.
        upper: The upper bound of the interval, or ``None`` for positive infinity.
        lower_inclusive: Whether ``lower`` itself is part of the interval.
        upper_inclusive: Whether ``upper`` itself is part of the interval.
    """

    lower: bytes | None = None
    upper: bytes | None = None
    lower_inclusive: bool = True
    upper_inclusive: bool = False

    def contains(self, key: bytes) -> bool:
        """Return whether ``key`` falls inside this interval."""
        if self.lower is not None:
            if key < self.lower or (key == self.lower and not self.lower_inclusive):
                return False
        if self.upper is not None:
            if key > self.upper or (key == self.upper and not self.upper_inclusive):
                return False
        return True

    def __contains__(self, key: bytes) -> bool:
        return self.contains(key)

    def __str__(self) -> str:
        lower = "-inf" if self.lower is None else repr(self.lower)
        upper = "+inf" if self.upper is None else repr(self.upper)
        left = "[" if self.lower_inclusive else "("
        right = "]" if self.upper_inclusive else ")"
        return f"{left}{lower}, {upper}{right}"


@dataclass(frozen=True)
class PageCoverage:
    """The key interval for which a single leaf page is authoritative.

    A coverage record is kept for unreadable pages too. Those have ``readable=False`` and
    make the keys in their interval indeterminate instead of deleted.

    Args:
        page: The logical page number.
        lower: The lower key bound of the page, or ``None`` for negative infinity.
        upper: The upper key bound of the page, or ``None`` for positive infinity.
        readable: Whether the page and all of its tags could be parsed.
        keys: The keys physically present on the page, in index order.
        lower_inclusive: Whether ``lower`` itself belongs to this page's range.
        upper_inclusive: Whether ``upper`` itself belongs to this page's range.
    """

    page: int | None
    lower: bytes | None = None
    upper: bytes | None = None
    readable: bool = True
    keys: tuple[bytes, ...] = ()
    lower_inclusive: bool = True
    upper_inclusive: bool = False

    @property
    def num(self) -> int | None:
        """Alias for :attr:`page`."""
        return self.page

    @property
    def page_number(self) -> int | None:
        """Alias for :attr:`page`."""
        return self.page

    @property
    def start(self) -> bytes | None:
        """Alias for :attr:`lower`."""
        return self.lower

    @property
    def end(self) -> bytes | None:
        """Alias for :attr:`upper`."""
        return self.upper

    @property
    def range(self) -> KeyRange:
        """Return this page's coverage as a :class:`KeyRange`."""
        return KeyRange(self.lower, self.upper, self.lower_inclusive, self.upper_inclusive)

    @property
    def first_key(self) -> bytes | None:
        """Return the first physical key on the page, if any."""
        return self.keys[0] if self.keys else None

    @property
    def last_key(self) -> bytes | None:
        """Return the last physical key on the page, if any."""
        return self.keys[-1] if self.keys else None

    @property
    def min_key(self) -> bytes | None:
        """Alias for :attr:`first_key`."""
        return self.first_key

    @property
    def max_key(self) -> bytes | None:
        """Alias for :attr:`last_key`."""
        return self.last_key

    @property
    def covered(self) -> bool:
        """Whether the page can be used to prove key absence."""
        return self.readable

    @property
    def is_readable(self) -> bool:
        """Alias for :attr:`readable`."""
        return self.readable

    def contains(self, key: bytes) -> bool:
        """Return whether ``key`` is within this page's coverage interval."""
        return self.range.contains(key)

    def __contains__(self, key: bytes) -> bool:
        return self.contains(key)

    def __str__(self) -> str:
        state = "readable" if self.readable else "unreadable"
        return f"<PageCoverage page={self.page!r} range={self.range} {state} keys={len(self.keys)}>"


@dataclass(frozen=True)
class KeyDiff:
    """The comparison result for one index key.

    Args:
        key: The raw index key.
        status: The comparison status.
        first_pages: The page number(s) of this key in the first image.
        second_pages: The page number(s) of this key in the second image.
        first_coverage: The first image's page coverage for ``key``.
        second_coverage: The second image's page coverage for ``key``.
        first_deleted: Whether the first image contains a deleted-tag tombstone for ``key``.
        second_deleted: Whether the second image contains a deleted-tag tombstone for ``key``.
        first_live: Whether the first image contains a live occurrence of ``key``.
        second_live: Whether the second image contains a live occurrence of ``key``.
    """

    key: bytes
    status: KeyStatus
    first_pages: tuple[int, ...] = ()
    second_pages: tuple[int, ...] = ()
    first_coverage: PageCoverage | None = None
    second_coverage: PageCoverage | None = None
    first_deleted: bool = False
    second_deleted: bool = False
    first_live: bool = False
    second_live: bool = False

    @property
    def pages(self) -> tuple[tuple[int, ...], tuple[int, ...]]:
        """Return the page numbers in both images."""
        return self.first_pages, self.second_pages

    @property
    def old_pages(self) -> tuple[int, ...]:
        """Alias for :attr:`first_pages`."""
        return self.first_pages

    @property
    def new_pages(self) -> tuple[int, ...]:
        """Alias for :attr:`second_pages`."""
        return self.second_pages

    @property
    def pages_first(self) -> tuple[int, ...]:
        """Alias for :attr:`first_pages`."""
        return self.first_pages

    @property
    def pages_second(self) -> tuple[int, ...]:
        """Alias for :attr:`second_pages`."""
        return self.second_pages

    @property
    def first_page(self) -> int | None:
        """Return the first page number in the first image, if present."""
        return self.first_pages[0] if self.first_pages else None

    @property
    def second_page(self) -> int | None:
        """Return the first page number in the second image, if present."""
        return self.second_pages[0] if self.second_pages else None

    @property
    def old_page(self) -> int | None:
        """Alias for :attr:`first_page`."""
        return self.first_page

    @property
    def new_page(self) -> int | None:
        """Alias for :attr:`second_page`."""
        return self.second_page

    @property
    def page_a(self) -> int | None:
        """Alias for :attr:`first_page`."""
        return self.first_page

    @property
    def page_b(self) -> int | None:
        """Alias for :attr:`second_page`."""
        return self.second_page

    @property
    def page_first(self) -> int | None:
        """Alias for :attr:`first_page`."""
        return self.first_page

    @property
    def page_second(self) -> int | None:
        """Alias for :attr:`second_page`."""
        return self.second_page

    @property
    def deleted(self) -> bool:
        """Whether this key is a confirmed deletion."""
        return self.status == KeyStatus.DELETED

    @property
    def moved(self) -> bool:
        """Whether this key is still present on another page."""
        return self.status == KeyStatus.MOVED

    @property
    def migrated(self) -> bool:
        """Alias for :attr:`moved`."""
        return self.moved

    @property
    def unknown(self) -> bool:
        """Whether this key cannot be decided from the second image."""
        return self.status == KeyStatus.UNKNOWN

    @property
    def indeterminate(self) -> bool:
        """Alias for :attr:`unknown`."""
        return self.unknown

    @property
    def confirmed_deleted(self) -> bool:
        """Alias for :attr:`deleted`."""
        return self.deleted

    @property
    def unchanged(self) -> bool:
        """Whether this key is present on the same page in both images."""
        return self.status == KeyStatus.UNCHANGED

    @property
    def added(self) -> bool:
        """Whether this key only exists in the second image."""
        return self.status == KeyStatus.ADDED

    def as_tuple(self) -> tuple[bytes, KeyStatus, tuple[int, ...], tuple[int, ...]]:
        """Return a compact tuple representation of this result."""
        return self.key, self.status, self.first_pages, self.second_pages


@dataclass
class IndexSnapshot:
    """A key-to-page snapshot of an index and the coverage of its leaf pages.

    Args:
        entries: Mapping of raw keys to the page numbers on which they occur.
        coverages: Leaf page coverage records in index order.
        live_entries: Mapping of live keys to their page numbers. ``None`` means every
            physical entry in ``entries`` is considered live.
        deleted_entries: Mapping of tombstoned keys to their page numbers.
    """

    entries: dict[bytes, tuple[int, ...]] = field(default_factory=dict)
    coverages: list[PageCoverage] = field(default_factory=list)
    live_entries: dict[bytes, tuple[int, ...]] | None = None
    deleted_entries: dict[bytes, tuple[int, ...]] | None = None

    def __post_init__(self) -> None:
        if self.coverages or not self.entries:
            return

        page_keys: dict[int, list[bytes]] = {}
        for key, pages in self.entries.items():
            for page in pages:
                page_keys.setdefault(page, []).append(key)

        for page, keys in page_keys.items():
            keys = sorted(set(keys))
            self.coverages.append(
                PageCoverage(page=page, lower=keys[0], upper=keys[-1], keys=tuple(keys), upper_inclusive=True)
            )

    @classmethod
    def from_entries(cls, entries: Iterable[tuple[bytes, int] | tuple[bytes, Sequence[int]]]) -> IndexSnapshot:
        """Build a snapshot from ``(key, page)`` pairs."""
        return snapshot_from_entries(entries)

    @property
    def pages(self) -> dict[int, PageCoverage]:
        """Return the leaf coverage keyed by page number."""
        return {coverage.page: coverage for coverage in self.coverages if coverage.page is not None}

    def pages_for(self, key: bytes) -> tuple[int, ...]:
        """Return the page numbers for ``key``."""
        return self.entries.get(key, ())

    def live_pages_for(self, key: bytes) -> tuple[int, ...]:
        """Return the page numbers for live occurrences of ``key``."""
        if self.live_entries is None:
            return self.pages_for(key)
        return self.live_entries.get(key, ())

    def deleted_pages_for(self, key: bytes) -> tuple[int, ...]:
        """Return the page numbers for tombstoned occurrences of ``key``."""
        if self.deleted_entries is None:
            return ()
        return self.deleted_entries.get(key, ())

    def is_deleted(self, key: bytes) -> bool:
        """Return whether ``key`` only occurs as a deleted-tag tombstone."""
        return bool(self.deleted_pages_for(key)) and not self.live_pages_for(key)

    def coverage_for(self, key: bytes) -> PageCoverage | None:
        """Return the readable coverage for ``key``, if key absence can be proven."""
        matches = [coverage for coverage in self.coverages if coverage.contains(key)]
        if not matches:
            return None

        readable = [coverage for coverage in matches if coverage.readable]
        unreadable = [coverage for coverage in matches if not coverage.readable]
        if readable and not unreadable:
            return readable[0]
        return None

    def covering(self, key: bytes) -> PageCoverage | None:
        """Return the page coverage record that contains ``key``.

        Unlike :meth:`coverage_for`, this also returns unreadable coverage records. It is
        useful for explaining why a key is indeterminate.
        """
        for coverage in self.coverages:
            if coverage.contains(key):
                return coverage
        return None

    def can_verify_absence(self, key: bytes) -> bool:
        """Return whether this snapshot can prove that ``key`` is absent."""
        return self.coverage_for(key) is not None

    def keys(self) -> Iterator[bytes]:
        """Return the keys in this snapshot."""
        return iter(self.entries)

    def __contains__(self, key: bytes) -> bool:
        return key in self.entries


@dataclass
class IndexComparison:
    """A key-by-key comparison of two index snapshots.

    Args:
        entries: Comparison results in key order.
        first: The first image's snapshot.
        second: The second image's snapshot.
    """

    entries: list[KeyDiff]
    first: IndexSnapshot
    second: IndexSnapshot

    def __iter__(self) -> Iterator[KeyDiff]:
        return iter(self.entries)

    def __len__(self) -> int:
        return len(self.entries)

    def __getitem__(self, item: int | bytes | KeyStatus) -> Any:
        if isinstance(item, int):
            return self.entries[item]

        if isinstance(item, bytes):
            for entry in self.entries:
                if entry.key == item:
                    return entry
            raise KeyError(item)

        status = KeyStatus(item)
        return [entry for entry in self.entries if entry.status == status]

    @property
    def deleted(self) -> list[KeyDiff]:
        """Return confirmed deletions."""
        return self[KeyStatus.DELETED]

    @property
    def moved(self) -> list[KeyDiff]:
        """Return keys that are still present on a different page."""
        return self[KeyStatus.MOVED]

    @property
    def unknown(self) -> list[KeyDiff]:
        """Return keys that cannot be decided using the second image."""
        return self[KeyStatus.UNKNOWN]

    @property
    def unchanged(self) -> list[KeyDiff]:
        """Return keys that did not change pages."""
        return self[KeyStatus.UNCHANGED]

    @property
    def added(self) -> list[KeyDiff]:
        """Return keys that only exist in the second image."""
        return self[KeyStatus.ADDED]

    @property
    def confirmed_deleted(self) -> list[KeyDiff]:
        """Alias for :attr:`deleted`."""
        return self.deleted

    @property
    def migrated(self) -> list[KeyDiff]:
        """Alias for :attr:`moved`."""
        return self.moved

    @property
    def indeterminate(self) -> list[KeyDiff]:
        """Alias for :attr:`unknown`."""
        return self.unknown

    @property
    def undecidable(self) -> list[KeyDiff]:
        """Alias for :attr:`unknown`."""
        return self.unknown

    @property
    def disappeared(self) -> list[KeyDiff]:
        """Return keys that were live in the first image but not in the second."""
        return [entry for entry in self.entries if entry.first_live and not entry.second_live]

    @property
    def deleted_keys(self) -> list[bytes]:
        """Return the keys of confirmed deletions."""
        return [entry.key for entry in self.deleted]

    @property
    def moved_keys(self) -> list[bytes]:
        """Return the keys that are still present on a different page."""
        return [entry.key for entry in self.moved]

    @property
    def unknown_keys(self) -> list[bytes]:
        """Return the keys that cannot be decided using the second image."""
        return [entry.key for entry in self.unknown]

    def by_key(self, key: bytes) -> KeyDiff:
        """Return the comparison result for ``key``.

        Raises:
            KeyError: If the key exists in neither image.
        """
        return self[key]

    def status_counts(self) -> dict[KeyStatus, int]:
        """Return the number of keys per status."""
        counts = {status: 0 for status in KeyStatus}
        for entry in self.entries:
            counts[entry.status] += 1
        return counts

    def as_rows(self) -> list[dict[str, Any]]:
        """Return the comparison as simple dictionaries, for reports or JSON output."""
        return [
            {
                "key": entry.key,
                "status": entry.status.value,
                "first_page": entry.first_page,
                "second_page": entry.second_page,
                "first_deleted": entry.first_deleted,
                "second_deleted": entry.second_deleted,
                "first_live": entry.first_live,
                "second_live": entry.second_live,
            }
            for entry in self.entries
        ]

    def as_dict(self) -> dict[bytes, KeyStatus]:
        """Return the comparison status keyed by raw key."""
        return {entry.key: entry.status for entry in self.entries}


def diff_indexes(first: Any, second: Any, *, include_unchanged: bool = True) -> IndexComparison:
    """Compare two ESE indexes key-by-key.

    The comparison walks the leaf coverage of both indexes. A key that exists in both
    images but on different pages is reported as ``MOVED``. A key that only exists in
    the first image is ``DELETED`` if the second image has readable coverage for it,
    or ``UNKNOWN`` if the covering leaf page is absent or unreadable.

    Args:
        first: The first index image. This can be an :class:`Index`, :class:`Cursor`,
            :class:`RawCursor`, :class:`Page`, :class:`IndexSnapshot`, or an iterable
            of nodes or ``(key, page)`` pairs.
        second: The second index image, accepting the same inputs as ``first``.
        include_unchanged: Whether to include keys that did not move in ``entries``.

    Returns:
        An :class:`IndexComparison` with the per-key results.
    """
    first_snapshot = snapshot(first)
    second_snapshot = snapshot(second)

    entries = []
    keys = sorted(set(first_snapshot.entries) | set(second_snapshot.entries))
    for key in keys:
        first_pages = first_snapshot.pages_for(key)
        second_pages = second_snapshot.pages_for(key)
        first_live_pages = first_snapshot.live_pages_for(key)
        second_live_pages = second_snapshot.live_pages_for(key)

        first_coverage = first_snapshot.covering(key)
        second_coverage = second_snapshot.covering(key)

        if first_live_pages and second_live_pages:
            status = KeyStatus.UNCHANGED if first_live_pages == second_live_pages else KeyStatus.MOVED
        elif first_live_pages:
            # The key is missing from the second image. Only call it deleted when the
            # second image has a tombstone or readable coverage for that key range.
            if second_snapshot.is_deleted(key) or second_snapshot.can_verify_absence(key):
                status = KeyStatus.DELETED
            else:
                status = KeyStatus.UNKNOWN
        elif second_live_pages:
            status = KeyStatus.ADDED
        else:
            # Only tombstones remain, or one side only has tombstones. A tombstone is
            # confirmation that the key is not a live record in that image.
            if first_pages:
                if second_snapshot.is_deleted(key) or second_snapshot.can_verify_absence(key):
                    status = KeyStatus.DELETED
                else:
                    status = KeyStatus.UNKNOWN
            elif second_snapshot.is_deleted(key):
                status = KeyStatus.DELETED
            else:
                status = KeyStatus.ADDED

        if status == KeyStatus.UNCHANGED and not include_unchanged:
            continue

        entries.append(
            KeyDiff(
                key=key,
                status=status,
                first_pages=first_pages,
                second_pages=second_pages,
                first_coverage=first_coverage,
                second_coverage=second_coverage,
                first_deleted=first_snapshot.is_deleted(key),
                second_deleted=second_snapshot.is_deleted(key),
                first_live=bool(first_live_pages),
                second_live=bool(second_live_pages),
            )
        )

    return IndexComparison(entries, first_snapshot, second_snapshot)


compare_indexes = diff_indexes
compare = diff_indexes
compare_cursors = diff_indexes
compare_index = diff_indexes
diff_index = diff_indexes
diff_ese_indexes = diff_indexes
IndexDiff = IndexComparison
KeyDifference = KeyDiff


def snapshot(source: Any) -> IndexSnapshot:
    """Build a :class:`IndexSnapshot` from an index, cursor, page or key iterable.

    Args:
        source: The index source to snapshot.
    """
    if isinstance(source, IndexSnapshot):
        return source

    db, root = _resolve_source(source)
    result = IndexSnapshot()

    if root is None:
        return result

    if not isinstance(root, int) and not hasattr(root, "nodes") and not hasattr(root, "is_leaf"):
        if hasattr(root, "walk"):
            return _snapshot_from_iterable(root.walk())
        if hasattr(root, "__iter__"):
            return _snapshot_from_iterable(root)

    if isinstance(root, int):
        root = _read_page(db, root, result, None, None)
        if root is None:
            return result

    if result.live_entries is None:
        result.live_entries = {}
    if result.deleted_entries is None:
        result.deleted_entries = {}

    _walk_coverage(result, db, root, None, None)
    return result


def _snapshot_from_iterable(source: Iterable[Any]) -> IndexSnapshot:
    """Build a snapshot from an iterable of nodes or ``(key, page)`` pairs."""
    if isinstance(source, dict):
        return snapshot_from_entries(source.items())

    entries = []
    for item in source:
        if isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], bytes):
            entries.append(item)
        else:
            entries.append((item.key, _node_page_num(item, getattr(getattr(item, "tag", None), "page", None))))

    return snapshot_from_entries(entries)


def snapshot_from_entries(entries: Iterable[tuple[bytes, int] | tuple[bytes, Sequence[int]]]) -> IndexSnapshot:
    """Build a snapshot from ``(key, page)`` pairs.

    Missing page numbers are grouped into coverage intervals using the observed keys.
    This helper is mostly useful for tests and for callers that already have a merged
    key/page stream.

    Args:
        entries: An iterable of ``(key, page)`` or ``(key, pages)`` pairs.
    """
    snapshot = IndexSnapshot()
    page_keys: dict[int, list[bytes]] = {}

    for key, pages in entries:
        if isinstance(pages, int):
            pages = (pages,)
        snapshot.entries[key] = tuple(sorted(set(snapshot.entries.get(key, ())) | set(pages)))
        for page in pages:
            page_keys.setdefault(page, []).append(key)

    for page, keys in page_keys.items():
        keys = sorted(set(keys))
        snapshot.coverages.append(
            PageCoverage(page=page, lower=keys[0], upper=keys[-1], keys=tuple(keys), upper_inclusive=True)
        )

    return snapshot


def page_coverage(source: Any) -> list[PageCoverage]:
    """Return the leaf page coverage of an index, cursor or page tree.

    Args:
        source: The index source to inspect.
    """
    return snapshot(source).coverages


def _resolve_source(source: Any) -> tuple[ESE | None, Any]:
    """Resolve a comparison input to a database and a root page."""
    # Avoid importing the classes at module import time to keep the import graph acyclic.
    from dissect.database.ese.cursor import Cursor, RawCursor
    from dissect.database.ese.index import Index
    from dissect.database.ese.page import Page

    if isinstance(source, RawCursor):
        return source.db, source.root

    if isinstance(source, Cursor):
        return source.db, source._primary.root

    if isinstance(source, Index):
        try:
            return source.db, source.root
        except Exception:
            root_num = source.record.get("ColtypOrPgnoFDP") if source.record is not None else None
            return source.db, root_num

    if isinstance(source, Page):
        return source.db, source

    if isinstance(source, tuple) and len(source) == 2:
        return source  # type: ignore[return-value]

    if hasattr(source, "root"):
        try:
            root = source.root
        except Exception:
            root = getattr(source, "root_page", None)
        db = getattr(source, "db", None) or getattr(root, "db", None)
        if db is None and hasattr(source, "page"):
            db = source
        return db, root

    if hasattr(source, "cursor"):
        try:
            cursor = source.cursor()
        except Exception:
            return getattr(source, "db", None), None
        return _resolve_source(cursor)

    if hasattr(source, "walk") or hasattr(source, "__iter__"):
        return None, source

    raise TypeError(f"Cannot create an index snapshot from {type(source)!r}")


def _read_page(
    db: ESE | None, num: int, snapshot: IndexSnapshot, lower: bytes | None, upper: bytes | None
) -> Page | None:
    """Read a page, recording an unreadable coverage range on failure."""
    if db is None:
        snapshot.coverages.append(PageCoverage(page=num, lower=lower, upper=upper, readable=False))
        return None

    try:
        return db.page(num)
    except Exception:
        snapshot.coverages.append(PageCoverage(page=num, lower=lower, upper=upper, readable=False))
        return None


def _walk_coverage(
    snapshot: IndexSnapshot,
    db: ESE | None,
    page: Page | Any,
    lower: bytes | None,
    upper: bytes | None,
    visited: set[int] | None = None,
) -> None:
    """Recursively walk a page tree, recording coverage and key locations."""
    if page is None:
        return

    if visited is None:
        visited = set()

    page_num = getattr(page, "num", None)
    if isinstance(page_num, int):
        if page_num in visited:
            snapshot.coverages.append(
                PageCoverage(page=page_num, lower=lower, upper=upper, readable=False)
            )
            return
        visited.add(page_num)

    if _is_true(getattr(page, "is_leaf", False)):
        keys = []
        readable = not _is_true(getattr(page, "is_empty", False))

        try:
            for node in _page_nodes(page):
                keys.append(node.key)
                page_num = _node_page_num(node, page)
                snapshot.entries[node.key] = tuple(sorted(set(snapshot.entries.get(node.key, ())) | {page_num}))
                if _node_is_deleted(node):
                    if snapshot.deleted_entries is not None:
                        snapshot.deleted_entries[node.key] = tuple(
                            sorted(set(snapshot.deleted_entries.get(node.key, ())) | {page_num})
                        )
                elif snapshot.live_entries is not None:
                    snapshot.live_entries[node.key] = tuple(
                        sorted(set(snapshot.live_entries.get(node.key, ())) | {page_num})
                    )
        except Exception:
            # A corrupt tag makes the physical page unusable as proof of absence.
            readable = False

        if _is_true(getattr(page, "is_root", False)) and not keys:
            # An empty root leaf is a valid, fully covered empty index.
            readable = True

        snapshot.coverages.append(
            PageCoverage(
                page=getattr(page, "num", None),
                lower=lower,
                upper=upper,
                readable=readable,
                keys=tuple(keys),
            )
        )
        return

    try:
        nodes = _page_nodes(page)
    except Exception:
        nodes = []

    if not nodes:
        snapshot.coverages.append(
            PageCoverage(page=getattr(page, "num", None), lower=lower, upper=upper, readable=False)
        )
        return

    for idx, node in enumerate(nodes):
        child_lower = nodes[idx - 1].key if idx else lower
        # ESE branch keys are exclusive upper bounds for the child at the same index.
        # The final branch entry only routes keys at the high end, so the child inherits
        # the parent's upper bound instead of the sentinel key.
        child_upper = node.key if idx + 1 < len(nodes) else upper

        try:
            child_num = node.child
        except Exception:
            snapshot.coverages.append(
                PageCoverage(page=getattr(page, "num", None), lower=child_lower, upper=child_upper, readable=False)
            )
            continue

        child = _read_page(db, child_num, snapshot, child_lower, child_upper)
        if child is not None:
            _walk_coverage(snapshot, db, child, child_lower, child_upper, visited)


def _node_page_num(node: Node | Any, page: Page | Any) -> int:
    """Return the logical page number for a node."""
    node_page = getattr(getattr(node, "tag", None), "page", None)
    num = getattr(node_page, "num", None)
    if isinstance(num, int):
        return num

    num = getattr(page, "num", None)
    return num if isinstance(num, int) else -1


def _page_nodes(page: Page | Any) -> list[Node | Any]:
    """Return all nodes on a page, supporting both ``nodes()`` and indexed access."""
    nodes = getattr(page, "nodes", None)
    if callable(nodes):
        return list(nodes())

    count = getattr(page, "node_count", None)
    node = getattr(page, "node", None)
    if isinstance(count, int) and callable(node):
        return [node(idx) for idx in range(max(count, 0))]

    return []


def _node_is_deleted(node: Node | Any) -> bool:
    """Return whether a node has the ESE deleted tag flag set."""
    flags = getattr(getattr(node, "tag", None), "flags", 0)
    try:
        return bool(int(flags) & 0x02)
    except (TypeError, ValueError):
        return _is_true(getattr(flags, "Deleted", False))


def _is_true(value: Any) -> bool:
    """Interpret a page or tag flag without treating arbitrary mock objects as true."""
    return value is True or (isinstance(value, int) and bool(value))
