from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.database.sqlite3.c_sqlite3 import c_sqlite3
from dissect.database.sqlite3.exception import (
    CrossGenerationSnapshotError,
    SnapshotConsistencyError,
    SnapshotManifestError,
)
from dissect.database.sqlite3.sqlite3 import PAGE_TYPES, Row, walk_tree

if TYPE_CHECKING:
    from collections.abc import Iterable

    from dissect.database.sqlite3.sqlite3 import Cell, Index, Page, SQLite3, Table


MANIFEST_KIND = "dissect.sqlite3.collection-manifest"
MANIFEST_VERSION = 1


class PageTrust(str, Enum):
    """Trust classification of a single page relative to an entry snapshot."""

    CONFIRMED = "confirmed"
    CROSS_GENERATION_UNRESOLVED = "cross_generation_unresolved"
    INDEPENDENT = "independently_trusted"

    @property
    def chinese(self) -> str:
        mapping = {
            PageTrust.CONFIRMED: "已确认",
            PageTrust.CROSS_GENERATION_UNRESOLVED: "跨代未决",
            PageTrust.INDEPENDENT: "可独立采信",
        }
        return mapping[self]


class TraversalStatus(str, Enum):
    """Confirmation verdict for a table or index traversal."""

    CONFIRMED = "confirmed"
    CROSS_GENERATION = "cross_generation"
    UNVERIFIED = "unverified"

    @property
    def chinese(self) -> str:
        mapping = {
            TraversalStatus.CONFIRMED: "已确认",
            TraversalStatus.CROSS_GENERATION: "跨代未决 - 拒绝确认",
            TraversalStatus.UNVERIFIED: "证据不足",
        }
        return mapping[self]


@dataclass(frozen=True)
class CollectionRecord:
    """A local collection record describing when a page range was copied.

    A partitioned acquisition can copy the first pages of an image before a commit and the
    later pages after the commit. Each record tags one contiguous page range with the
    generation (point-in-time snapshot) it was copied from.
    """

    generation: str
    start_page: int
    end_page: int
    record_id: str | None = None
    source: str | None = None
    note: str | None = None
    change_counter: int | None = None

    def contains(self, page_num: int) -> bool:
        return self.start_page <= page_num <= self.end_page


@dataclass
class CollectionManifest:
    """Local collection records and optional commit evidence for a stitched image."""

    records: list[CollectionRecord]
    kind: str = MANIFEST_KIND
    version: int = MANIFEST_VERSION
    database: str | None = None
    page_size: int | None = None
    commits: dict[str, int] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CollectionManifest:
        if not isinstance(data, Mapping):
            raise SnapshotManifestError("Collection manifest must be a mapping")

        raw_records = data.get("records")
        if raw_records is None:
            raw_records = data.get("segments", [])

        records: list[CollectionRecord] = []
        for index, raw in enumerate(raw_records):
            if isinstance(raw, CollectionRecord):
                records.append(raw)
                continue

            if not isinstance(raw, Mapping):
                raise SnapshotManifestError(f"Invalid collection record at index {index}: {raw!r}")

            try:
                record = CollectionRecord(
                    generation=str(raw["generation"]),
                    start_page=int(raw["start_page"]),
                    end_page=int(raw["end_page"]),
                    record_id=raw.get("record_id") or raw.get("id"),
                    source=raw.get("source") or raw.get("source_image"),
                    note=raw.get("note"),
                    change_counter=(None if raw.get("change_counter") is None else int(raw["change_counter"])),
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise SnapshotManifestError(f"Invalid collection record at index {index}: {exc}") from exc

            if record.start_page < 1 or record.end_page < record.start_page:
                raise SnapshotManifestError(
                    f"Invalid page range in collection record {index}: {record.start_page}-{record.end_page}"
                )
            records.append(record)

        commits: dict[str, int] = {}
        for raw_commit in data.get("commits", []) or []:
            if (
                isinstance(raw_commit, Mapping)
                and raw_commit.get("generation") is not None
                and raw_commit.get("change_counter") is not None
            ):
                commits[str(raw_commit["generation"])] = int(raw_commit["change_counter"])

        for record in records:
            if record.change_counter is not None:
                commits.setdefault(record.generation, record.change_counter)

        page_size = data.get("page_size")
        return cls(
            records=records,
            kind=str(data.get("kind", MANIFEST_KIND)),
            version=int(data.get("version", MANIFEST_VERSION)),
            database=data.get("database"),
            page_size=None if page_size is None else int(page_size),
            commits=commits,
        )

    @classmethod
    def from_json(cls, source: str | Path | BinaryIO) -> CollectionManifest:
        if isinstance(source, (str, Path)):
            with Path(source).open("r", encoding="utf-8") as fh:
                data = json.load(fh)
        else:
            data = json.load(source)
        return cls.from_dict(data)

    @classmethod
    def coerce(
        cls,
        manifest: CollectionManifest | Mapping[str, Any] | str | Path | BinaryIO | None,
    ) -> CollectionManifest | None:
        if manifest is None or isinstance(manifest, CollectionManifest):
            return manifest
        if isinstance(manifest, Mapping):
            return cls.from_dict(manifest)
        if isinstance(manifest, (str, Path)):
            return cls.from_json(manifest)
        if hasattr(manifest, "read"):
            return cls.from_json(manifest)
        raise SnapshotManifestError(f"Unsupported collection manifest: {manifest!r}")

    def generation_of(self, page_num: int) -> str | None:
        """Return the collection generation tagged for page_num, or None."""
        for record in self.records:
            if record.contains(page_num):
                return record.generation
        return None

    def change_counter_for(self, generation: str | None) -> int | None:
        if generation is None:
            return None
        return self.commits.get(generation)


@dataclass
class PageEvidence:
    """Classification and header evidence for one visited page."""

    page: int
    flags: int | None = None
    page_type: str | None = None
    cell_count: int | None = None
    structurally_valid: bool = True
    trust: PageTrust = PageTrust.CONFIRMED
    provenance_generation: str | None = None
    anchor_generation: str | None = None
    cross_generation_edge: bool = False
    evidence_conflict: bool = False
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "page": self.page,
            "type": self.page_type,
            "flags": self.flags,
            "cell_count": self.cell_count,
            "structurally_valid": self.structurally_valid,
            "trust": self.trust.value,
            "trust_chinese": self.trust.chinese,
            "provenance_generation": self.provenance_generation,
            "anchor_generation": self.anchor_generation,
            "cross_generation_edge": self.cross_generation_edge,
            "evidence_conflict": self.evidence_conflict,
            "reasons": self.reasons,
        }


@dataclass
class IndexEntry:
    """One leaf index entry: indexed key values plus the resolved rowid."""

    page: int
    values: list[Any]
    key_values: list[Any]
    rowid: int | None
    cell: Any = field(repr=False, default=None)


@dataclass
class TraversalReport:
    """Result of a consistency-checked table or index traversal."""

    entry: str
    kind: str
    root_page: int
    anchor_generation: str | None
    pages: dict[int, PageEvidence]
    items: list[Any]
    status: TraversalStatus
    reasons: list[str] = field(default_factory=list)
    header_change_counter: int | None = None
    header_generation: str | None = None

    @property
    def confirmed(self) -> bool:
        return self.status == TraversalStatus.CONFIRMED

    @property
    def generations(self) -> set[str]:
        return {
            evidence.provenance_generation
            for evidence in self.pages.values()
            if evidence.provenance_generation is not None
        }

    def pages_with_trust(self, trust: PageTrust) -> list[PageEvidence]:
        return [evidence for evidence in self.pages.values() if evidence.trust == trust]

    @property
    def confirmed_pages(self) -> list[PageEvidence]:
        return self.pages_with_trust(PageTrust.CONFIRMED)

    @property
    def unresolved_pages(self) -> list[PageEvidence]:
        return self.pages_with_trust(PageTrust.CROSS_GENERATION_UNRESOLVED)

    @property
    def independent_pages(self) -> list[PageEvidence]:
        return self.pages_with_trust(PageTrust.INDEPENDENT)

    def require_confirmed(self) -> None:
        """Raise unless the traversal can be issued a confirmed snapshot verdict."""
        if self.confirmed:
            return

        if self.status == TraversalStatus.CROSS_GENERATION:
            raise CrossGenerationSnapshotError(
                f"Entry {self.entry!r} traverses a cross-generation image "
                f"(anchor={self.anchor_generation!r}, generations={sorted(self.generations)}); "
                "refusing to issue a confirmed verdict for the stitched result",
                report=self,
            )

        raise SnapshotConsistencyError(
            f"Entry {self.entry!r} cannot be confirmed from the available page evidence: {'; '.join(self.reasons)}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry": self.entry,
            "kind": self.kind,
            "root_page": self.root_page,
            "anchor_generation": self.anchor_generation,
            "status": self.status.value,
            "status_chinese": self.status.chinese,
            "confirmed": self.confirmed,
            "header_change_counter": self.header_change_counter,
            "header_generation": self.header_generation,
            "generations": sorted(self.generations),
            "reasons": self.reasons,
            "pages": {str(page): evidence.to_dict() for page, evidence in sorted(self.pages.items())},
        }


@dataclass
class ImageAnalysis:
    """Whole-image page classification across every page in the database."""

    pages: dict[int, PageEvidence]
    status: TraversalStatus
    anchor_generation: str | None
    reasons: list[str] = field(default_factory=list)
    header_change_counter: int | None = None
    header_generation: str | None = None


class SnapshotInspector:
    """Optional snapshot consistency determination on top of the SQLite page/cursor layer.

    The inspector combines two kinds of evidence:

    1. Local collection records (a CollectionManifest) that tag page ranges with the collection
       generation, for example pages copied before versus after a committing write.
    2. Page-header evidence parsed by the existing Page layer: B-tree page type, cell counts and
       pointer bounds, record readability, interior-to-child pointer edges, and the database
       header change counter.

    Pages are classified as:

    - CONFIRMED (已确认): collection generation and page evidence agree with the entry anchor.
    - CROSS_GENERATION_UNRESOLVED (跨代未决): an intermediate page stitches pointers across
      generations, or page evidence is contradictory or invalid; the page cannot be assigned to
      one snapshot.
    - INDEPENDENT (可独立采信): a structurally valid page from another generation; its own cells
      can be read, but it cannot back a confirmed result for the anchor entry.

    Both the main table traversal and index access go through walk_tree, so the interior
    (intermediate) index and table pages used by the trees are retained and classified. A
    traversal spanning generations is never issued a confirmed verdict; unrelated tables whose
    pages stay in one generation still read normally.
    """

    def __init__(
        self,
        sqlite: SQLite3,
        manifest: CollectionManifest | Mapping[str, Any] | str | Path | BinaryIO | None = None,
    ):
        self.sqlite = sqlite
        self.manifest = CollectionManifest.coerce(manifest)

    def header_evidence(self) -> tuple[int | None, str | None, list[str]]:
        """Return the header change counter, matched generation and notes."""
        header = self.sqlite.header
        change_counter = header.change_counter
        notes: list[str] = []
        header_generation: str | None = None

        if self.manifest is not None:
            for generation, counter in self.manifest.commits.items():
                if counter == change_counter:
                    header_generation = generation
                    break

        if change_counter != header.version_valid_for_number:
            notes.append(
                f"database header change_counter={change_counter} does not match "
                f"version-valid-for={header.version_valid_for_number}; page 1 header evidence is "
                "not self-consistent"
            )

        return change_counter, header_generation, notes

    def analyze_image(self) -> ImageAnalysis:
        """Classify every page of the image using the global B-tree pointer graph."""
        change_counter, header_generation, header_notes = self.header_evidence()
        anchor = self.manifest.generation_of(1) if self.manifest is not None else header_generation

        evidences, reasons, status = self._classify_pages(range(1, self.sqlite.page_count + 1), anchor)
        reasons = [*header_notes, *reasons]

        return ImageAnalysis(
            pages=evidences,
            status=status,
            anchor_generation=anchor,
            reasons=reasons,
            header_change_counter=change_counter,
            header_generation=header_generation,
        )

    def traverse_table(self, table: Table) -> TraversalReport:
        """Traverse a table B-tree rooted at table.page with consistency classification."""
        return self._traverse(entry=f"table:{table.name}", kind="table", root_page=table.page, table=table)

    def traverse_index(self, index: Index) -> TraversalReport:
        """Traverse an index B-tree, retaining and classifying its interior pages."""
        return self._traverse(entry=f"index:{index.name}", kind="index", root_page=index.page)

    def read_table(self, table: Table, *, strict: bool = True) -> list[Row]:
        """Return table rows, raising CrossGenerationSnapshotError when strict."""
        report = self.traverse_table(table)
        if strict:
            report.require_confirmed()
        return report.items  # type: ignore[return-value]

    def read_index(self, index: Index, *, strict: bool = True) -> list[IndexEntry]:
        """Return index entries, raising CrossGenerationSnapshotError when strict."""
        report = self.traverse_index(index)
        if strict:
            report.require_confirmed()
        return report.items

    def _traverse(
        self,
        *,
        entry: str,
        kind: str,
        root_page: int,
        table: Table | None = None,
    ) -> TraversalReport:
        change_counter, header_generation, header_notes = self.header_evidence()
        anchor = self.manifest.generation_of(root_page) if self.manifest is not None else None
        if anchor is None and header_generation is not None:
            anchor = header_generation

        visited: dict[int, Page] = {}

        def on_page(page: Page) -> None:
            visited[page.num] = page

        cells = list(walk_tree(self.sqlite, self.sqlite.page(root_page), on_page=on_page))

        evidences, classification_reasons, status = self._classify_pages(
            visited.keys(),
            anchor,
            known_pages=visited,
        )

        if kind == "table" and table is not None:
            items: list[Any] = [Row(table, cell) for cell in cells]
        else:
            items = [self._index_entry(cell) for cell in cells]

        reasons = [*header_notes, *classification_reasons]

        return TraversalReport(
            entry=entry,
            kind=kind,
            root_page=root_page,
            anchor_generation=anchor,
            pages=evidences,
            items=items,
            status=status,
            reasons=reasons,
            header_change_counter=change_counter,
            header_generation=header_generation,
        )

    @staticmethod
    def _index_entry(cell: Cell) -> IndexEntry:
        values = list(cell.values)
        key_values = values
        rowid: int | None = None
        if values and isinstance(values[-1], int) and not isinstance(values[-1], bool):
            # Index leaf records store the indexed key columns followed by the rowid of the
            # rowid-table row they point at.
            rowid = values[-1]
            key_values = values[:-1]
        return IndexEntry(page=cell.page.num, values=values, key_values=key_values, rowid=rowid, cell=cell)

    def _classify_pages(
        self,
        page_numbers: Iterable[int],
        anchor: str | None,
        *,
        known_pages: Mapping[int, Page] | None = None,
    ) -> tuple[dict[int, PageEvidence], list[str], TraversalStatus]:
        pages: dict[int, Page] = {}
        evidences: dict[int, PageEvidence] = {}
        parse_failures: list[int] = []

        for page_num in page_numbers:
            if known_pages is not None and page_num in known_pages:
                page = known_pages[page_num]
            else:
                try:
                    page = self.sqlite.page(page_num)
                except Exception as exc:
                    parse_failures.append(page_num)
                    evidences[page_num] = PageEvidence(
                        page=page_num,
                        structurally_valid=False,
                        trust=PageTrust.CROSS_GENERATION_UNRESOLVED,
                        provenance_generation=self._generation(page_num),
                        anchor_generation=anchor,
                        reasons=[f"page could not be read from the image: {exc}"],
                    )
                    continue
            pages[page_num] = page

        edges: list[tuple[int, int]] = []
        for page_num, page in pages.items():
            if page.header.flags in (
                c_sqlite3.PAGE_TYPE_INTERIOR_TABLE,
                c_sqlite3.PAGE_TYPE_INTERIOR_INDEX,
            ):
                edges.extend((page_num, cell.left_page) for cell in page.cells())
                edges.append((page_num, page.right_page))

        cross_edges: list[tuple[int, int, str, str]] = []
        cross_endpoints: set[int] = set()
        for parent, child in edges:
            parent_generation = self._generation(parent)
            child_generation = self._generation(child)
            if parent_generation is not None and child_generation is not None and parent_generation != child_generation:
                cross_edges.append((parent, child, parent_generation, child_generation))
                cross_endpoints.add(parent)
                cross_endpoints.add(child)

        reasons: list[str] = []
        for parent, child, parent_gen, child_gen in cross_edges:
            reasons.append(
                f"pointer edge page {parent} -> page {child} crosses collection generations "
                f"{parent_gen!r} -> {child_gen!r}"
            )

        generations = {generation for page_num in pages if (generation := self._generation(page_num)) is not None}

        for page_num, page in pages.items():
            issues = self._page_header_issues(page)
            evidence = PageEvidence(
                page=page_num,
                flags=page.header.flags,
                page_type=PAGE_TYPES.get(page.header.flags, f"unknown(0x{page.header.flags:02x})"),
                cell_count=page.header.cell_count,
                structurally_valid=not issues,
                provenance_generation=self._generation(page_num),
                anchor_generation=anchor,
                cross_generation_edge=page_num in cross_endpoints,
                reasons=issues,
            )

            has_cross_outgoing = any(parent == page_num for parent, _, _, _ in cross_edges)

            if issues:
                evidence.trust = PageTrust.CROSS_GENERATION_UNRESOLVED
                evidence.evidence_conflict = True
                evidence.reasons.append(
                    "page-header evidence is invalid or its cells cannot be read; the page "
                    "cannot be assigned to a snapshot generation"
                )
            elif has_cross_outgoing:
                evidence.trust = PageTrust.CROSS_GENERATION_UNRESOLVED
                evidence.evidence_conflict = True
                evidence.reasons.append(
                    "intermediate (interior) page keeps pointers to pages copied from another "
                    "collection generation; this page stitches two snapshots and its traversal "
                    "cannot be confirmed"
                )
            elif (
                anchor is not None
                and evidence.provenance_generation is not None
                and (evidence.provenance_generation != anchor)
            ):
                evidence.trust = PageTrust.INDEPENDENT
                evidence.reasons.append(
                    f"page is a structurally valid page from generation "
                    f"{evidence.provenance_generation!r}, while the entry root belongs to "
                    f"{anchor!r}; its own records are independently readable, but it is not part "
                    "of the anchor snapshot"
                )
            else:
                evidence.trust = PageTrust.CONFIRMED
                if self.manifest is not None and evidence.provenance_generation is not None:
                    evidence.reasons.append(
                        f"collection record tags this page as {evidence.provenance_generation!r} "
                        "and the page-header/pointer evidence is valid and consistent"
                    )
                else:
                    evidence.reasons.append(
                        "no collection record separates this page; page-header and B-tree "
                        "pointer evidence is internally consistent"
                    )

            evidences[page_num] = evidence

        for page_num in parse_failures:
            evidences.setdefault(
                page_num,
                PageEvidence(
                    page=page_num,
                    structurally_valid=False,
                    trust=PageTrust.CROSS_GENERATION_UNRESOLVED,
                    provenance_generation=self._generation(page_num),
                    anchor_generation=anchor,
                    reasons=["page could not be read from the image"],
                ),
            )

        has_unresolved = any(evidence.trust == PageTrust.CROSS_GENERATION_UNRESOLVED for evidence in evidences.values())
        has_invalid = any(not evidence.structurally_valid for evidence in evidences.values())
        mixed_generations = len(generations) > 1

        if mixed_generations or has_unresolved:
            status = TraversalStatus.CROSS_GENERATION
            if mixed_generations:
                reasons.insert(0, f"traversal/image spans multiple collection generations: {sorted(generations)}")
        elif has_invalid:
            status = TraversalStatus.UNVERIFIED
            reasons.append("one or more pages failed structural validation")
        else:
            status = TraversalStatus.CONFIRMED
            if anchor is not None:
                reasons.append(f"all visited pages are consistent with anchor generation {anchor!r}")

        return evidences, reasons, status

    def _generation(self, page_num: int) -> str | None:
        if self.manifest is None:
            return None
        return self.manifest.generation_of(page_num)

    def _page_header_issues(self, page: Page) -> list[str]:
        issues: list[str] = []
        page_size = self.sqlite.page_size
        flags = page.header.flags

        if flags not in PAGE_TYPES:
            issues.append(f"unknown B-tree page type flags 0x{flags:02x}")
            return issues

        header_size = len(c_sqlite3.page_header)
        if flags in (
            c_sqlite3.PAGE_TYPE_INTERIOR_TABLE,
            c_sqlite3.PAGE_TYPE_INTERIOR_INDEX,
        ):
            header_size += 4

        pointer_array_end = header_size + page.header.cell_count * 2
        if pointer_array_end > len(page.data):
            issues.append(
                f"cell pointer array ends at offset {pointer_array_end} beyond page data length {len(page.data)}"
            )

        for cell_index, pointer in enumerate(page.cell_pointers):
            if pointer == 0 or pointer > page_size:
                issues.append(f"cell pointer {cell_index} offset {pointer} is outside the {page_size}-byte page")

        if flags in (c_sqlite3.PAGE_TYPE_LEAF_TABLE, c_sqlite3.PAGE_TYPE_LEAF_INDEX):
            for cell in page.cells():
                error = self._cell_read_error(cell)
                if error is not None:
                    issues.append(error)
                    break

        return issues

    @staticmethod
    def _cell_read_error(cell: Cell) -> str | None:
        try:
            _ = cell.values
        except Exception as exc:
            return f"cell at offset {cell.offset} has an unreadable record: {exc}"
        return None
