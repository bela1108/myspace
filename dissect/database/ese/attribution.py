"""Read-only forensic attribution for ESE pages and catalog records.

A single ESE forensic image can contain both the live catalog tree and readable
pages left behind by older generations of the same table (recycled records).
Similar entries in the two generations may reuse the same business identifiers
(for example security event numbers), so identifier overlap alone must never be
used to merge or trust a recovered record.

This module performs a read-only attribution pass along the repository ESE page
and catalog interfaces. Every record-like node is combined with:

* its page location (logical page, tag number and intra-page offset);
* its catalog identity (table name and ObjidTable/root page), derived either
  from a catalog B-tree reachability walk or from the page header objidFDP;
* its known allocation state (page flags plus catalog reachability).

Records that belong to the proven, currently allocated catalog tree are
returned as AttributedEvent in the table existing traversal order. All other
record-like data (orphan/old-generation leaf pages, pages carrying the Empty
flag and deleted tags) is preserved as a separate, explicitly untrusted
RecycledReference with its original location. A damaged page only contributes a
PageFault; independent active pages are still processed. Re-running attribute
after page flags have changed (for example on a re-opened reviewed image)
reclassifies the pages while every stored location stays re-checkable through
PageLocation.read_page.
"""

from __future__ import annotations

import enum
import io
import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from dissect.database.ese.c_ese import PAGE_FLAG, TAG_FLAG
from dissect.database.ese.record import Record

if TYPE_CHECKING:
    from dissect.database.ese.ese import ESE
    from dissect.database.ese.page import Tag
    from dissect.database.ese.table import Table


CATALOG_ROOT_PAGE = 4
DEFAULT_EVENT_COLUMN = "EventId"


class AllocationState(str, enum.Enum):
    """The allocation state inferred for a page from flags and catalog routing."""

    ALLOCATED = "allocated"
    """Reachable from a catalog table root and carrying a live tree flag."""

    CATALOG = "catalog"
    """The special catalog tree itself."""

    STALE_GENERATION = "stale_generation"
    """Readable tree page whose objidFDP matches a catalog table but is no longer routed to by its root."""

    ORPHAN_TREE = "orphan_tree"
    """A readable tree page with no resolvable catalog identity."""

    DEALLOCATED = "deallocated"
    """The page carries the Empty flag (or is otherwise marked free)."""

    UNREADABLE = "unreadable"
    """The page or its tag directory could not be parsed."""

    UNKNOWN = "unknown"
    """No usable tree/allocation signal was available."""


class EvidenceTier(str, enum.Enum):
    """Trust tier of an attributed finding."""

    PROVEN = "proven"
    """A live record reached through the current catalog tree."""

    REFERENCE = "reference"
    """A recycled/orphan occurrence kept as an untrusted separate reference."""

    FAULT = "fault"
    """A page or node that could not be traversed."""


@dataclass(frozen=True)
class PageLocation:
    """Coordinates of a node inside an ESE image.

    Args:
        page: The logical ESE page number (Page.num).
        tag: The tag number within the page (Tag.num).
        tag_entry_offset: Byte offset of the 4-byte TAG entry in the page buffer.
        data_offset: Offset of the node data relative to the page data area.
        data_size: Size of the node/tag data in bytes.
        page_size: Database page size in bytes.
    """

    page: int
    tag: int | None = None
    tag_entry_offset: int | None = None
    data_offset: int | None = None
    data_size: int | None = None
    page_size: int | None = None

    @property
    def logical_page(self) -> int:
        """Alias for page (the logical page number)."""
        return self.page

    @property
    def physical_page(self) -> int:
        """The 1-based physical page argument accepted by ESE.read_page."""
        return self.page + 2

    @property
    def file_offset(self) -> int | None:
        """Byte offset of the page start in the image file, if page size is known."""
        if not self.page_size:
            return None
        return (self.page + 1) * self.page_size

    def read_page(self, db: ESE) -> bytes:
        """Re-read the raw page bytes from db at this location."""
        return db.read_page(self.physical_page)

    def read_tag_entry(self, db: ESE) -> bytes:
        """Re-read the 4-byte tag directory entry for this node."""
        page_buf = self.read_page(db)
        if self.tag is None:
            return b""
        start = len(page_buf) - (self.tag + 1) * 4
        return page_buf[start : start + 4]

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation of this location."""
        return {
            "logical_page": self.page,
            "physical_page": self.physical_page,
            "file_offset": self.file_offset,
            "tag": self.tag,
            "tag_entry_offset": self.tag_entry_offset,
            "data_offset": self.data_offset,
            "data_size": self.data_size,
            "page_size": self.page_size,
        }


@dataclass(frozen=True)
class CatalogIdentity:
    """The catalog identity attributed to a page or record.

    Args:
        table: Catalog table name, or None when the identity could not be resolved.
        objid: The catalog ObjidTable value (the page header objidFDP).
        root_page: The table catalog-defined root page.
        matched_by: How the identity was established (catalog_tree, objid_fdp,
            catalog_root or none).
    """

    table: str | None
    objid: int | None = None
    root_page: int | None = None
    matched_by: str = "none"

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation of this identity."""
        return {
            "table": self.table,
            "objid": self.objid,
            "root_page": self.root_page,
            "matched_by": self.matched_by,
        }


@dataclass
class AttributedEvent:
    """A proven event from the currently allocated catalog tree.

    The order field follows the table existing leaf-node traversal order and is
    never reordered by event identifier.
    """

    order: int
    event_id: Any
    values: dict[str, Any]
    location: PageLocation
    identity: CatalogIdentity
    allocation: AllocationState = AllocationState.ALLOCATED
    tag_flags: int = 0
    trusted: bool = True
    status: str = "active"
    tier: EvidenceTier = EvidenceTier.PROVEN
    record: Record | None = field(default=None, repr=False)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation of the proven event."""
        return {
            "order": self.order,
            "event_id": self.event_id,
            "values": _json_safe(self.values),
            "location": self.location.as_dict(),
            "identity": self.identity.as_dict(),
            "allocation": self.allocation.value,
            "tag_flags": self.tag_flags,
            "trusted": self.trusted,
            "status": self.status,
            "tier": self.tier.value,
        }


@dataclass
class RecycledReference:
    """A separate, untrusted reference to a recycled or orphaned record.

    The reference is intentionally not merged into AttributionReport.active even
    when its business identifier overlaps a proven event. The original location
    remains available for independent re-verification.
    """

    reference_id: str
    event_id: Any
    values: dict[str, Any] | None
    location: PageLocation
    identity: CatalogIdentity
    allocation: AllocationState
    reason: str
    tag_flags: int = 0
    trusted: bool = False
    adopted: bool = False
    separate: bool = True
    overlaps_active: bool = False
    shared_event_ids: tuple[Any, ...] = ()
    raw_key: bytes | None = None
    record: Record | None = field(default=None, repr=False)

    def read_page(self, db: ESE) -> bytes:
        """Re-read the page that originally contained this reference."""
        return self.location.read_page(db)

    def verify_location(self, db: ESE) -> bool:
        """Return whether the original page location is still readable as a full page."""
        try:
            page_buf = self.location.read_page(db)
        except (IndexError, OSError, ValueError):
            return False
        return self.location.page_size is None or len(page_buf) == self.location.page_size

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation of the recycled reference."""
        return {
            "reference_id": self.reference_id,
            "event_id": self.event_id,
            "values": _json_safe(self.values),
            "location": self.location.as_dict(),
            "identity": self.identity.as_dict(),
            "allocation": self.allocation.value,
            "reason": self.reason,
            "tag_flags": self.tag_flags,
            "trusted": self.trusted,
            "adopted": self.adopted,
            "separate": self.separate,
            "overlaps_active": self.overlaps_active,
            "shared_event_ids": list(self.shared_event_ids),
            "raw_key": self.raw_key.hex() if self.raw_key is not None else None,
        }


@dataclass
class PageAttribution:
    """The attribution result for one logical page."""

    page: int
    flags: int
    flags_name: str
    objid_fdp: int | None
    allocation: AllocationState
    identity: CatalogIdentity | None
    reachable_from: tuple[str, ...]
    readable: bool = True
    node_count: int | None = None
    event_count: int = 0
    reference_count: int = 0
    fault: str | None = None

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation of the page attribution."""
        return {
            "page": self.page,
            "flags": self.flags,
            "flags_name": self.flags_name,
            "objid_fdp": self.objid_fdp,
            "allocation": self.allocation.value,
            "identity": self.identity.as_dict() if self.identity is not None else None,
            "reachable_from": list(self.reachable_from),
            "readable": self.readable,
            "node_count": self.node_count,
            "event_count": self.event_count,
            "reference_count": self.reference_count,
            "fault": self.fault,
        }


@dataclass(frozen=True)
class PageFault:
    """An isolated traversal/parse fault for a page or node."""

    page: int | None
    phase: str
    error_type: str
    message: str
    location: PageLocation | None = None

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation of the fault."""
        return {
            "page": self.page,
            "phase": self.phase,
            "error_type": self.error_type,
            "message": self.message,
            "location": self.location.as_dict() if self.location is not None else None,
        }


@dataclass
class AttributionReport:
    """The result of a read-only ESE attribution pass.

    active contains the proven events in existing traversal order; references
    contains the separate untrusted recycled references. The two collections are
    never merged by business identifier.
    """

    event_column: str | None
    active: list[AttributedEvent]
    references: list[RecycledReference]
    pages: list[PageAttribution]
    faults: list[PageFault]
    db: ESE | None = field(default=None, repr=False)
    table_filter: str | None = None

    @property
    def events(self) -> list[AttributedEvent]:
        """Alias for active (the active report)."""
        return self.active

    @property
    def active_events(self) -> list[AttributedEvent]:
        """Alias for active."""
        return self.active

    @property
    def proven_events(self) -> list[AttributedEvent]:
        """Alias for active."""
        return self.active

    @property
    def recycled(self) -> list[RecycledReference]:
        """Alias for references."""
        return self.references

    @property
    def recycled_references(self) -> list[RecycledReference]:
        """Alias for references."""
        return self.references

    @property
    def untrusted_references(self) -> list[RecycledReference]:
        """Alias for references."""
        return self.references

    @property
    def candidates(self) -> list[RecycledReference]:
        """Alias for references."""
        return self.references

    @property
    def active_event_ids(self) -> list[Any]:
        """Return proven event identifiers in report order."""
        return [event.event_id for event in self.active]

    @property
    def reference_event_ids(self) -> list[Any]:
        """Return recycled reference event identifiers in location order."""
        return [reference.event_id for reference in self.references]

    @property
    def overlapping_event_ids(self) -> list[Any]:
        """Identifiers occurring as both proven events and recycled references, in active order."""
        reference_ids = set(self.reference_event_ids)
        seen: set[Any] = set()
        result: list[Any] = []
        for event_id in self.active_event_ids:
            if event_id in reference_ids and event_id not in seen:
                seen.add(event_id)
                result.append(event_id)
        return result

    @property
    def has_faults(self) -> bool:
        """Return whether any isolated page/node fault was recorded."""
        return bool(self.faults)

    def by_event_id(self, event_id: Any) -> tuple[list[AttributedEvent], list[RecycledReference]]:
        """Return (proven events, recycled references) sharing event_id.

        The two lists stay separate so overlapping identifiers can be attributed
        by location and identity instead of being collapsed.
        """
        active_matches = [event for event in self.active if event.event_id == event_id]
        reference_matches = [reference for reference in self.references if reference.event_id == event_id]
        return active_matches, reference_matches

    def page_attribution(self, page: int) -> PageAttribution | None:
        """Return the attribution record for logical page, if scanned."""
        for attribution in self.pages:
            if attribution.page == page:
                return attribution
        return None

    def locate(self, reference: RecycledReference | PageLocation) -> PageLocation:
        """Return the PageLocation of a reference or location object."""
        if isinstance(reference, RecycledReference):
            return reference.location
        return reference

    def as_dict(self) -> dict[str, Any]:
        """Return the full report as JSON-friendly data."""
        return {
            "event_column": self.event_column,
            "table_filter": self.table_filter,
            "active": [event.as_dict() for event in self.active],
            "references": [reference.as_dict() for reference in self.references],
            "pages": [page.as_dict() for page in self.pages],
            "faults": [fault.as_dict() for fault in self.faults],
            "overlapping_event_ids": _json_safe(self.overlapping_event_ids),
            "counts": {
                "active": len(self.active),
                "references": len(self.references),
                "pages": len(self.pages),
                "faults": len(self.faults),
            },
        }

    def to_json(self, indent: int | None = 2) -> str:
        """Serialize the report to JSON."""
        return json.dumps(self.as_dict(), indent=indent, ensure_ascii=False, default=_json_default)

    def render_text(self) -> str:
        """Render a compact human-readable attribution summary."""
        return render_report(self)


def attribute(
    db: ESE,
    table: str | Table | None = None,
    event_column: str | None = DEFAULT_EVENT_COLUMN,
) -> AttributionReport:
    """Run a read-only forensic attribution pass on db.

    Args:
        db: An opened ESE database.
        table: Optional table name or Table to use for the proven active report.
            When omitted, every catalog table is traversed in catalog order. All
            pages are still scanned for recycled references regardless of filter.
        event_column: Name of the business event identifier column (for example
            EventId). When absent on a table, common names are tried and the
            identifier is left as None rather than failing.

    Returns:
        An AttributionReport with separate proven events, untrusted recycled
        references, per-page allocation state and isolated faults.
    """
    return Attributor(db, table=table, event_column=event_column).scan()


attribute_events = attribute
forensic_attribute = attribute
scan_attribution = attribute
attribution_report = attribute
attribute_ese = attribute


class Attributor:
    """Stateful attribution scanner; prefer attribute for one-shot use."""

    def __init__(
        self,
        db: ESE,
        table: str | Table | None = None,
        event_column: str | None = DEFAULT_EVENT_COLUMN,
    ):
        self.db = db
        self.table_filter = table
        self.event_column = event_column
        self.faults: list[PageFault] = []
        self.page_attributions: list[PageAttribution] = []
        self.active: list[AttributedEvent] = []
        self.references: list[RecycledReference] = []
        self._consumed_tags: set[tuple[int, int]] = set()
        self._tables_by_name: dict[str, Table] = {}
        self._tables_by_objid: dict[int, Table] = {}
        self._catalog_root = CATALOG_ROOT_PAGE

    def scan(self) -> AttributionReport:
        """Execute the attribution pass and return an AttributionReport."""
        catalog = getattr(self.db, "catalog", None)
        tables: list[Table] = list(getattr(catalog, "tables", []) or [])
        self._tables_by_name = {table.name: table for table in tables if getattr(table, "name", None)}
        for table in tables:
            objid = catalog_objid(table)
            if objid is not None:
                self._tables_by_objid.setdefault(objid, table)

        self._catalog_root = getattr(catalog, "root_page", None) or CATALOG_ROOT_PAGE
        targets = self._resolve_targets(tables)

        reachable: dict[int, list[str]] = {}
        for page_num in collect_tree_pages(self.db, self._catalog_root, self.faults):
            reachable.setdefault(page_num, []).append("$catalog")

        for table in tables:
            for page_num in collect_tree_pages(self.db, table.root_page, self.faults):
                reachable.setdefault(page_num, []).append(table.name)
            for index in getattr(table, "indexes", []) or []:
                index_root = None
                index_record = getattr(index, "record", None)
                if index_record is not None:
                    try:
                        index_root = index_record.get("ColtypOrPgnoFDP")
                    except Exception:
                        index_root = None
                if isinstance(index_root, int) and index_root > 0:
                    for page_num in collect_tree_pages(self.db, index_root, self.faults):
                        reachable.setdefault(page_num, []).append(table.name)

        for table in targets:
            self._scan_active_table(table)

        self._scan_all_pages(reachable)
        self._finalize_overlaps()

        if isinstance(self.table_filter, str):
            table_filter = self.table_filter
        else:
            table_filter = getattr(self.table_filter, "name", None)
        return AttributionReport(
            event_column=self.event_column,
            active=self.active,
            references=self.references,
            pages=self.page_attributions,
            faults=self.faults,
            db=self.db,
            table_filter=table_filter,
        )

    def _resolve_targets(self, tables: list[Table]) -> list[Table]:
        if self.table_filter is None:
            return list(tables)
        if not isinstance(self.table_filter, str):
            return [self.table_filter]
        name = self.table_filter
        if name in self._tables_by_name:
            return [self._tables_by_name[name]]
        for table in tables:
            if table.name == name:
                return [table]
        raise KeyError(f"No table with name: {name}")

    def _scan_active_table(self, table: Table) -> None:
        identity = CatalogIdentity(table.name, catalog_objid(table), table.root_page, "catalog_tree")
        try:
            nodes = list(table.root.iter_leaf_nodes())
        except Exception as exc:
            self.faults.append(PageFault(table.root_page, "table_traversal", type(exc).__name__, str(exc)))
            return

        for node in nodes:
            self._scan_active_node_safe(table, node, identity)

    def _scan_active_node_safe(self, table: Table, node: Any, identity: CatalogIdentity) -> None:
        """Attribute one active node, isolating any failure to that node."""
        try:
            self._scan_active_node(table, node, identity)
        except Exception as exc:
            tag = getattr(node, "tag", None)
            location = location_from_tag(tag, getattr(self.db, "page_size", None))
            self.faults.append(
                PageFault(
                    location.page if location is not None else None,
                    "active_node",
                    type(exc).__name__,
                    str(exc),
                    location,
                )
            )

    def _scan_active_node(self, table: Table, node: Any, identity: CatalogIdentity) -> None:
        """Attribute one node from the table catalog traversal as a proven event."""
        tag = getattr(node, "tag", None)
        location = location_from_tag(tag, getattr(self.db, "page_size", None)) or PageLocation(
            page=getattr(getattr(tag, "page", None), "num", -1)
        )
        tag_number = location.tag
        if tag_number is not None:
            self._consumed_tags.add((location.page, tag_number))

        tag_flags = int(getattr(tag, "flags", 0) or 0)
        if tag_flags & int(TAG_FLAG.Deleted):
            self.references.append(
                self._make_reference(
                    reference_id=f"ref-p{location.page}-t{tag_number}",
                    node=node,
                    table=table,
                    location=location,
                    identity=identity,
                    allocation=AllocationState.ALLOCATED,
                    reason="deleted_tag_tombstone",
                    tag_flags=tag_flags,
                )
            )
            return

        record = Record(table, node)
        values = record_values(record)
        event_id = extract_event_id(values, self.event_column, table)
        self.active.append(
            AttributedEvent(
                order=len(self.active),
                event_id=event_id,
                values=values,
                location=location,
                identity=identity,
                allocation=AllocationState.ALLOCATED,
                tag_flags=tag_flags,
                record=record,
            )
        )

    def _scan_all_pages(self, reachable: dict[int, list[str]]) -> None:
        page_size = int(getattr(self.db, "page_size", 4096) or 4096)
        file_size = None
        fh = getattr(self.db, "fh", None)
        if fh is not None:
            try:
                file_size = fh.seek(0, io.SEEK_END)
            except OSError:
                file_size = None

        page_numbers = range(1, file_size // page_size - 1) if file_size else range(1, 1 << 20)

        for page_num in page_numbers:
            self._scan_page(page_num, reachable, page_size)

    def _scan_page(self, page_num: int, reachable: dict[int, list[str]], page_size: int) -> None:
        try:
            page = self.db.page(page_num)
        except Exception as exc:
            self.faults.append(PageFault(page_num, "page_load", type(exc).__name__, str(exc)))
            self.page_attributions.append(
                PageAttribution(
                    page=page_num,
                    flags=0,
                    flags_name="",
                    objid_fdp=None,
                    allocation=AllocationState.UNREADABLE,
                    identity=None,
                    reachable_from=(),
                    readable=False,
                    fault=f"{type(exc).__name__}: {exc}",
                )
            )
            return

        flags_int = int(page.flags)
        objid_fdp = int(page.header.objidFDP) if getattr(page, "header", None) is not None else None
        reachable_from = tuple(reachable.get(page_num, ()))
        is_catalog_page = "$catalog" in reachable_from or page_num == self._catalog_root
        identity = self._identity_for(page_num, objid_fdp, reachable_from)
        allocation = self._allocation_for(page, flags_int, page_num, reachable_from, is_catalog_page, objid_fdp)

        attribution = PageAttribution(
            page=page_num,
            flags=flags_int,
            flags_name=flag_names(flags_int, PAGE_FLAG),
            objid_fdp=objid_fdp,
            allocation=allocation,
            identity=identity,
            reachable_from=reachable_from,
            node_count=getattr(page, "node_count", None),
        )
        self.page_attributions.append(attribution)

        try:
            nodes = list(page.nodes())
        except Exception as exc:
            attribution.readable = False
            attribution.fault = f"{type(exc).__name__}: {exc}"
            self.faults.append(
                PageFault(
                    page_num,
                    "page_nodes",
                    type(exc).__name__,
                    str(exc),
                    PageLocation(page=page_num, page_size=page_size),
                )
            )
            return

        for node in nodes:
            self._scan_node_safe(page_num, node, identity, allocation, is_catalog_page, attribution, page_size)

    def _scan_node_safe(
        self,
        page_num: int,
        node: Any,
        identity: CatalogIdentity,
        allocation: AllocationState,
        is_catalog_page: bool,
        attribution: PageAttribution,
        page_size: int,
    ) -> None:
        """Process one node, isolating any failure to that single node."""
        try:
            self._scan_node(page_num, node, identity, allocation, is_catalog_page, attribution)
        except Exception as exc:
            tag = getattr(node, "tag", None)
            location = location_from_tag(tag, page_size)
            self.faults.append(PageFault(page_num, "node_process", type(exc).__name__, str(exc), location))

    def _scan_node(
        self,
        page_num: int,
        node: Any,
        identity: CatalogIdentity,
        allocation: AllocationState,
        is_catalog_page: bool,
        attribution: PageAttribution,
    ) -> None:
        tag: Tag | None = getattr(node, "tag", None)
        location = location_from_tag(tag, getattr(self.db, "page_size", None)) or PageLocation(page=page_num)
        tag_number = location.tag
        if tag_number is not None and (page_num, tag_number) in self._consumed_tags:
            attribution.event_count += 1
            return

        if is_catalog_page or allocation == AllocationState.ALLOCATED:
            attribution.event_count += 1
            return

        tag_flags = int(getattr(tag, "flags", 0) or 0)
        table = self._table_for_identity(identity)
        values: dict[str, Any] | None = None
        event_id: Any = None
        record: Record | None = None
        if table is not None:
            try:
                record = Record(table, node)
                values = record_values(record)
                event_id = extract_event_id(values, self.event_column, table)
            except Exception as exc:
                self.faults.append(
                    PageFault(page_num, "reference_record_parse", type(exc).__name__, str(exc), location)
                )

        raw_key = getattr(node, "key", None)
        reference = RecycledReference(
            reference_id=f"ref-p{page_num}-t{tag_number}",
            event_id=event_id,
            values=values,
            location=location,
            identity=identity,
            allocation=allocation,
            reason=reference_reason(allocation, tag_flags),
            tag_flags=tag_flags,
            raw_key=bytes(raw_key) if isinstance(raw_key, (bytes, bytearray)) else None,
            record=record,
        )
        self.references.append(reference)
        attribution.reference_count += 1

    def _identity_for(
        self,
        page_num: int,
        objid_fdp: int | None,
        reachable_from: tuple[str, ...],
    ) -> CatalogIdentity:
        if page_num == self._catalog_root:
            return CatalogIdentity("$catalog", None, self._catalog_root, "catalog_root")
        if reachable_from:
            table_name = reachable_from[0]
            if table_name == "$catalog":
                return CatalogIdentity("$catalog", None, self._catalog_root, "catalog_tree")
            table = self._tables_by_name.get(table_name)
            return CatalogIdentity(
                table_name,
                catalog_objid(table) if table is not None else None,
                table.root_page if table is not None else None,
                "catalog_tree",
            )
        table = self._tables_by_objid.get(objid_fdp) if objid_fdp is not None else None
        if table is not None:
            return CatalogIdentity(table.name, catalog_objid(table), table.root_page, "objid_fdp")
        return CatalogIdentity(None, objid_fdp, None, "none")

    def _allocation_for(
        self,
        page: Any,
        flags_int: int,
        page_num: int,
        reachable_from: tuple[str, ...],
        is_catalog_page: bool,
        objid_fdp: int | None,
    ) -> AllocationState:
        if is_catalog_page:
            return AllocationState.CATALOG
        if reachable_from:
            return AllocationState.ALLOCATED
        if flags_int & int(PAGE_FLAG.Empty):
            return AllocationState.DEALLOCATED
        tree_bits = (
            int(PAGE_FLAG.Leaf)
            | int(PAGE_FLAG.Root)
            | int(PAGE_FLAG.ParentOfLeaf)
            | int(PAGE_FLAG.Index)
            | int(PAGE_FLAG.LongValue)
            | int(PAGE_FLAG.SpaceTree)
        )
        if flags_int & tree_bits:
            if objid_fdp is not None and objid_fdp in self._tables_by_objid:
                return AllocationState.STALE_GENERATION
            return AllocationState.ORPHAN_TREE
        return AllocationState.UNKNOWN

    def _table_for_identity(self, identity: CatalogIdentity) -> Table | None:
        if identity.table and identity.table in self._tables_by_name:
            return self._tables_by_name[identity.table]
        if identity.objid is not None and identity.objid in self._tables_by_objid:
            return self._tables_by_objid[identity.objid]
        return None

    def _make_reference(
        self,
        *,
        reference_id: str,
        node: Any,
        table: Table,
        location: PageLocation,
        identity: CatalogIdentity,
        allocation: AllocationState,
        reason: str,
        tag_flags: int,
    ) -> RecycledReference:
        record = Record(table, node)
        values = record_values(record)
        event_id = extract_event_id(values, self.event_column, table)
        raw_key = getattr(node, "key", None)
        return RecycledReference(
            reference_id=reference_id,
            event_id=event_id,
            values=values,
            location=location,
            identity=identity,
            allocation=allocation,
            reason=reason,
            tag_flags=tag_flags,
            raw_key=bytes(raw_key) if isinstance(raw_key, (bytes, bytearray)) else None,
            record=record,
        )

    def _finalize_overlaps(self) -> None:
        active_ids = [event.event_id for event in self.active if event.event_id is not None]
        active_id_set = set(active_ids)
        for reference in self.references:
            if reference.event_id is not None and reference.event_id in active_id_set:
                reference.overlaps_active = True
                reference.shared_event_ids = tuple(
                    dict.fromkeys(event_id for event_id in active_ids if event_id == reference.event_id)
                )


def collect_tree_pages(db: ESE, root_page: int, faults: list[PageFault] | None = None) -> set[int]:
    """Collect logical page numbers reachable from a B-tree root.

    The walk uses the repository Page and branch-node interfaces. A page that
    cannot be loaded or parsed is recorded as a fault (when faults is provided)
    and the walk continues with the other branches.
    """
    faults = faults if faults is not None else []
    seen: set[int] = set()
    stack: list[int] = [root_page]
    while stack:
        page_num = stack.pop()
        if page_num in seen:
            continue
        seen.add(page_num)
        try:
            page = db.page(page_num)
        except Exception as exc:
            faults.append(PageFault(page_num, "tree_page_load", type(exc).__name__, str(exc)))
            continue

        try:
            if page.is_leaf:
                continue
            for node in page.nodes():
                child = getattr(node, "child", None)
                if isinstance(child, int) and child > 0:
                    stack.append(child)
        except Exception as exc:
            faults.append(PageFault(page_num, "tree_walk", type(exc).__name__, str(exc)))
    return seen


def location_from_tag(tag: Tag | None, page_size: int | None = None) -> PageLocation | None:
    """Build a PageLocation from a repository Tag object."""
    if tag is None:
        return None
    page = tag.page
    page_num = getattr(page, "num", -1)
    tag_num = getattr(tag, "num", None)
    buf = getattr(page, "buf", None)
    tag_entry_offset: int | None = None
    if buf is not None and isinstance(tag_num, int):
        try:
            tag_entry_offset = len(buf) - (tag_num + 1) * 4
        except TypeError:
            tag_entry_offset = None
    size = page_size or getattr(getattr(page, "db", None), "page_size", None)
    return PageLocation(
        page=page_num if isinstance(page_num, int) else -1,
        tag=tag_num if isinstance(tag_num, int) else None,
        tag_entry_offset=tag_entry_offset,
        data_offset=getattr(tag, "offset", None),
        data_size=getattr(tag, "size", None),
        page_size=size if isinstance(size, int) else None,
    )


def catalog_objid(table: Table | None) -> int | None:
    """Return the catalog ObjidTable value of a table, if available."""
    if table is None:
        return None
    record = getattr(table, "record", None)
    if record is None:
        return None
    try:
        value = record.get("ObjidTable")
    except Exception:
        return None
    if isinstance(value, bool):
        return int(value)
    return value if isinstance(value, int) else None


def record_values(record: Record) -> dict[str, Any]:
    """Return record.as_dict() as a plain dictionary (empty on parse failure)."""
    try:
        return dict(record.as_dict())
    except Exception:
        return {}


def extract_event_id(
    values: dict[str, Any],
    event_column: str | None = DEFAULT_EVENT_COLUMN,
    table: Table | None = None,
) -> Any:
    """Extract the business event identifier from parsed record values.

    The configured column is used first. Common event-identifier names are
    tried as a fallback so synthetic and real-world schemas attribute sensibly.
    """
    if event_column and event_column in values:
        return values[event_column]
    if event_column and table is not None:
        try:
            table.column(event_column)
        except KeyError:
            pass
        else:
            return values.get(event_column)
    for candidate in ("EventId", "EventID", "event_id", "Id"):
        if candidate in values:
            return values[candidate]
    return None


def reference_reason(allocation: AllocationState, tag_flags: int) -> str:
    """Return a stable machine-readable reason for a recycled reference."""
    if tag_flags & int(TAG_FLAG.Deleted):
        return "deleted_tag_tombstone"
    return {
        AllocationState.DEALLOCATED: "page_flag_empty_deallocated",
        AllocationState.STALE_GENERATION: "orphan_leaf_not_reachable_from_catalog_root",
        AllocationState.ORPHAN_TREE: "tree_page_without_catalog_identity",
        AllocationState.UNKNOWN: "record_data_on_unclassified_page",
        AllocationState.UNREADABLE: "page_unreadable",
        AllocationState.CATALOG: "catalog_page_record",
        AllocationState.ALLOCATED: "non_traversed_live_record",
    }.get(allocation, "recycled_record")


def flag_names(flags: int, flag_cls: Any) -> str:
    """Return a pipe-joined name string for the set bits in flags."""
    names: list[str] = []
    for member in flag_cls:
        value = int(member)
        if value and flags & value == value:
            names.append(member.name)
    return "|".join(names) if names else hex(flags)


def render_report(report: AttributionReport) -> str:
    """Render a compact plain-text summary of an attribution report."""
    lines = [
        "ESE attribution report",
        f"  event_column={report.event_column!r} table_filter={report.table_filter!r}",
        f"  active={len(report.active)} references={len(report.references)} "
        f"pages={len(report.pages)} faults={len(report.faults)}",
    ]
    if report.overlapping_event_ids:
        lines.append(f"  overlapping_event_ids={report.overlapping_event_ids!r}")

    lines.append("Active proven events (existing traversal order):")
    lines.extend(
        f"  #{event.order} event_id={event.event_id!r} table={event.identity.table!r} "
        f"page={event.location.page} tag={event.location.tag} flags={event.tag_flags:#x}"
        for event in report.active
    )

    lines.append("Recycled references (separate, untrusted):")
    lines.extend(
        f"  {reference.reference_id} event_id={reference.event_id!r} "
        f"table={reference.identity.table!r} page={reference.location.page} "
        f"tag={reference.location.tag} allocation={reference.allocation.value} "
        f"reason={reference.reason}{' OVERLAPS_ACTIVE' if reference.overlaps_active else ''}"
        for reference in report.references
    )

    if report.faults:
        lines.append("Isolated page/node faults:")
        lines.extend(
            f"  page={fault.page} phase={fault.phase} {fault.error_type}: {fault.message}" for fault in report.faults
        )

    return chr(10).join(lines)


def _json_safe(value: Any) -> Any:
    """Convert bytes and enum values inside parsed values to JSON-safe data."""
    if isinstance(value, dict):
        return {key: _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, enum.Enum):
        return value.value
    return value


def _json_default(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, enum.Enum):
        return value.value
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")
