from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

from dissect.database.ese.record import Record

if TYPE_CHECKING:
    from dissect.database.ese.cursor import Cursor
    from dissect.database.ese.index import Index
    from dissect.database.ese.page import Node, Page
    from dissect.database.ese.table import Table


RECEIPT_SCHEMA_VERSION = 1

PAGE_LAYER = "page"
INDEX_LAYER = "index"
CURSOR_LAYER = "cursor"


class ReceiptStatus(str, Enum):
    """Lifecycle status of a receipt, route, branch, or unresolved material."""

    COMPLETE = "complete"
    PROVEN = "proven"
    PARTIAL = "partial"
    PENDING = "pending"
    BLOCKED = "blocked"


class RouteKind(str, Enum):
    """How a set of page references was reached."""

    PRIMARY_CURSOR = "primary_cursor"
    PAGE_TREE = "page_tree"
    PAGE_LINKS = "page_links"


class SourceKind(str, Enum):
    """Stable labels for candidate sources preserved by a receipt."""

    TARGET_ROOT = "target_root"
    INDEX_ROOT = "index_root"
    TABLE_ROOT = "table_root"
    PAGE = "page"
    PAGE_NODE = "page_node"
    BRANCH_CHILD = "branch_child"
    PAGE_PREVIOUS = "page_previous"
    PAGE_NEXT = "page_next"
    CURSOR_POSITION = "cursor_position"


class IssueCode(str, Enum):
    """Machine-readable reasons for material that cannot be fully proven."""

    MISSING_PAGE = "missing_page"
    INSUFFICIENT_MATERIAL = "insufficient_material"
    MISALIGNED_PAGE = "misaligned_page"
    INVALID_TAG = "invalid_tag"
    INVALID_NODE = "invalid_node"
    RECORD_UNREADABLE = "record_unreadable"
    TRUNCATED_BRANCH = "truncated_branch"
    LINK_CYCLE = "link_cycle"
    TRAVERSAL_LIMIT = "traversal_limit"
    UNSUPPORTED_TARGET = "unsupported_target"


def _jsonable(value: Any) -> Any:
    """Convert receipt values to JSON-serializable Python data."""
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(item) for item in value]
    return value


def _key_hex(key: bytes | None) -> str | None:
    return key.hex() if key is not None else None


@dataclass(slots=True)
class SourceRef:
    """A candidate page, node, link, or cursor position."""

    source_id: str
    kind: str
    page: int | None = None
    route_id: str | None = None
    via_page: int | None = None
    tag: int | None = None
    node: int | None = None
    key: bytes | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "kind": self.kind,
            "page": self.page,
            "route_id": self.route_id,
            "via_page": self.via_page,
            "tag": self.tag,
            "node": self.node,
            "key": _key_hex(self.key),
            "detail": _jsonable(self.detail),
        }


@dataclass(slots=True)
class TraversalEvent:
    """One ordered observation along the page, index, or cursor layers."""

    seq: int
    layer: str
    action: str
    status: str = ReceiptStatus.COMPLETE.value
    route_id: str | None = None
    page: int | None = None
    tag: int | None = None
    node: int | None = None
    key: bytes | None = None
    message: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "layer": self.layer,
            "action": self.action,
            "status": self.status,
            "route_id": self.route_id,
            "page": self.page,
            "tag": self.tag,
            "node": self.node,
            "key": _key_hex(self.key),
            "message": self.message,
            "detail": _jsonable(self.detail),
        }


@dataclass(slots=True)
class RecordEvidence:
    """A record that remains provable from readable local material."""

    evidence_id: str
    page_number: int
    node_index: int | None
    tag_number: int | None
    key: bytes | None
    table_name: str | None
    index_name: str | None = None
    physical_page_number: int | None = None
    route_ids: list[str] = field(default_factory=list)
    source_ids: list[str] = field(default_factory=list)
    record: Record | None = field(default=None, repr=False, compare=False)
    parse_error: str | None = None

    def values(self) -> dict[str, Any]:
        """Return the parsed record values, or an error marker if parsing fails."""
        if self.record is None:
            return {}
        try:
            return _jsonable(self.record.as_dict())
        except Exception as exc:  # pragma: no cover - defensive receipt boundary
            return {"__parse_error__": f"{type(exc).__name__}: {exc}"}

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "page_number": self.page_number,
            "physical_page_number": self.physical_page_number,
            "node_index": self.node_index,
            "tag_number": self.tag_number,
            "key": _key_hex(self.key),
            "table_name": self.table_name,
            "index_name": self.index_name,
            "route_ids": list(self.route_ids),
            "source_ids": list(self.source_ids),
            "values": self.values(),
            "parse_error": self.parse_error,
        }


@dataclass(slots=True)
class UnresolvedMaterial:
    """Local material that is misaligned, incomplete, cyclic, or truncated."""

    issue_id: str
    code: str
    message: str
    status: str = ReceiptStatus.PENDING.value
    page: int | None = None
    route_id: str | None = None
    source_id: str | None = None
    exception_type: str | None = None
    expected: Any = None
    available: int | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "issue_id": self.issue_id,
            "code": self.code,
            "status": self.status,
            "message": self.message,
            "page": self.page,
            "route_id": self.route_id,
            "source_id": self.source_id,
            "exception_type": self.exception_type,
            "expected": _jsonable(self.expected),
            "available": self.available,
            "detail": _jsonable(self.detail),
        }


@dataclass(slots=True)
class RouteReceipt:
    """A separately retained traversal path."""

    route_id: str
    kind: str
    entry_page: int | None = None
    selected_for_report: bool = False
    status: str = ReceiptStatus.COMPLETE.value
    source_ids: list[str] = field(default_factory=list)
    event_seqs: list[int] = field(default_factory=list)
    record_ids: list[str] = field(default_factory=list)
    issue_ids: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "route_id": self.route_id,
            "kind": self.kind,
            "entry_page": self.entry_page,
            "selected_for_report": self.selected_for_report,
            "status": self.status,
            "source_ids": list(self.source_ids),
            "event_seqs": list(self.event_seqs),
            "record_ids": list(self.record_ids),
            "issue_ids": list(self.issue_ids),
            "notes": list(self.notes),
        }


class TraversalReceipt:
    """Collects candidate sources and separated results from an offline walk.

    The receipt is an optional observer/result object. Ordinary ``Table.records()``,
    ``Index.cursor()`` and ``Cursor`` calls keep their previous behavior when no
    receipt is supplied.
    """

    def __init__(
        self,
        *,
        target_type: str = "unknown",
        target_name: str | None = None,
        root_page: int | None = None,
        index_name: str | None = None,
        selected_route_id: str | None = None,
        selection_reason: str | None = None,
        active_route_id: str | None = None,
    ) -> None:
        self.schema_version = RECEIPT_SCHEMA_VERSION
        self.target_type = target_type
        self.target_name = target_name
        self.root_page = root_page
        self.index_name = index_name
        self.selected_route_id = selected_route_id
        self.selection_reason = selection_reason
        self.active_route_id = active_route_id

        self.routes: list[RouteReceipt] = []
        self.sources: list[SourceRef] = []
        self.events: list[TraversalEvent] = []
        self.records: list[RecordEvidence] = []
        self.issues: list[UnresolvedMaterial] = []

        self._routes_by_id: dict[str, RouteReceipt] = {}
        self._sources_by_id: dict[str, SourceRef] = {}
        self._records_by_id: dict[str, RecordEvidence] = {}
        self._issues_by_key: dict[tuple[Any, ...], UnresolvedMaterial] = {}

    @property
    def status(self) -> str:
        """Return ``pending`` when any local material remains unresolved."""
        return ReceiptStatus.PENDING.value if self.issues else ReceiptStatus.COMPLETE.value

    def route(
        self,
        route_id: str,
        kind: str | RouteKind,
        *,
        entry_page: int | None = None,
        selected: bool = False,
    ) -> RouteReceipt:
        """Get or create a named route receipt."""
        existing = self._routes_by_id.get(route_id)
        if existing is not None:
            if selected:
                existing.selected_for_report = True
                self.selected_route_id = route_id
            return existing

        route = RouteReceipt(
            route_id=route_id,
            kind=kind.value if isinstance(kind, RouteKind) else kind,
            entry_page=entry_page,
            selected_for_report=selected,
        )
        self.routes.append(route)
        self._routes_by_id[route_id] = route
        if selected:
            self.selected_route_id = route_id
        return route

    def add_source(
        self,
        *,
        source_id: str,
        kind: str | SourceKind,
        page: int | None = None,
        route_id: str | None = None,
        via_page: int | None = None,
        tag: int | None = None,
        node: int | None = None,
        key: bytes | None = None,
        detail: dict[str, Any] | None = None,
    ) -> SourceRef:
        """Record a candidate source, deduplicating stable source IDs."""
        source = self._sources_by_id.get(source_id)
        if source is None:
            source = SourceRef(
                source_id=source_id,
                kind=kind.value if isinstance(kind, SourceKind) else kind,
                page=page,
                route_id=route_id,
                via_page=via_page,
                tag=tag,
                node=node,
                key=key,
                detail=dict(detail or {}),
            )
            self.sources.append(source)
            self._sources_by_id[source_id] = source

        if route_id is not None:
            route = self._routes_by_id.get(route_id)
            if route is not None and source_id not in route.source_ids:
                route.source_ids.append(source_id)
        return source

    def add_event(
        self,
        layer: str,
        action: str,
        *,
        status: str = ReceiptStatus.COMPLETE.value,
        route_id: str | None = None,
        page: int | None = None,
        tag: int | None = None,
        node: int | None = None,
        key: bytes | None = None,
        message: str | None = None,
        detail: dict[str, Any] | None = None,
    ) -> TraversalEvent:
        """Append an ordered traversal event."""
        event = TraversalEvent(
            seq=len(self.events) + 1,
            layer=layer,
            action=action,
            status=status,
            route_id=route_id,
            page=page,
            tag=tag,
            node=node,
            key=key,
            message=message,
            detail=dict(detail or {}),
        )
        self.events.append(event)
        if route_id is not None:
            route = self._routes_by_id.get(route_id)
            if route is not None and event.seq not in route.event_seqs:
                route.event_seqs.append(event.seq)
        return event

    def add_record_evidence(
        self,
        record: Record | None,
        *,
        page_number: int,
        node_index: int | None,
        tag_number: int | None,
        key: bytes | None,
        table_name: str | None,
        index_name: str | None = None,
        physical_page_number: int | None = None,
        route_id: str | None = None,
        source_ids: list[str] | None = None,
        parse_error: str | None = None,
    ) -> RecordEvidence:
        """Add or merge a provable record, always retaining its page number."""
        evidence_id = f"record:page:{page_number}:node:{node_index if node_index is not None else tag_number}"
        evidence = self._records_by_id.get(evidence_id)
        if evidence is None:
            evidence = RecordEvidence(
                evidence_id=evidence_id,
                page_number=page_number,
                node_index=node_index,
                tag_number=tag_number,
                key=key,
                table_name=table_name,
                index_name=index_name,
                physical_page_number=physical_page_number,
                record=record,
                parse_error=parse_error,
            )
            self.records.append(evidence)
            self._records_by_id[evidence_id] = evidence

        if record is not None and evidence.record is None:
            evidence.record = record
        if index_name is not None:
            evidence.index_name = index_name
        if physical_page_number is not None:
            evidence.physical_page_number = physical_page_number

        if route_id is not None and route_id not in evidence.route_ids:
            evidence.route_ids.append(route_id)
            route = self._routes_by_id.get(route_id)
            if route is not None and evidence.evidence_id not in route.record_ids:
                route.record_ids.append(evidence.evidence_id)

        for source_id in source_ids or []:
            if source_id not in evidence.source_ids:
                evidence.source_ids.append(source_id)
            if route_id is not None:
                route = self._routes_by_id.get(route_id)
                if route is not None and source_id not in route.source_ids:
                    route.source_ids.append(source_id)

        return evidence

    def add_issue(
        self,
        code: str | IssueCode,
        message: str,
        *,
        page: int | None = None,
        route_id: str | None = None,
        source_id: str | None = None,
        exception_type: str | None = None,
        expected: Any = None,
        available: int | None = None,
        detail: dict[str, Any] | None = None,
        dedupe_key: tuple[Any, ...] | None = None,
    ) -> UnresolvedMaterial:
        """Report an unresolved local-material problem without raising."""
        code_value = code.value if isinstance(code, IssueCode) else code
        key = dedupe_key or (code_value, page, route_id, message)
        existing = self._issues_by_key.get(key)
        if existing is not None:
            return existing

        issue = UnresolvedMaterial(
            issue_id=f"issue:{len(self.issues) + 1}",
            code=code_value,
            message=message,
            page=page,
            route_id=route_id,
            source_id=source_id,
            exception_type=exception_type,
            expected=expected,
            available=available,
            detail=dict(detail or {}),
        )
        self.issues.append(issue)
        self._issues_by_key[key] = issue

        if route_id is not None:
            route = self._routes_by_id.get(route_id)
            if route is not None:
                route.issue_ids.append(issue.issue_id)
                if route.status == ReceiptStatus.COMPLETE.value:
                    route.status = ReceiptStatus.PARTIAL.value

        return issue

    def finish_route(self, route_id: str, status: str | ReceiptStatus | None = None) -> RouteReceipt:
        """Finalize a route status based on its unresolved issues."""
        route = self._routes_by_id[route_id]
        if status is not None:
            route.status = status.value if isinstance(status, ReceiptStatus) else status
        elif route.issue_ids and route.status == ReceiptStatus.COMPLETE.value:
            route.status = ReceiptStatus.PARTIAL.value
        return route

    def observe_cursor_record(self, cursor: Cursor, record: Record) -> RecordEvidence:
        """Record a normal ``Cursor.record()`` observation in the receipt."""
        route_id = self.active_route_id or "cursor-iteration"
        selected = self.selected_route_id is None
        self.route(route_id, RouteKind.PRIMARY_CURSOR, selected=selected)

        node = record._node
        page = node.tag.page
        primary_page = cursor._primary._page
        primary_position = cursor._primary._idx

        page_source_id = f"record-page:{page.num}:{node.num}"
        cursor_source_id = f"cursor-position:{primary_page.num}:{primary_position}"
        self.add_source(
            source_id=page_source_id,
            kind=SourceKind.PAGE,
            page=page.num,
            route_id=route_id,
            tag=node.tag.num,
            node=node.num,
            key=node.key,
        )
        self.add_source(
            source_id=cursor_source_id,
            kind=SourceKind.CURSOR_POSITION,
            page=primary_page.num,
            route_id=route_id,
            node=primary_position,
            detail={"index": cursor.index.name, "record_page": page.num},
        )
        self.add_event(
            CURSOR_LAYER,
            "record",
            route_id=route_id,
            page=page.num,
            tag=node.tag.num,
            node=node.num,
            key=node.key,
            detail={"cursor_page": primary_page.num, "cursor_node": primary_position},
        )
        return self.add_record_evidence(
            record,
            page_number=page.num,
            node_index=node.num,
            tag_number=node.tag.num,
            key=node.key,
            table_name=cursor.table.name,
            index_name=cursor.index.name,
            physical_page_number=self._physical_page_number(page),
            route_id=route_id,
            source_ids=[page_source_id, cursor_source_id],
        )

    @staticmethod
    def _physical_page_number(page: Page) -> int | None:
        offset = getattr(page.db, "physical_page_offset", None)
        if offset is None and hasattr(page.db, "read_page") and hasattr(page.db, "header"):
            offset = 2
        return page.num + offset if isinstance(offset, int) else None

    def records_for_page(self, page_number: int) -> list[RecordEvidence]:
        """Return all proven record evidence attributed to one logical page."""
        return [record for record in self.records if record.page_number == page_number]

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable report dictionary."""
        return {
            "schema_version": self.schema_version,
            "status": self.status,
            "target_type": self.target_type,
            "target_name": self.target_name,
            "root_page": self.root_page,
            "index_name": self.index_name,
            "selected_route_id": self.selected_route_id,
            "selection_reason": self.selection_reason,
            "routes": [route.to_dict() for route in self.routes],
            "sources": [source.to_dict() for source in self.sources],
            "events": [event.to_dict() for event in self.events],
            "records": [record.to_dict() for record in self.records],
            "issues": [issue.to_dict() for issue in self.issues],
        }

    def render_report(self) -> str:
        """Render a compact human-readable delivery receipt."""
        lines = [
            "ESE offline traversal receipt",
            f"target: {self.target_type}:{self.target_name or '<unknown>'}",
            f"root_page: {self.root_page if self.root_page is not None else '<unknown>'}",
            f"index: {self.index_name or '<none>'}",
            f"status: {self.status}",
            f"selected_route: {self.selected_route_id or '<none>'}",
        ]
        if self.selection_reason:
            lines.append(f"selection_reason: {self.selection_reason}")

        lines.append(f"candidate_sources: {len(self.sources)}")
        for route in self.routes:
            marker = "*" if route.selected_for_report else " "
            lines.append(
                f"  {marker} [{route.status}] {route.route_id} ({route.kind}, entry={route.entry_page}) "
                f"records={len(route.record_ids)} issues={len(route.issue_ids)}"
            )

        lines.append("proven_records:")
        if not self.records:
            lines.append("  <none>")
        for evidence in self.records:
            values = evidence.values()
            value_text = " ".join(f"{key}={value!r}" for key, value in values.items())
            lines.append(f"  - page={evidence.page_number} node={evidence.node_index} {value_text}")

        lines.append("unresolved:")
        if not self.issues:
            lines.append("  <none>")
        lines.extend(
            f"  - [{issue.code}] page={issue.page} route={issue.route_id}: {issue.message}" for issue in self.issues
        )

        return "\n".join(lines)


class OfflineTraversal:
    """Walk page trees, index cursor state, and page backlinks into a receipt."""

    def __init__(
        self,
        target: Any,
        *,
        receipt: TraversalReceipt | None = None,
        follow_page_links: bool = True,
        run_cursor_check: bool = True,
        max_depth: int = 64,
        max_pages: int = 512,
        selected_route_id: str | None = None,
    ) -> None:
        self.target = target
        self.receipt = receipt or TraversalReceipt()
        self.follow_page_links = follow_page_links
        self.run_cursor_check = run_cursor_check
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.selected_route_id = selected_route_id

        self.db: Any = None
        self.table: Table | None = None
        self.index: Index | None = None
        self.page: Page | None = None
        self.target_type = "unknown"
        self.target_name: str | None = None
        self.root_page: int | None = None

        self._pages: dict[int, Page] = {}
        self._reported_cycles: set[tuple[str, tuple[int, ...]]] = set()

    def run(self, table_name: str | None = None) -> TraversalReceipt:
        """Run the offline walk and return its receipt."""
        self._resolve_target(table_name)

        if self.table is not None and self.index is None:
            self.receipt.target_type = "table"
            self.receipt.target_name = self.table.name
            self.receipt.root_page = self.table.root_page
            self.root_page = self.table.root_page

            primary_index = self.table.primary_index
            if primary_index is not None and self.run_cursor_check:
                self._walk_cursor(primary_index)
                selected_route = "primary-index-cursor"
                reason = "Primary index cursor is the same read path used by Table.cursor()."
            else:
                selected_route = "table-page-tree"
                reason = "Table.records() reads the table root page tree."
                self.receipt.route(selected_route, RouteKind.PAGE_TREE, entry_page=self.table.root_page, selected=True)

            self._walk_tree(
                self.table.root_page,
                "table-page-tree",
                RouteKind.PAGE_TREE,
                selected=primary_index is None,
            )
            if self.follow_page_links:
                self._walk_page_links()

            self.receipt.selected_route_id = self.selected_route_id or selected_route
            self.receipt.selection_reason = reason
            self.receipt.finish_route("table-page-tree")
            if "primary-index-cursor" in self.receipt._routes_by_id:
                self.receipt.finish_route("primary-index-cursor")

        elif self.index is not None:
            self.receipt.target_type = "index"
            self.receipt.target_name = self.index.name
            self.receipt.index_name = self.index.name
            self.root_page = self._index_root_number(self.index)
            self.receipt.root_page = self.root_page

            if self.run_cursor_check:
                self._walk_cursor(self.index)
            self._walk_tree(
                self.root_page,
                "index-page-tree",
                RouteKind.PAGE_TREE,
                selected=not self.run_cursor_check,
            )
            if self.follow_page_links:
                self._walk_page_links()
            self.receipt.selected_route_id = self.selected_route_id or (
                "primary-index-cursor" if self.run_cursor_check else "index-page-tree"
            )
            self.receipt.selection_reason = "Index root and cursor define the requested index traversal."
            self.receipt.finish_route("index-page-tree")
            self.receipt.finish_route("primary-index-cursor")

        elif self.page is not None:
            self.receipt.target_type = "page"
            self.receipt.target_name = f"page:{self.page.num}"
            self.root_page = self.page.num
            self.receipt.root_page = self.page.num
            self._pages[self.page.num] = self.page

            self._walk_tree(self.page.num, "page-tree", RouteKind.PAGE_TREE, selected=True)
            if self.follow_page_links:
                self._walk_page_links()
            self.receipt.selected_route_id = self.selected_route_id or "page-tree"
            self.receipt.selection_reason = "The supplied Page is the only requested entry point."
            self.receipt.finish_route("page-tree")

        if self.selected_route_id is not None:
            route = self.receipt._routes_by_id.get(self.selected_route_id)
            if route is not None:
                route.selected_for_report = True
                self.receipt.selected_route_id = self.selected_route_id

        return self.receipt

    def _resolve_target(self, table_name: str | None) -> None:
        target = self.target
        if hasattr(target, "catalog") and hasattr(target, "table") and hasattr(target, "read_page"):
            self.db = target
            if table_name is None:
                raise ValueError("An ESE target requires a table_name for offline traversal")
            self.table = target.table(table_name)
            return

        if (
            hasattr(target, "indexes")
            and hasattr(target, "root_page")
            and isinstance(getattr(target, "columns", None), list)
        ):
            self.table = target
            self.db = target.db
            return

        if hasattr(target, "make_key") and hasattr(target, "cursor") and hasattr(target, "record"):
            self.index = target
            self.table = target.table
            self.db = target.db
            return

        if hasattr(target, "node_count") and hasattr(target, "tag") and hasattr(target, "num"):
            self.page = target
            self.db = target.db
            return

        self.receipt.add_issue(
            IssueCode.UNSUPPORTED_TARGET,
            f"Unsupported offline traversal target: {type(target).__name__}",
        )
        raise TypeError(f"Unsupported ESE traversal target: {type(target).__name__}")

    @staticmethod
    def _index_root_number(index: Index) -> int | None:
        record = getattr(index, "record", None)
        if record is not None:
            try:
                value = record.get("ColtypOrPgnoFDP")
            except Exception:
                value = None
            if isinstance(value, int):
                return value
        try:
            return index.root.num
        except Exception:
            return None

    def _get_page(self, num: int, *, route_id: str | None = None) -> Page | None:
        if not isinstance(num, int) or isinstance(num, bool) or num < 1:
            self.receipt.add_issue(
                IssueCode.INSUFFICIENT_MATERIAL,
                f"Invalid ESE page number: {num!r}",
                page=num if isinstance(num, int) else None,
                route_id=route_id,
            )
            return None

        cached = self._pages.get(num)
        if cached is not None:
            return cached

        if len(self._pages) >= self.max_pages:
            self.receipt.add_issue(
                IssueCode.TRAVERSAL_LIMIT,
                f"Offline page limit reached at page {num}; remaining local material was not read",
                page=num,
                route_id=route_id,
                expected=self.max_pages,
            )
            return None

        try:
            page = self.db.page(num)
        except Exception as exc:
            code = IssueCode.MISSING_PAGE if isinstance(exc, IndexError) else IssueCode.MISALIGNED_PAGE
            self.receipt.add_issue(
                code,
                f"Cannot read local ESE page {num}: {type(exc).__name__}: {exc}",
                page=num,
                route_id=route_id,
                exception_type=type(exc).__name__,
            )
            return None

        self._pages[num] = page
        return page

    def _walk_cursor(self, index: Index, route_id: str = "primary-index-cursor") -> None:
        root_number = self._index_root_number(index)
        self.receipt.route(
            route_id,
            RouteKind.PRIMARY_CURSOR,
            entry_page=root_number,
            selected=True,
        )
        self.receipt.index_name = index.name
        if root_number is not None:
            self.receipt.root_page = root_number
        self.receipt.add_source(
            source_id=f"index-root:{index.name}:{root_number}",
            kind=SourceKind.INDEX_ROOT,
            page=root_number,
            route_id=route_id,
            detail={"index": index.name, "primary": bool(index.is_primary)},
        )
        self.receipt.add_event(
            INDEX_LAYER,
            "open_index_cursor",
            route_id=route_id,
            page=root_number,
            detail={"index": index.name, "primary": bool(index.is_primary)},
        )

        try:
            from dissect.database.ese.cursor import Cursor

            cursor = Cursor(index, receipt=self.receipt)
            self.receipt.active_route_id = route_id
            cursor.reset()
            primary = cursor._primary
            if primary._page.is_branch and primary._page.node_count > 0:
                primary.first()

            while True:
                current_page = primary._page.num
                current_node = primary._idx
                self.receipt.add_event(
                    CURSOR_LAYER,
                    "position",
                    route_id=route_id,
                    page=current_page,
                    node=current_node,
                )
                try:
                    cursor.record()
                except Exception as exc:
                    self.receipt.add_issue(
                        IssueCode.RECORD_UNREADABLE,
                        f"Cursor record at page {current_page} node {current_node} cannot be proven: "
                        f"{type(exc).__name__}: {exc}",
                        page=current_page,
                        route_id=route_id,
                        exception_type=type(exc).__name__,
                    )

                try:
                    moved = primary.next()
                except Exception as exc:
                    self.receipt.add_issue(
                        IssueCode.TRUNCATED_BRANCH,
                        f"Cursor advance stopped at page {primary._page.num} node {primary._idx}: "
                        f"{type(exc).__name__}: {exc}",
                        page=primary._page.num,
                        route_id=route_id,
                        exception_type=type(exc).__name__,
                    )
                    break

                if not moved:
                    break
        except Exception as exc:
            self.receipt.add_issue(
                IssueCode.TRUNCATED_BRANCH,
                f"Index cursor traversal could not continue: {type(exc).__name__}: {exc}",
                page=root_number,
                route_id=route_id,
                exception_type=type(exc).__name__,
            )
        finally:
            self.receipt.active_route_id = None
            self.receipt.finish_route(route_id)

    def _walk_tree(
        self,
        entry_page: int | None,
        route_id: str,
        kind: RouteKind,
        *,
        selected: bool = False,
        depth: int = 0,
        visited: set[int] | None = None,
    ) -> None:
        if entry_page is None:
            self.receipt.add_issue(
                IssueCode.INSUFFICIENT_MATERIAL,
                "Tree entry page number is missing",
                route_id=route_id,
            )
            return

        route = self.receipt.route(route_id, kind, entry_page=entry_page, selected=selected)
        if visited is None:
            visited = set()

        if depth > self.max_depth:
            self.receipt.add_issue(
                IssueCode.TRAVERSAL_LIMIT,
                f"Tree depth exceeds {self.max_depth} at page {entry_page}",
                page=entry_page,
                route_id=route_id,
                expected=self.max_depth,
            )
            route.status = ReceiptStatus.PARTIAL.value
            return

        page = self._get_page(entry_page, route_id=route_id)
        if page is None:
            if depth == 0:
                route.status = ReceiptStatus.BLOCKED.value
            return

        visited.add(entry_page)
        self.receipt.add_event(
            PAGE_LAYER,
            "open_page",
            route_id=route_id,
            page=entry_page,
            detail={"depth": depth, "flags": str(page.flags), "node_count": page.node_count},
        )
        self.receipt.add_source(
            source_id=f"page:{entry_page}",
            kind=SourceKind.PAGE,
            page=entry_page,
            route_id=route_id,
            detail={"flags": str(page.flags)},
        )

        try:
            node_count = page.node_count
        except Exception as exc:
            self.receipt.add_issue(
                IssueCode.MISALIGNED_PAGE,
                f"Page {entry_page} node count is unavailable: {type(exc).__name__}: {exc}",
                page=entry_page,
                route_id=route_id,
                exception_type=type(exc).__name__,
            )
            return

        for node_index in range(node_count):
            try:
                node = page.node(node_index)
            except Exception as exc:
                self.receipt.add_issue(
                    IssueCode.INVALID_NODE,
                    f"Page {entry_page} node {node_index} is misaligned: {type(exc).__name__}: {exc}",
                    page=entry_page,
                    route_id=route_id,
                    exception_type=type(exc).__name__,
                    dedupe_key=("invalid-node", entry_page, node_index, type(exc).__name__),
                )
                continue

            node_source_id = f"node:{entry_page}:{node_index}"
            self.receipt.add_source(
                source_id=node_source_id,
                kind=SourceKind.PAGE_NODE,
                page=entry_page,
                route_id=route_id,
                tag=node.tag.num,
                node=node_index,
                key=node.key,
                detail={"tag_number": node.tag.num},
            )
            self.receipt.add_event(
                PAGE_LAYER,
                "read_node",
                route_id=route_id,
                page=entry_page,
                tag=node.tag.num,
                node=node_index,
                key=node.key,
            )

            if page.is_leaf:
                self._add_record_from_node(node, route_id, [node_source_id])
                continue

            try:
                child_page = node.child
            except Exception as exc:
                self.receipt.add_issue(
                    IssueCode.INVALID_NODE,
                    f"Branch node {entry_page}:{node_index} has no valid child pointer: {type(exc).__name__}: {exc}",
                    page=entry_page,
                    route_id=route_id,
                    node=node_index,
                    exception_type=type(exc).__name__,
                )
                continue

            edge_source_id = f"branch-child:{entry_page}:{node_index}"
            self.receipt.add_source(
                source_id=edge_source_id,
                kind=SourceKind.BRANCH_CHILD,
                page=child_page,
                route_id=route_id,
                via_page=entry_page,
                node=node_index,
                key=node.key,
                detail={"child_page": child_page},
            )
            self.receipt.add_event(
                PAGE_LAYER,
                "follow_branch_child",
                route_id=route_id,
                page=entry_page,
                node=node_index,
                key=node.key,
                detail={"child_page": child_page},
            )

            if not isinstance(child_page, int) or isinstance(child_page, bool) or child_page < 1:
                self.receipt.add_issue(
                    IssueCode.INSUFFICIENT_MATERIAL,
                    f"Branch node {entry_page}:{node_index} points to invalid page {child_page!r}",
                    page=child_page if isinstance(child_page, int) else None,
                    route_id=route_id,
                    source_id=edge_source_id,
                )
                continue

            if child_page in visited:
                self.receipt.add_issue(
                    IssueCode.LINK_CYCLE,
                    f"Branch child pointer at page {entry_page} node {node_index} returns to "
                    f"already visited page {child_page}",
                    page=child_page,
                    route_id=route_id,
                    source_id=edge_source_id,
                    detail={"cycle_path": sorted(visited)},
                    dedupe_key=("tree-cycle", route_id, child_page, entry_page, node_index),
                )
                continue

            self._walk_tree(
                child_page,
                route_id,
                kind,
                depth=depth + 1,
                visited=visited,
            )

    def _walk_page_links(self) -> None:
        route_id = "header-backlinks"
        self.receipt.route(route_id, RouteKind.PAGE_LINKS)
        queue: list[tuple[int, int, str]] = []
        visited: set[int] = set()
        edges: list[tuple[int, str, int]] = []

        for source_page in list(self._pages.values()):
            self._add_link_edges(source_page, route_id, edges, queue)

        while queue:
            page_number, via_page, direction = queue.pop(0)
            if page_number in visited:
                continue
            visited.add(page_number)
            page = self._get_page(page_number, route_id=route_id)
            if page is None:
                continue

            self.receipt.add_event(
                PAGE_LAYER,
                "open_link_candidate_page",
                route_id=route_id,
                page=page_number,
                detail={"via_page": via_page, "direction": direction},
            )

            if page.is_leaf:
                for node_index in range(page.node_count):
                    try:
                        node = page.node(node_index)
                    except Exception as exc:
                        self.receipt.add_issue(
                            IssueCode.INVALID_NODE,
                            f"Link route page {page_number} node {node_index} is unreadable: {exc}",
                            page=page_number,
                            route_id=route_id,
                            exception_type=type(exc).__name__,
                            dedupe_key=("invalid-node", page_number, node_index, type(exc).__name__),
                        )
                        continue
                    node_source_id = f"link-node:{page_number}:{node_index}"
                    self.receipt.add_source(
                        source_id=node_source_id,
                        kind=SourceKind.PAGE_NODE,
                        page=page_number,
                        route_id=route_id,
                        tag=node.tag.num,
                        node=node_index,
                        key=node.key,
                    )
                    self._add_record_from_node(node, route_id, [node_source_id])

            self._add_link_edges(page, route_id, edges, queue, visited=visited)

        self._report_link_cycles(edges, route_id)
        self.receipt.finish_route(route_id)

    def _add_link_edges(
        self,
        page: Page,
        route_id: str,
        edges: list[tuple[int, str, int]],
        queue: list[tuple[int, int, str]],
        *,
        visited: set[int] | None = None,
    ) -> None:
        """Record the previous/next header edges of one page as a separate candidate path."""
        for direction, target in (
            ("previous", page.previous_page),
            ("next", page.next_page),
        ):
            if not isinstance(target, int) or isinstance(target, bool) or target < 1:
                continue

            edges.append((page.num, direction, target))
            edge_id = f"link-{direction}:{page.num}->{target}"
            self.receipt.add_source(
                source_id=edge_id,
                kind=SourceKind.PAGE_PREVIOUS if direction == "previous" else SourceKind.PAGE_NEXT,
                page=target,
                route_id=route_id,
                via_page=page.num,
                detail={"direction": direction},
            )
            self.receipt.add_event(
                PAGE_LAYER,
                f"follow_{direction}_link",
                route_id=route_id,
                page=page.num,
                detail={"target_page": target, "direction": direction},
            )
            if visited is None or target not in visited:
                queue.append((target, page.num, direction))

    def _report_link_cycles(self, edges: list[tuple[int, str, int]], route_id: str) -> None:
        for direction in ("next", "previous"):
            adjacency: dict[int, int] = {
                source: target for source, edge_direction, target in edges if edge_direction == direction
            }
            state: dict[int, int] = {}
            for start in adjacency:
                if state.get(start, 0) != 0:
                    continue

                path: list[int] = []
                current: int | None = start
                while current is not None and state.get(current, 0) == 0:
                    state[current] = 1
                    path.append(current)
                    current = adjacency.get(current)

                if current is not None and state.get(current, 0) == 1:
                    cycle = tuple(page for page in path if page in path[path.index(current) :])
                    cycle_key = (direction, tuple(sorted(cycle)))
                    if cycle_key in self._reported_cycles:
                        continue
                    self._reported_cycles.add(cycle_key)
                    self.receipt.add_issue(
                        IssueCode.LINK_CYCLE,
                        f"{direction}_page links form a cycle through pages {list(cycle)}; "
                        "this backlink path is retained as a candidate but is not merged into the report tree path",
                        page=cycle[0] if cycle else None,
                        route_id=route_id,
                        detail={"direction": direction, "cycle": list(cycle)},
                        dedupe_key=("link-cycle", direction, tuple(sorted(cycle))),
                    )

                for page in path:
                    state[page] = 2

    def _add_record_from_node(
        self,
        node: Node,
        route_id: str,
        source_ids: list[str],
        *,
        index_name: str | None = None,
    ) -> RecordEvidence | None:
        page = node.tag.page
        record = None
        parse_error = None
        if self.table is not None:
            try:
                record = Record(self.table, node)
            except Exception as exc:
                parse_error = f"{type(exc).__name__}: {exc}"
                self.receipt.add_issue(
                    IssueCode.RECORD_UNREADABLE,
                    f"Record on page {page.num} node {node.num} cannot be constructed: {parse_error}",
                    page=page.num,
                    route_id=route_id,
                    exception_type=type(exc).__name__,
                    dedupe_key=("record", page.num, node.num, type(exc).__name__),
                )

        physical_page = TraversalReceipt._physical_page_number(page)
        evidence = self.receipt.add_record_evidence(
            record,
            page_number=page.num,
            node_index=node.num,
            tag_number=node.tag.num,
            key=node.key,
            table_name=self.table.name if self.table is not None else None,
            index_name=index_name or (self.index.name if self.index is not None else None),
            physical_page_number=physical_page,
            route_id=route_id,
            source_ids=source_ids,
            parse_error=parse_error,
        )
        self.receipt.add_event(
            PAGE_LAYER,
            "prove_record",
            status=(
                ReceiptStatus.PROVEN.value if record is not None or self.table is None else ReceiptStatus.PENDING.value
            ),
            route_id=route_id,
            page=page.num,
            tag=node.tag.num,
            node=node.num,
            key=node.key,
        )
        return evidence


def traverse_offline(
    target: Any,
    *,
    table_name: str | None = None,
    receipt: TraversalReceipt | None = None,
    follow_page_links: bool = True,
    run_cursor_check: bool = True,
    max_depth: int = 64,
    max_pages: int = 512,
    selected_route_id: str | None = None,
) -> TraversalReceipt:
    """Build an optional offline traversal receipt for an ESE target.

    Args:
        target: An :class:`~dissect.database.ese.ese.ESE`, :class:`~dissect.database.ese.table.Table`,
            :class:`~dissect.database.ese.index.Index`, or :class:`~dissect.database.ese.page.Page`.
        table_name: Table name when ``target`` is an :class:`ESE` instance.
        receipt: Optional existing receipt to populate.
        follow_page_links: Whether to retain ``pgnoPrev``/``pgnoNext`` candidates separately.
        run_cursor_check: Whether to drive the primary index cursor as the report route.
        max_depth: Maximum branch-child recursion depth.
        max_pages: Maximum number of distinct local pages to load.
        selected_route_id: Override the receipt route marked for the delivery report.

    Returns:
        A populated :class:`TraversalReceipt`.
    """
    traversal = OfflineTraversal(
        target,
        receipt=receipt,
        follow_page_links=follow_page_links,
        run_cursor_check=run_cursor_check,
        max_depth=max_depth,
        max_pages=max_pages,
        selected_route_id=selected_route_id,
    )
    return traversal.run(table_name=table_name)


def traverse_table(table: Table, **kwargs: Any) -> TraversalReceipt:
    """Convenience wrapper for traversing a :class:`Table`."""
    return traverse_offline(table, **kwargs)


def build_receipt(target: Any, **kwargs: Any) -> TraversalReceipt:
    """Alias for :func:`traverse_offline`."""
    return traverse_offline(target, **kwargs)
