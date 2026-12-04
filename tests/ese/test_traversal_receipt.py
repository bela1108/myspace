from __future__ import annotations

import json
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import pytest

from dissect.database.ese import TraversalReceipt
from dissect.database.ese.c_ese import FIELDFLAG, PAGE_FLAG, JET_coltyp, c_ese
from dissect.database.ese.index import Index
from dissect.database.ese.page import Page
from dissect.database.ese.table import Column, Table
from dissect.database.ese.traversal import (
    IssueCode,
    ReceiptStatus,
    SourceKind,
)

if TYPE_CHECKING:
    from dissect.database.ese.traversal import RecordEvidence

PAGE_SIZE = 1024
DATA_START = len(c_ese.PGHDR)

ROOT_PAGE = 10
REPORT_LEAF_PAGE = 11
LINK_A_PAGE = 20
LINK_B_PAGE = 21
HALF_BRANCH_PAGE = 30
HALF_LEAF_PAGE = 31
MISSING_BRANCH_PAGE = 32
MISALIGNED_PAGE = 33


class LocalPageStore:
    """In-memory local ESE page material for the offline receipt fixture."""

    has_small_pages = True
    impacket_compat = False
    physical_page_offset = 2

    def __init__(self, pages: dict[int, bytes]) -> None:
        self._pages = dict(pages)
        self._page_cache: dict[int, Page] = {}

    def page(self, num: int) -> Page:
        if num not in self._pages:
            raise IndexError(f"local offline material is missing page {num}")
        if num not in self._page_cache:
            self._page_cache[num] = Page(self, num, self._pages[num])
        return self._page_cache[num]


class CatalogIndexRecord:
    """Minimal catalog record enough to construct a primary ESE Index."""

    def __init__(self, name: str = "IxPrimary", root_page: int = ROOT_PAGE) -> None:
        self._values: dict[str, Any] = {
            "Name": name,
            # IDBFLAG.Primary = 0x0020; the upper 16 bits are IDXFLAG.
            "Flags": 0x0020,
            "KeyMost": 255,
            "ColtypOrPgnoFDP": root_page,
            "KeyFldIDs": b"",
            "LCMapFlags": 0,
            "LocaleName": None,
        }

    def get(self, name: str) -> Any:
        return self._values.get(name)


@dataclass(frozen=True)
class OfflineFixture:
    store: LocalPageStore
    pages: dict[int, bytes]
    table: Table
    index: Index
    receipt: TraversalReceipt
    expected_values: dict[int, list[tuple[int, str]]]


def _node_payload(key: bytes, data: bytes) -> bytes:
    return struct.pack("<H", len(key)) + key + data


def _branch_node(key: bytes, child_page: int) -> bytes:
    return _node_payload(key, struct.pack("<I", child_page))


def _record_payload(record_id: int, label: str) -> bytes:
    label_bytes = label.encode("ascii")
    return (
        bytes([1, 128])
        + struct.pack("<H", 9)  # fidFixedLastInRec=1, fidVarLastInRec=128, ibEndOfFixedData=9
        + struct.pack("<i", record_id)
        + b"\x00"  # Fixed-column null bitmap: Id is not null.
        + struct.pack("<H", len(label_bytes))
        + label_bytes
    )


def _leaf_node(key: bytes, record_id: int, label: str) -> bytes:
    return _node_payload(key, _record_payload(record_id, label))


def _build_page(
    flags: PAGE_FLAG,
    nodes: list[bytes],
    *,
    previous_page: int = 0,
    next_page: int = 0,
) -> bytes:
    buf = bytearray(PAGE_SIZE)
    data_offset = 0
    tag_sizes_and_offsets: list[tuple[int, int]] = []

    for payload in nodes:
        buf[DATA_START + data_offset : DATA_START + data_offset + len(payload)] = payload
        tag_sizes_and_offsets.append((len(payload), data_offset))
        data_offset += len(payload)

    # High nibble is the reserved tag count; low 12 bits count tag 0 plus node tags.
    itag_state = (1 << 12) | (len(nodes) + 1)
    header = c_ese.PGHDR(
        checksum=0,
        dbtimeDirtied=0,
        pgnoPrev=previous_page,
        pgnoNext=next_page,
        objidFDP=0,
        cbFree=0,
        cbUncommittedFree=0,
        ibMicFree=data_offset,
        itagState=itag_state,
        fFlags=flags,
    ).dumps()
    buf[: len(header)] = header

    for node_index, (tag_size, tag_offset) in enumerate(tag_sizes_and_offsets):
        tag_number = node_index + 1
        tag_entry_offset = PAGE_SIZE - (tag_number + 1) * 4
        tag = c_ese.TAG(cb_=tag_size, ib_=tag_offset).dumps()
        buf[tag_entry_offset : tag_entry_offset + 4] = tag

    return bytes(buf)


def _build_offline_fixture() -> OfflineFixture:
    leaf_flags = PAGE_FLAG.Leaf | PAGE_FLAG.NewRecordFormat
    branch_flags = PAGE_FLAG.ParentOfLeaf | PAGE_FLAG.NewRecordFormat
    root_flags = PAGE_FLAG.Root | branch_flags

    pages: dict[int, bytes] = {
        ROOT_PAGE: _build_page(
            root_flags,
            [
                _branch_node(b"a", REPORT_LEAF_PAGE),
                _branch_node(b"m", LINK_A_PAGE),
                _branch_node(b"z", HALF_BRANCH_PAGE),
            ],
        ),
        REPORT_LEAF_PAGE: _build_page(
            leaf_flags,
            [
                _leaf_node(b"a", 101, "report-alpha"),
                _leaf_node(b"b", 102, "report-beta"),
            ],
        ),
        LINK_A_PAGE: _build_page(
            leaf_flags,
            [
                _leaf_node(b"m", 201, "pair-a-one"),
                _leaf_node(b"n", 202, "pair-a-two"),
            ],
            previous_page=LINK_B_PAGE,
            next_page=LINK_B_PAGE,
        ),
        LINK_B_PAGE: _build_page(
            leaf_flags,
            [
                _leaf_node(b"p", 211, "pair-b-one"),
                _leaf_node(b"q", 212, "pair-b-two"),
            ],
            previous_page=LINK_A_PAGE,
            next_page=LINK_A_PAGE,
        ),
        HALF_BRANCH_PAGE: _build_page(
            branch_flags,
            [
                _branch_node(b"h0", HALF_LEAF_PAGE),
                _branch_node(b"h1", MISSING_BRANCH_PAGE),
                _branch_node(b"h2", MISALIGNED_PAGE),
            ],
        ),
        HALF_LEAF_PAGE: _build_page(
            leaf_flags,
            [_leaf_node(b"h0", 311, "half-readable")],
        ),
        MISALIGNED_PAGE: _build_page(
            leaf_flags,
            [_leaf_node(b"h2", 331, "bad-page-record")],
        ),
    }

    # Declare one node but give its nonzero tag a zero size, which Page/Tag rejects.
    malformed = bytearray(pages[MISALIGNED_PAGE])
    malformed_tag_offset = PAGE_SIZE - 8
    malformed[malformed_tag_offset : malformed_tag_offset + 4] = c_ese.TAG(cb_=0, ib_=0).dumps()
    pages[MISALIGNED_PAGE] = bytes(malformed)

    store = LocalPageStore(pages)
    columns = [
        Column(1, "Id", JET_coltyp.Long, FIELDFLAG.NotNull),
        Column(128, "Label", JET_coltyp.Text, FIELDFLAG(0)),
    ]
    table = Table(store, "InvestigationTable", ROOT_PAGE, columns=columns)
    index = Index(table, CatalogIndexRecord())
    table._add_index(index)

    receipt = table.traverse_receipt()
    expected_values = {
        REPORT_LEAF_PAGE: [(101, "report-alpha"), (102, "report-beta")],
        LINK_A_PAGE: [(201, "pair-a-one"), (202, "pair-a-two")],
        LINK_B_PAGE: [(211, "pair-b-one"), (212, "pair-b-two")],
        HALF_LEAF_PAGE: [(311, "half-readable")],
    }

    return OfflineFixture(
        store=store,
        pages=pages,
        table=table,
        index=index,
        receipt=receipt,
        expected_values=expected_values,
    )


@pytest.fixture
def offline_fixture() -> OfflineFixture:
    return _build_offline_fixture()


def _pages_for_route(receipt: TraversalReceipt, route_id: str) -> set[int]:
    route = next(route for route in receipt.routes if route.route_id == route_id)
    record_ids = set(route.record_ids)
    return {evidence.page_number for evidence in receipt.records if evidence.evidence_id in record_ids}


def _drain_record_ids(records: Any, target: list[int]) -> None:
    target.extend(record.Id for record in records)


def test_receipt_separates_report_tree_backlinks_and_unresolved_material(
    offline_fixture: OfflineFixture,
) -> None:
    receipt = offline_fixture.receipt

    assert receipt.selected_route_id == "primary-index-cursor"
    selected_routes = [route for route in receipt.routes if route.selected_for_report]
    assert [route.route_id for route in selected_routes] == ["primary-index-cursor"]

    assert _pages_for_route(receipt, "primary-index-cursor") == {REPORT_LEAF_PAGE, LINK_A_PAGE, HALF_LEAF_PAGE}
    assert _pages_for_route(receipt, "table-page-tree") == {REPORT_LEAF_PAGE, LINK_A_PAGE, HALF_LEAF_PAGE}
    assert _pages_for_route(receipt, "header-backlinks") == {LINK_A_PAGE, LINK_B_PAGE}

    evidence_by_page: dict[int, list[RecordEvidence]] = {}
    for evidence in receipt.records:
        assert isinstance(evidence.page_number, int)
        evidence_by_page.setdefault(evidence.page_number, []).append(evidence)

    assert sorted(evidence_by_page) == sorted(offline_fixture.expected_values)
    for page_number, expected in offline_fixture.expected_values.items():
        evidence = evidence_by_page[page_number]
        assert len(evidence) == len(expected)
        actual = [(item.values()["Id"], item.values()["Label"]) for item in evidence]
        assert actual == expected
        assert all(item.page_number == page_number for item in evidence)

    link_edges = {
        (source.via_page, source.page, source.kind)
        for source in receipt.sources
        if source.kind in {SourceKind.PAGE_PREVIOUS.value, SourceKind.PAGE_NEXT.value}
    }
    assert (LINK_A_PAGE, LINK_B_PAGE, SourceKind.PAGE_NEXT.value) in link_edges
    assert (LINK_B_PAGE, LINK_A_PAGE, SourceKind.PAGE_NEXT.value) in link_edges
    assert (LINK_A_PAGE, LINK_B_PAGE, SourceKind.PAGE_PREVIOUS.value) in link_edges
    assert (LINK_B_PAGE, LINK_A_PAGE, SourceKind.PAGE_PREVIOUS.value) in link_edges

    cycle_issues = [issue for issue in receipt.issues if issue.code == IssueCode.LINK_CYCLE.value]
    assert any(set(issue.detail["cycle"]) == {LINK_A_PAGE, LINK_B_PAGE} for issue in cycle_issues)

    unresolved_pages = {(issue.code, issue.page) for issue in receipt.issues}
    assert (IssueCode.MISSING_PAGE.value, MISSING_BRANCH_PAGE) in unresolved_pages
    assert (IssueCode.INVALID_NODE.value, MISALIGNED_PAGE) in unresolved_pages
    assert all(issue.status == ReceiptStatus.PENDING.value for issue in receipt.issues)
    assert receipt.status == ReceiptStatus.PENDING.value
    assert {evidence.page_number for evidence in receipt.records}.isdisjoint({MISSING_BRANCH_PAGE, MISALIGNED_PAGE})

    assert any(
        source.kind == SourceKind.BRANCH_CHILD.value
        and source.via_page == HALF_BRANCH_PAGE
        and source.page == MISSING_BRANCH_PAGE
        for source in receipt.sources
    )
    assert any(
        source.kind == SourceKind.BRANCH_CHILD.value
        and source.via_page == HALF_BRANCH_PAGE
        and source.page == MISALIGNED_PAGE
        for source in receipt.sources
    )

    serialized = receipt.as_dict()
    json.dumps(serialized, ensure_ascii=False)
    report = receipt.render_report()
    assert "selected_route: primary-index-cursor" in report
    assert f"page={LINK_B_PAGE}" in report
    assert f"page={HALF_LEAF_PAGE}" in report
    assert IssueCode.LINK_CYCLE.value in report


def test_cursor_receipt_still_records_pages_before_half_branch_raises(
    offline_fixture: OfflineFixture,
) -> None:
    receipt = TraversalReceipt()
    cursor = offline_fixture.index.cursor(receipt=receipt)

    seen_ids: list[int] = []
    with pytest.raises(IndexError, match="32"):
        _drain_record_ids(cursor, seen_ids)

    assert seen_ids == [101, 102, 201, 202, 311]
    assert {evidence.page_number for evidence in receipt.records} == {REPORT_LEAF_PAGE, LINK_A_PAGE, HALF_LEAF_PAGE}
    assert receipt.selected_route_id == "cursor-iteration"

    with pytest.raises(IndexError, match="32"):
        list(offline_fixture.index.cursor())


def test_table_records_remain_on_original_page_tree_path(
    offline_fixture: OfflineFixture,
) -> None:
    seen_ids: list[int] = []
    with pytest.raises(IndexError, match="32"):
        _drain_record_ids(offline_fixture.table.records(), seen_ids)

    assert seen_ids == [101, 102, 201, 202, 311]


def test_page_target_receipt_walks_mutual_backlink_branch() -> None:
    fixture = _build_offline_fixture()
    page = fixture.store.page(LINK_A_PAGE)
    receipt = page.traverse_receipt(run_cursor_check=False)

    assert receipt.selected_route_id == "page-tree"
    assert _pages_for_route(receipt, "page-tree") == {LINK_A_PAGE}
    assert _pages_for_route(receipt, "header-backlinks") == {LINK_A_PAGE, LINK_B_PAGE}
    assert {evidence.page_number for evidence in receipt.records} == {LINK_A_PAGE, LINK_B_PAGE}
    assert any(issue.code == IssueCode.LINK_CYCLE.value for issue in receipt.issues)


def test_index_entry_point_uses_cursor_route(offline_fixture: OfflineFixture) -> None:
    receipt = offline_fixture.index.traverse_receipt()

    assert receipt.target_type == "index"
    assert receipt.index_name == "IxPrimary"
    assert receipt.selected_route_id == "primary-index-cursor"
    assert _pages_for_route(receipt, "primary-index-cursor") == {
        REPORT_LEAF_PAGE,
        LINK_A_PAGE,
        HALF_LEAF_PAGE,
    }
    assert any(issue.code == IssueCode.TRUNCATED_BRANCH.value for issue in receipt.issues)
