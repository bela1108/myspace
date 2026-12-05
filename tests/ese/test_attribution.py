from __future__ import annotations

import hashlib
import struct
from typing import TYPE_CHECKING, Any

import pytest

from dissect.database.ese.attribution import (
    AllocationState,
    attribute,
)
from dissect.database.ese.c_ese import (
    CODEPAGE,
    FIELDFLAG,
    PAGE_FLAG,
    TAGFLD_HEADER,
    JET_coltyp,
    c_ese,
    ulDAEMagic,
)
from dissect.database.ese.ese import ESE

if TYPE_CHECKING:
    from pathlib import Path


PAGE_SIZE = 4096
PAGE_CATALOG = 4
PAGE_ACTIVE = 5
PAGE_OLD = 20
PAGE_BAD = 21
OBJID_SECURITY_EVENTS = 1
PGHDR_FLAGS_OFFSET = 36

ACTIVE_EVENTS = [
    (4624, "active-new-4624-logon"),
    (4625, "active-new-4625-failed-logon"),
    (4688, "active-new-4688-process-created"),
]

OLD_EVENTS = [
    (4624, "old-generation-4624-logon"),
    (4625, "old-generation-4625-failed-logon"),
    (4672, "old-generation-4672-privilege-assigned"),
]


def _catalog_record(
    *,
    objid_table: int,
    obj_type: int,
    identifier: int | None = None,
    coltyp_or_pgno: int = 0,
    space_usage: int | None = None,
    flags: int = 0,
    pages_or_locale: int | None = None,
    name: str,
) -> bytes:
    """Encode one catalog row using the same fixed/tagged layout as the parser."""
    fixed_columns = {
        1: (0, "<i"),
        2: (4, "<h"),
        3: (6, "<i"),
        4: (10, "<i"),
        5: (14, "<i"),
        6: (18, "<i"),
        7: (22, "<i"),
        8: (26, "B"),
        9: (27, "<h"),
        10: (29, "<i"),
        11: (33, "<H"),
        12: (35, "<i"),
    }
    values = {
        1: objid_table,
        2: obj_type,
        3: identifier,
        4: coltyp_or_pgno,
        5: space_usage,
        6: flags,
        7: pages_or_locale,
        8: 0,
        9: None,
        10: None,
        11: None,
        12: None,
    }

    fixed_size = 39
    bitmap_size = (12 + 7) // 8
    fixed = bytearray(fixed_size)
    bitmap = bytearray(bitmap_size)
    for column_id, (offset, fmt) in fixed_columns.items():
        value = values[column_id]
        if value is None:
            bitmap[(column_id - 1) // 8] |= 1 << ((column_id - 1) % 8)
        else:
            struct.pack_into(fmt, fixed, offset, value)

    ib_end_of_fixed_data = 4 + fixed_size + bitmap_size
    variable = {128: name.encode("ascii")}
    last_variable_id = max(variable)
    num_variable = last_variable_id - 127
    variable_offsets = bytearray(num_variable * 2)
    variable_data = bytearray()
    for index, column_id in enumerate(range(128, last_variable_id + 1)):
        value = variable.get(column_id)
        if value is None:
            struct.pack_into("<H", variable_offsets, index * 2, 0x8000 | len(variable_data))
        else:
            variable_data.extend(value)
            struct.pack_into("<H", variable_offsets, index * 2, len(variable_data))

    header = bytes([12, last_variable_id]) + struct.pack("<H", ib_end_of_fixed_data)
    return bytes(header + fixed + bitmap + variable_offsets + variable_data)


def _event_record(event_id: int, message: str) -> bytes:
    """Encode a SecurityEvents row with tagged EventId (Long) and Message (Text)."""
    tagged_values = sorted(
        [
            (256, TAGFLD_HEADER(0), struct.pack("<i", event_id)),
            (258, TAGFLD_HEADER(0), message.encode("ascii")),
        ]
    )

    offset = len(tagged_values) * 4
    tag_array = bytearray()
    data = bytearray()
    for column_id, field_flags, payload in tagged_values:
        tag_value = column_id | ((0x4000 | offset) << 16)
        tag_array.extend(struct.pack("<I", tag_value))
        data.append(field_flags)
        data.extend(payload)
        offset += 1 + len(payload)

    return bytes([0, 127]) + struct.pack("<H", 4) + bytes(tag_array) + bytes(data)


def _node(key: bytes, data: bytes) -> tuple[bytes, int]:
    payload = struct.pack("<H", len(key) & 0x1FFF) + key + data
    return payload, 0


def _primary_key(identifier: int) -> bytes:
    return b"\x7f" + struct.pack(">I", (identifier ^ (1 << 31)) & 0xFFFFFFFF)


def _page(page_num: int, page_flags: int, nodes: list[tuple[bytes, int]], *, objid_fdp: int) -> bytearray:
    """Build one 4 KiB ESE page with a valid tag directory."""
    reserved = 1
    tag_count = reserved + len(nodes)
    page_data = bytearray()
    tag_entries: list[tuple[int, int, int]] = [(0, 0, 0)]

    for payload, flags in nodes:
        offset = len(page_data)
        page_data.extend(payload)
        tag_entries.append((offset, len(payload), flags))

    header = c_ese.PGHDR(
        pgnoPrev=0,
        pgnoNext=0,
        objidFDP=objid_fdp,
        cbFree=0,
        cbUncommittedFree=0,
        ibMicFree=len(page_data),
        itagState=(reserved << 12) | tag_count,
        fFlags=page_flags,
    ).dumps()

    page = bytearray(PAGE_SIZE)
    page[: len(header)] = header
    page[len(header) : len(header) + len(page_data)] = page_data

    for tag_num, (offset, size, flags) in enumerate(tag_entries):
        tag_offset = PAGE_SIZE - ((tag_num + 1) * 4)
        struct.pack_into("<H", page, tag_offset, size & 0x1FFF)
        struct.pack_into("<H", page, tag_offset + 2, (offset & 0x1FFF) | (flags << 13))

    return page


def build_scenario_image(
    target: Path,
    *,
    old_page_flags: Any = PAGE_FLAG.Leaf | PAGE_FLAG.NewRecordFormat,
    corrupt_old_page: bool = True,
) -> Path:
    """Write the scenario image: active page, readable old page and a damaged old page."""
    catalog_records = [
        _catalog_record(
            objid_table=OBJID_SECURITY_EVENTS,
            obj_type=1,
            coltyp_or_pgno=PAGE_ACTIVE,
            name="SecurityEvents",
        ),
        _catalog_record(
            objid_table=OBJID_SECURITY_EVENTS,
            obj_type=2,
            identifier=256,
            coltyp_or_pgno=JET_coltyp.Long.value,
            space_usage=4,
            flags=int(FIELDFLAG.NotNull),
            name="EventId",
        ),
        _catalog_record(
            objid_table=OBJID_SECURITY_EVENTS,
            obj_type=2,
            identifier=258,
            coltyp_or_pgno=JET_coltyp.Text.value,
            flags=int(FIELDFLAG.NotNull),
            pages_or_locale=CODEPAGE.ASCII.value,
            name="Message",
        ),
    ]
    catalog_nodes = [_node(struct.pack("<I", index), record) for index, record in enumerate(catalog_records)]

    active_nodes = [
        _node(_primary_key(100 + index), _event_record(event_id, message))
        for index, (event_id, message) in enumerate(ACTIVE_EVENTS)
    ]
    old_nodes = [
        _node(_primary_key(200 + index), _event_record(event_id, message))
        for index, (event_id, message) in enumerate(OLD_EVENTS)
    ]

    pages: dict[int, bytearray] = {
        PAGE_CATALOG: _page(
            PAGE_CATALOG,
            PAGE_FLAG.Root | PAGE_FLAG.Leaf | PAGE_FLAG.NewRecordFormat,
            catalog_nodes,
            objid_fdp=0,
        ),
        PAGE_ACTIVE: _page(
            PAGE_ACTIVE,
            PAGE_FLAG.Root | PAGE_FLAG.Leaf | PAGE_FLAG.NewRecordFormat,
            active_nodes,
            objid_fdp=OBJID_SECURITY_EVENTS,
        ),
        PAGE_OLD: _page(
            PAGE_OLD,
            old_page_flags,
            old_nodes,
            objid_fdp=OBJID_SECURITY_EVENTS,
        ),
    }

    if corrupt_old_page:
        bad_page = _page(
            PAGE_BAD,
            PAGE_FLAG.Leaf | PAGE_FLAG.NewRecordFormat,
            [_node(_primary_key(300), _event_record(999, "damaged-old-segment"))],
            objid_fdp=OBJID_SECURITY_EVENTS,
        )
        # Tag number 1 (the first real node) declares a zero size while num != 0,
        # which the repository Tag parser rejects as a corrupt tag directory.
        struct.pack_into("<H", bad_page, PAGE_SIZE - 8, 0)
        pages[PAGE_BAD] = bad_page

    max_page = max(pages)
    data = bytearray((max_page + 2) * PAGE_SIZE)
    header = c_ese.DBFILEHDR(
        ulMagic=ulDAEMagic,
        ulVersion=0x620,
        ulDaeUpdateMajor=9,
        ulDaeUpdateMinor=0,
        cbPageSize=PAGE_SIZE,
    ).dumps()
    data[: len(header)] = header

    for page_num, page in pages.items():
        offset = (page_num + 1) * PAGE_SIZE
        data[offset : offset + PAGE_SIZE] = page

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(bytes(data))
    return target


def open_db(path: Path) -> ESE:
    return ESE(path.open("rb"))


def set_page_flags(path: Path, page_num: int, flags: int) -> None:
    """Patch the PGHDR fFlags field of a logical page in place (test-only)."""
    with path.open("r+b") as fh:
        fh.seek((page_num + 1) * PAGE_SIZE + PGHDR_FLAGS_OFFSET)
        fh.write(struct.pack("<I", flags))


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def scenario_path(tmp_path: Path) -> Path:
    return build_scenario_image(tmp_path / "security-events.edb")


def test_overlapping_event_ids_keep_separate_location_attributed_references(scenario_path: Path) -> None:
    db = open_db(scenario_path)
    report = attribute(db, event_column="EventId")

    assert report.active_event_ids == [4624, 4625, 4688]
    assert [event.values["Message"] for event in report.active] == [message for _, message in ACTIVE_EVENTS]
    assert [event.location.page for event in report.active] == [PAGE_ACTIVE] * 3
    assert [event.location.tag for event in report.active] == [1, 2, 3]
    assert [event.order for event in report.active] == [0, 1, 2]
    assert all(event.trusted and event.status == "active" for event in report.active)
    assert all(event.identity.table == "SecurityEvents" for event in report.active)

    old_refs = [reference for reference in report.references if reference.location.page == PAGE_OLD]
    assert [reference.event_id for reference in old_refs] == [4624, 4625, 4672]
    assert [reference.reference_id for reference in old_refs] == [
        "ref-p20-t1",
        "ref-p20-t2",
        "ref-p20-t3",
    ]
    assert all(reference.trusted is False for reference in old_refs)
    assert all(reference.adopted is False and reference.separate for reference in old_refs)
    assert all(reference.allocation == AllocationState.STALE_GENERATION for reference in old_refs)
    assert all(reference.identity.table == "SecurityEvents" for reference in old_refs)
    assert all(reference.identity.objid == OBJID_SECURITY_EVENTS for reference in old_refs)
    assert all(reference.identity.matched_by == "objid_fdp" for reference in old_refs)
    assert [reference.values["Message"] for reference in old_refs] == [message for _, message in OLD_EVENTS]

    assert report.overlapping_event_ids == [4624, 4625]
    active_4624, refs_4624 = report.by_event_id(4624)
    assert len(active_4624) == 1
    assert active_4624[0].location.page == PAGE_ACTIVE
    assert len(refs_4624) == 1
    assert refs_4624[0].location.page == PAGE_OLD
    assert refs_4624[0].overlaps_active is True
    assert refs_4624[0].shared_event_ids == (4624,)

    # The table/catalog interface exposes the same ordered active report.
    table_report = db.table("SecurityEvents").attribute_events()
    assert table_report.active_event_ids == [4624, 4625, 4688]
    assert [event.location.page for event in table_report.active] == [PAGE_ACTIVE] * 3

    # The ESE convenience entry point works as well.
    assert db.attribute(table="SecurityEvents", event_column="EventId").active_event_ids == [
        4624,
        4625,
        4688,
    ]


def test_damaged_old_page_is_isolated_from_active_pages(scenario_path: Path) -> None:
    db = open_db(scenario_path)
    report = attribute(db, event_column="EventId")

    fault_pages = {fault.page for fault in report.faults}
    assert PAGE_BAD in fault_pages
    bad_page = report.page_attribution(PAGE_BAD)
    assert bad_page is not None
    assert bad_page.readable is False
    assert bad_page.fault is not None
    assert "ValueError" in bad_page.fault

    # Independent active page and the readable old page are fully attributed.
    assert report.active_event_ids == [4624, 4625, 4688]
    assert [reference.event_id for reference in report.references if reference.location.page == PAGE_OLD] == [
        4624,
        4625,
        4672,
    ]
    assert not any(fault.page in (PAGE_CATALOG, PAGE_ACTIVE, PAGE_OLD) for fault in report.faults)
    assert report.page_attribution(PAGE_ACTIVE).allocation == AllocationState.ALLOCATED
    assert report.page_attribution(PAGE_OLD).allocation == AllocationState.STALE_GENERATION


def test_flag_recheck_reclassifies_old_page_but_keeps_locations_traceable(tmp_path: Path) -> None:
    path = build_scenario_image(tmp_path / "review.edb")
    before_hash = file_sha256(path)

    db_first = open_db(path)
    first = attribute(db_first, event_column="EventId")
    first_order = [(event.event_id, event.location.page, event.location.tag) for event in first.active]
    assert first_order == [(4624, PAGE_ACTIVE, 1), (4625, PAGE_ACTIVE, 2), (4688, PAGE_ACTIVE, 3)]

    # The reviewed page header now carries the Empty/deallocated marker while
    # retaining its tree/record-format bits and bytes.
    reviewed_flags = int(PAGE_FLAG.Empty) | int(PAGE_FLAG.Leaf) | int(PAGE_FLAG.NewRecordFormat)
    set_page_flags(path, PAGE_OLD, reviewed_flags)
    assert file_sha256(path) != before_hash

    db_second = open_db(path)
    second = attribute(db_second, event_column="EventId")

    # Proven new events keep their existing order and exact locations.
    assert [(event.event_id, event.location.page, event.location.tag) for event in second.active] == first_order
    assert second.active_event_ids == [4624, 4625, 4688]
    assert all(event.location.page == PAGE_ACTIVE for event in second.active)
    assert all(event.location.page != PAGE_OLD for event in second.active)

    # Old events are no longer presented as active; their separate references and
    # original locations remain available for re-query.
    old_refs = [reference for reference in second.references if reference.location.page == PAGE_OLD]
    assert [reference.reference_id for reference in old_refs] == [
        "ref-p20-t1",
        "ref-p20-t2",
        "ref-p20-t3",
    ]
    assert all(reference.allocation == AllocationState.DEALLOCATED for reference in old_refs)
    assert all(reference.trusted is False for reference in old_refs)
    assert [reference.event_id for reference in old_refs] == [4624, 4625, 4672]

    expected_messages = [message for _, message in OLD_EVENTS]
    for reference, message in zip(old_refs, expected_messages, strict=True):
        page_bytes = reference.read_page(db_second)
        assert len(page_bytes) == PAGE_SIZE
        assert message.encode("ascii") in page_bytes
        assert reference.verify_location(db_second) is True
        assert reference.location.read_tag_entry(db_second) != b""

    # The damaged segment still only produces an isolated fault.
    assert any(fault.page == PAGE_BAD for fault in second.faults)


def test_report_is_read_only_and_serializable(scenario_path: Path) -> None:
    before = file_sha256(scenario_path)
    db = open_db(scenario_path)
    report = attribute(db, event_column="EventId")
    after = file_sha256(scenario_path)
    assert before == after

    payload = report.as_dict()
    assert payload["counts"] == {
        "active": 3,
        "references": 3,
        "pages": len(report.pages),
        "faults": 1,
    }
    json_text = report.to_json()
    assert '"active"' in json_text
    assert "ref-p20-t1" in json_text

    text_report = report.render_text()
    assert "Active proven events" in text_report
    assert "Recycled references" in text_report
    assert "4624" in text_report


def test_builder_without_corrupt_page_has_no_page_faults(tmp_path: Path) -> None:
    path = build_scenario_image(tmp_path / "clean.edb", corrupt_old_page=False)
    db = open_db(path)
    report = attribute(db, event_column="EventId")
    assert report.faults == []
    assert report.active_event_ids == [4624, 4625, 4688]
    assert [r.event_id for r in report.references if r.location.page == PAGE_OLD] == [
        4624,
        4625,
        4672,
    ]
