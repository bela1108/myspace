import io

import pytest

import pcapng.blocks as blocks
from pcapng import FileScanner
from pcapng.attribution import (
    INTERFACE_ATTRIBUTION_OPTION,
    INTERFACE_HANDOFF_OPTION,
    SECTION_ATTRIBUTION_OPTION,
    set_interface_attribution,
    set_section_attribution,
    unpack_interface_attribution,
    unpack_interface_handoff,
    unpack_section_attribution,
)
from pcapng.exceptions import CorruptedFile, PcapngDumpError
from pcapng.utils import pack_timestamp_resolution
from pcapng.writer import write_pcapng


def _build_section(section_id, sensor_id, proven, tsresol):
    section = blocks.SectionHeader()
    set_section_attribution(section, section_id, sensor_id=sensor_id, proven=proven)

    interface = section.new_member(
        blocks.InterfaceDescription,
        options={"if_tsresol": pack_timestamp_resolution(10, tsresol)},
    )
    set_interface_attribution(
        interface,
        section_id,
        0,
        sensor_id=sensor_id,
        proven=proven,
    )

    packet = section.new_member(
        blocks.EnhancedPacket,
        interface_id=0,
        timestamp_high=0,
        timestamp_low=10,
        packet_data=b"packet",
    )
    return section, interface, packet


def test_attribution_survives_section_reordering_and_keeps_resolutions():
    first, first_interface, first_packet = _build_section(
        7, "sensor-a", True, 6
    )
    second, second_interface, second_packet = _build_section(
        12, "sensor-a", True, 9
    )

    unknown = second.new_member(
        blocks.InterfaceDescription,
        options={"if_name": "unknown-adapter"},
    )
    set_interface_attribution(
        unknown,
        12,
        unknown.interface_id,
        sensor_id=None,
        proven=False,
    )
    unknown_packet = second.new_member(
        blocks.EnhancedPacket,
        interface_id=unknown.interface_id,
        timestamp_high=0,
        timestamp_low=20,
        packet_data=b"unknown",
    )

    output = io.BytesIO()
    write_pcapng(
        output,
        [first, second],
        section_order=[12, 7],
        handoff_mappings=[
            {
                "from_section_id": 7,
                "from_interface_id": 0,
                "to_section_id": 12,
                "to_interface_id": 0,
            }
        ],
    )

    output.seek(0)
    scanner = FileScanner(output)
    scanned = list(scanner)

    assert isinstance(scanned[0], blocks.SectionHeader)
    assert unpack_section_attribution(
        scanned[0].options.get_raw(SECTION_ATTRIBUTION_OPTION)
    )["section_id"] == 12
    assert isinstance(scanned[5], blocks.SectionHeader)
    assert unpack_section_attribution(
        scanned[5].options.get_raw(SECTION_ATTRIBUTION_OPTION)
    )["section_id"] == 7

    first_handoff = unpack_interface_handoff(
        scanned[0].options.get_all_raw(INTERFACE_HANDOFF_OPTION)[0]
    )
    assert first_handoff == {
        "version": 1,
        "from_section_id": 7,
        "from_interface_id": 0,
        "to_section_id": 12,
        "to_interface_id": 0,
        "from_timestamp_resolution": pack_timestamp_resolution(10, 6),
        "to_timestamp_resolution": pack_timestamp_resolution(10, 9),
    }

    reordered_first = scanner.attribution_index.sections[7]
    reordered_second = scanner.attribution_index.sections[12]
    assert reordered_first["sensor_id"] == "sensor-a"
    assert reordered_second["sensor_id"] == "sensor-a"
    assert reordered_first["proven"] is True
    assert reordered_second["proven"] is True

    first_identity = scanner.attribution_index.interface_identity(7, 0)
    second_identity = scanner.attribution_index.interface_identity(12, 0)
    unknown_identity = scanner.attribution_index.interface_identity(12, 1)
    assert first_identity["timestamp_resolution"] == pack_timestamp_resolution(10, 6)
    assert second_identity["timestamp_resolution"] == pack_timestamp_resolution(10, 9)
    assert unknown_identity["sensor_id"] is None
    assert unknown_identity["proven"] is False

    packet_identities = [
        scanner.attribution_index.block_identity(block)
        for block in scanned
        if isinstance(block, blocks.EnhancedPacket)
    ]
    assert packet_identities == [
        {
            "section_id": 12,
            "interface_id": 0,
            "sensor_id": "sensor-a",
            "proven": True,
            "timestamp_resolution": pack_timestamp_resolution(10, 9),
        },
        {
            "section_id": 12,
            "interface_id": 1,
            "sensor_id": None,
            "proven": False,
            "timestamp_resolution": b"\x06",
        },
        {
            "section_id": 7,
            "interface_id": 0,
            "sensor_id": "sensor-a",
            "proven": True,
            "timestamp_resolution": pack_timestamp_resolution(10, 6),
        },
    ]

    assert first_packet.interface_id == 0
    assert second_packet.interface_id == 0
    assert unknown_packet.interface_id == 1


def test_same_local_interface_ids_remain_distinct_without_handoff():
    first, _, _ = _build_section(0, None, False, 6)
    second, _, _ = _build_section(1, None, False, 9)

    output = io.BytesIO()
    write_pcapng(output, [first, second])

    output.seek(0)
    scanner = FileScanner(output)
    list(scanner)

    assert scanner.attribution_index.interface_identity(0, 0) != (
        scanner.attribution_index.interface_identity(1, 0)
    )
    assert scanner.attribution_index.handoffs == []
    assert scanner.attribution_index.interface_identity(0, 0)["sensor_id"] is None
    assert scanner.attribution_index.interface_identity(1, 0)["sensor_id"] is None


def test_attribution_tlv_is_stable_across_section_endianness():
    little = blocks.SectionHeader(endianness="<")
    set_section_attribution(little, 1, "sensor-a", True)
    little_interface = little.new_member(
        blocks.InterfaceDescription,
        options={"if_tsresol": pack_timestamp_resolution(10, 6)},
    )
    set_interface_attribution(little_interface, 1, 0, "sensor-a", True)

    big = blocks.SectionHeader(endianness=">")
    set_section_attribution(big, 2, "sensor-a", True)
    big_interface = big.new_member(
        blocks.InterfaceDescription,
        options={"if_tsresol": pack_timestamp_resolution(10, 9)},
    )
    set_interface_attribution(big_interface, 2, 0, "sensor-a", True)

    output = io.BytesIO()
    write_pcapng(
        output,
        [little, big],
        section_order=[2, 1],
        handoff_mappings=[
            {
                "from_section_id": 1,
                "from_interface_id": 0,
                "to_section_id": 2,
                "to_interface_id": 0,
            }
        ],
    )

    output.seek(0)
    scanner = FileScanner(output)
    list(scanner)
    handoff = scanner.attribution_index.handoffs[0]
    assert handoff["from_timestamp_resolution"] == pack_timestamp_resolution(10, 6)
    assert handoff["to_timestamp_resolution"] == pack_timestamp_resolution(10, 9)
    assert scanner.attribution_index.interface_identity(1, 0)["sensor_id"] == (
        "sensor-a"
    )


def test_referenced_interface_without_idb_is_kept_unknown():
    section, _, _ = _build_section(5, "sensor-a", True, 6)
    orphan = section.new_member(
        blocks.EnhancedPacket,
        interface_id=42,
        timestamp_high=0,
        timestamp_low=1,
        packet_data=b"orphan",
    )

    output = io.BytesIO()
    section._write(output)
    orphan._write(output)

    output.seek(0)
    scanner = FileScanner(output)
    scanned = list(scanner)
    scanned_orphan = next(
        block
        for block in scanned
        if isinstance(block, blocks.EnhancedPacket)
        and block.interface_id == 42
    )
    with pytest.raises(KeyError):
        scanned_orphan.interface
    identity = scanner.attribution_index.block_identity(scanned_orphan)
    assert identity == {
        "section_id": 5,
        "interface_id": 42,
        "sensor_id": None,
        "proven": False,
        "timestamp_resolution": None,
    }


def test_attribution_options_are_standard_tlv_records():
    section, interface, _ = _build_section(3, "sensor", True, 6)
    output = io.BytesIO()
    write_pcapng(output, [section])

    output.seek(0)
    blocks = list(FileScanner(output))
    assert SECTION_ATTRIBUTION_OPTION in blocks[0].options
    assert INTERFACE_ATTRIBUTION_OPTION in blocks[1].options
    assert unpack_interface_attribution(
        blocks[1].options.get_raw(INTERFACE_ATTRIBUTION_OPTION)
    )["section_id"] == 3


def test_invalid_handoff_is_rejected_by_writer():
    first, _, _ = _build_section(0, "sensor-a", True, 6)
    second, _, _ = _build_section(1, "sensor-a", True, 9)

    with pytest.raises(PcapngDumpError, match=r"\(1, 9\)"):
        write_pcapng(
            io.BytesIO(),
            [first, second],
            handoff_mappings=[
                {
                    "from_section_id": 0,
                    "from_interface_id": 0,
                    "to_section_id": 1,
                    "to_interface_id": 9,
                }
            ],
        )


def test_section_order_must_cover_every_section_once():
    first, _, _ = _build_section(0, "sensor-a", True, 6)
    second, _, _ = _build_section(1, "sensor-a", True, 9)

    with pytest.raises(PcapngDumpError, match="every section once"):
        write_pcapng(io.BytesIO(), [first, second], section_order=[1])


def test_corrupted_attribution_record_is_rejected_on_read():
    section, _, _ = _build_section(0, "sensor-a", True, 6)
    section.options[SECTION_ATTRIBUTION_OPTION] = b"\x02\x00"
    output = io.BytesIO()
    with pytest.raises(PcapngDumpError, match="unsupported attribution record"):
        write_pcapng(output, [section])

    valid_output = io.BytesIO()
    valid_section, _, _ = _build_section(0, "sensor-a", True, 6)
    write_pcapng(valid_output, [valid_section])
    valid_output.seek(0)
    raw = bytearray(valid_output.getvalue())
    raw[raw.index(SECTION_ATTRIBUTION_OPTION.to_bytes(2, "little")) + 4] = 2
    output = io.BytesIO(bytes(raw))
    with pytest.raises(CorruptedFile, match="unsupported attribution record"):
        list(FileScanner(output))
