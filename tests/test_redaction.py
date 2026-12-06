import hashlib
import io

import pytest

from pcapng import FileScanner, FileWriter, RedactionIndex, redact_pcapng
from pcapng import blocks
from pcapng.exceptions import PcapngStrictnessWarning
from pcapng.strictness import Strictness, set_strictness


def build_capture():
    source = io.BytesIO()

    first_section = blocks.SectionHeader(
        options={"opt_comment": "section secret", "shb_os": "linux"}
    )
    first_interface = first_section.new_member(
        blocks.InterfaceDescription,
        options={"if_name": "eth0", "opt_comment": "interface secret"},
    )
    first_second_interface = first_section.new_member(
        blocks.InterfaceDescription, options={"if_name": "eth1"}
    )
    writer = FileWriter(source, first_section)

    first_packet = first_section.new_member(
        blocks.EnhancedPacket,
        interface_id=0,
        packet_data=b"sensitive-payload-one",
        options={"opt_comment": "case note", "epb_dropcount": 1},
    )
    first_packet.options.add("custom_bytes_safe", (4242, b"internal annotation"))
    writer.write_block(first_packet)

    second_packet = first_section.new_member(
        blocks.EnhancedPacket,
        interface_id=1,
        packet_data=b"sensitive-payload-two",
    )
    second_packet.options.add("epb_hash", (0, b"payload hash"))
    writer.write_block(second_packet)

    second_section = blocks.SectionHeader(endianness=">")
    second_section_interface = second_section.new_member(
        blocks.InterfaceDescription, options={"if_name": "wan0"}
    )
    writer.write_block(second_section)

    third_packet = second_section.new_member(
        blocks.EnhancedPacket,
        interface_id=0,
        packet_data=b"sensitive-payload-three",
    )
    writer.write_block(third_packet)

    simple_packet = second_section.new_member(
        blocks.SimplePacket, packet_data=b"sensitive-payload-four"
    )
    writer.write_block(simple_packet)

    assert first_interface.interface_id == 0
    assert first_second_interface.interface_id == 1
    assert second_section_interface.interface_id == 0
    source.seek(0)
    return source, [first_packet, second_packet, third_packet, simple_packet]


def test_redaction_separates_public_preview_and_index():
    source, original_packets = build_capture()
    target = io.BytesIO()
    index_stream = io.StringIO()

    index = redact_pcapng(source, target, index_stream)

    target.seek(0)
    public_blocks = list(FileScanner(target))
    public_packets = [
        block for block in public_blocks if isinstance(block, blocks.EnhancedPacket)
    ]

    assert [type(block).__name__ for block in public_blocks] == [
        "SectionHeader",
        "InterfaceDescription",
        "InterfaceDescription",
        "EnhancedPacket",
        "EnhancedPacket",
        "SectionHeader",
        "InterfaceDescription",
        "EnhancedPacket",
        "EnhancedPacket",
    ]
    assert [packet.packet_data for packet in public_packets] == [b""] * 4
    assert [packet.captured_len for packet in public_packets] == [0] * 4
    assert [packet.packet_len for packet in public_packets] == [
        len(packet.packet_data) for packet in original_packets
    ]
    assert [packet.interface_id for packet in public_packets] == [0, 1, 0, 0]
    assert public_packets[3].timestamp_high == 0
    assert public_packets[3].timestamp_low == 0

    public_data = target.getvalue()
    assert b"sensitive-payload" not in public_data
    assert b"section secret" not in public_data
    assert b"interface secret" not in public_data
    assert b"case note" not in public_data
    assert b"internal annotation" not in public_data
    assert b"payload hash" not in public_data
    assert public_blocks[0].options["shb_os"] == "linux"
    assert public_blocks[1].options["if_name"] == "eth0"
    assert public_blocks[2].options["if_name"] == "eth1"
    assert public_blocks[5].endianness == ">"
    assert public_blocks[6].options["if_name"] == "wan0"
    assert public_packets[0].options["epb_dropcount"] == 1

    reopened_index = RedactionIndex.loads(index_stream.getvalue())
    assert [entry["public_packet_number"] for entry in reopened_index.entries] == [
        1,
        2,
        3,
        4,
    ]
    assert [entry["original_packet_number"] for entry in reopened_index.entries] == [
        1,
        2,
        1,
        2,
    ]
    assert [
        entry["original_global_packet_number"]
        for entry in reopened_index.entries
    ] == [1, 2, 3, 4]
    assert [entry["section_number"] for entry in reopened_index.entries] == [
        1,
        1,
        2,
        2,
    ]
    assert [entry["digest"] for entry in reopened_index.entries] == [
        hashlib.sha256(packet.packet_data).hexdigest()
        for packet in original_packets
    ]
    annotations = reopened_index.entries[0]["annotations"]
    assert annotations["opt_comment"] == ["case note"]
    assert annotations["custom_bytes_safe"] == [(4242, b"internal annotation")]
    assert index.algorithm == "sha256"


def test_reopened_index_finds_original_packet_and_digest():
    source, original_packets = build_capture()
    target = io.BytesIO()
    index = redact_pcapng(source, target)

    digest = hashlib.sha256(original_packets[1].packet_data).hexdigest()
    entry = index.by_digest(digest)[0]
    assert entry["public_packet_number"] == 2
    assert entry["original_packet_number"] == 2
    assert entry["section_number"] == 1

    source.seek(0)
    found_packet = index.find_original_packet(source, 4)
    assert found_packet.packet_data == b"sensitive-payload-four"

    source.seek(0)
    found_by_entry = redact_pcapng.__globals__["find_original_packet"](source, entry)
    assert found_by_entry is not original_packets[1]
    assert found_by_entry.packet_data == original_packets[1].packet_data


def test_empty_packet_data_can_be_encoded_and_reread():
    section = blocks.SectionHeader()
    section.new_member(blocks.InterfaceDescription)
    stream = io.BytesIO()
    writer = FileWriter(stream, section)
    packet = section.new_member(
        blocks.EnhancedPacket, packet_data=b"", packet_len=0
    )
    writer.write_block(packet)

    stream.seek(0)
    reread_packet = list(FileScanner(stream))[-1]
    assert reread_packet.packet_data == b""
    assert reread_packet.captured_len == 0


def test_obsolete_packet_is_normalized_without_losing_index_location():
    section = blocks.SectionHeader()
    section.new_member(blocks.InterfaceDescription)
    source = io.BytesIO()
    writer = FileWriter(source, section)
    obsolete_packet = section.new_member(
        blocks.ObsoletePacket,
        drops_count=3,
        packet_data=b"obsolete-sensitive-payload",
    )
    obsolete_packet.options.add("pack_hash", (0, b"obsolete payload hash"))
    set_strictness(Strictness.WARN)
    try:
        with pytest.warns(PcapngStrictnessWarning, match="obsolete"):
            writer.write_block(obsolete_packet)
    finally:
        set_strictness(Strictness.FORBID)
    source.seek(0)

    target = io.BytesIO()
    index = redact_pcapng(source, target)

    target.seek(0)
    public_packet = list(FileScanner(target))[-1]
    assert type(public_packet) is blocks.EnhancedPacket
    assert public_packet.packet_data == b""
    assert b"obsolete payload hash" not in target.getvalue()
    assert index.entries[0]["original_block_type"] == blocks.ObsoletePacket.magic_number
    assert index.entries[0]["original_packet_number"] == 1
    assert index.entries[0]["public_packet_number"] == 1
