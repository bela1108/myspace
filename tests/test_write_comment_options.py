import io
import random
import struct

import pytest

import pcapng.blocks as blocks
from pcapng import FileScanner, FileWriter

# SHB layout before the options: block type(4) + total length(4) + BOM(4) +
# version(4) + section length(8) = 24 bytes.
SHB_OPTIONS_OFFSET = 24


def _u32(raw, offset, endianness):
    return struct.unpack_from(endianness + "I", raw, offset)[0]


def _align4(size):
    return (size + 3) & ~3


def _read_raw_options(raw, start, end, endianness):
    """Read option headers/values/padding without trusting NUL terminators."""
    result = []
    offset = start
    while offset < end:
        assert offset + 4 <= end
        code, declared = struct.unpack_from(endianness + "HH", raw, offset)
        value_start = offset + 4
        value_end = value_start + declared
        padded_end = value_start + _align4(declared)
        assert padded_end <= end
        result.append(
            {
                "code": code,
                "declared": declared,
                "start": offset,
                "value_start": value_start,
                "value_end": value_end,
                "padded_end": padded_end,
                "value": raw[value_start:value_end],
                "padding": raw[value_end:padded_end],
            }
        )
        if code == 0:
            break
        offset = padded_end
    return result


def _read_shb_options(raw, endianness):
    assert _u32(raw, 0, endianness) == 0x0A0D0D0A
    total = _u32(raw, 4, endianness)
    assert total % 4 == 0
    assert total >= 28
    assert _u32(raw, total - 4, endianness) == total
    return total, _read_raw_options(raw, SHB_OPTIONS_OFFSET, total - 4, endianness)


UTF8_BOUNDARY_CASES = [
    ("", 0),
    ("\x00", 1),
    ("\x00\x00\x00", 3),
    ("\x7f", 1),
    ("\u0080", 2),
    ("\u07ff", 2),
    ("\u0800", 3),
    ("\ud7ff", 3),
    ("\ue000", 3),
    ("\uffff", 3),
    ("\U00010000", 4),
    ("\U0010ffff", 4),
    ("A\u0080\u0800\U00010000", 10),
    ("a" * 65535, 65535),
    ("\U0010ffff" * 16383, 65532),
]


@pytest.mark.parametrize("endianness", ["<", ">"])
@pytest.mark.parametrize("text,canonical_length", UTF8_BOUNDARY_CASES)
def test_comment_option_uses_utf8_byte_length(text, canonical_length, endianness):
    encoded = text.encode("utf-8")
    assert len(encoded) == canonical_length

    shb = blocks.SectionHeader(endianness=endianness, options={"opt_comment": text})
    stream = io.BytesIO()
    FileWriter(stream, shb)
    raw = stream.getvalue()

    total, options = _read_shb_options(raw, endianness)
    assert len(options) == 2
    comment, end_marker = options

    assert comment["code"] == 1
    assert comment["declared"] == canonical_length
    assert comment["value"] == encoded
    assert comment["padding"] == b"\x00" * ((-canonical_length) % 4)
    assert end_marker["code"] == 0
    assert end_marker["declared"] == 0
    assert end_marker["start"] == comment["padded_end"]

    options_size = 4 + _align4(canonical_length) + 4
    assert total == SHB_OPTIONS_OFFSET + options_size + 4

    stream.seek(0)
    read_blocks = list(FileScanner(stream))
    assert len(read_blocks) == 1
    assert read_blocks[0].options.get_all("opt_comment") == [text]
    assert read_blocks[0].options.get_raw("opt_comment") == encoded


COMMENT_LAYOUTS = [
    [("opt_comment", "\u20ac")],
    [
        ("opt_comment", "\u00e9"),
        ("shb_hardware", "hardware"),
        ("shb_os", "os"),
        ("shb_userappl", "app"),
    ],
    [
        ("shb_hardware", "hardware"),
        ("opt_comment", "\U0001f600"),
        ("shb_os", "os"),
        ("shb_userappl", "app"),
    ],
    [
        ("shb_hardware", "hardware"),
        ("shb_os", "os"),
        ("shb_userappl", "app"),
        ("opt_comment", "\U0010ffff"),
    ],
    [
        ("shb_hardware", "hardware"),
        ("opt_comment", ["\u00e9", "\u20ac", "\U0001f600"]),
        ("shb_os", "os"),
    ],
]

SHB_OPTION_CODES = {
    "opt_comment": 1,
    "shb_hardware": 2,
    "shb_os": 3,
    "shb_userappl": 4,
}


@pytest.mark.parametrize("endianness", ["<", ">"])
@pytest.mark.parametrize("layout", COMMENT_LAYOUTS)
def test_comment_option_in_multi_option_layouts(layout, endianness):
    shb = blocks.SectionHeader(endianness=endianness)
    expected = []
    for name, value in layout:
        values = value if isinstance(value, list) else [value]
        for item in values:
            shb.options.add(name, item)
            expected.append((SHB_OPTION_CODES[name], item))

    stream = io.BytesIO()
    FileWriter(stream, shb)
    raw = stream.getvalue()

    total, options = _read_shb_options(raw, endianness)
    assert [item["code"] for item in options[:-1]] == [code for code, _ in expected]

    expected_comment_values = []
    expected_options_size = 0
    for item, (code, value) in zip(options[:-1], expected):
        encoded = value.encode("utf-8")
        assert item["code"] == code
        assert item["declared"] == len(encoded)
        assert item["value"] == encoded
        assert item["padding"] == b"\x00" * ((-len(encoded)) % 4)
        expected_options_size += 4 + _align4(len(encoded))
        if code == 1:
            expected_comment_values.append(value)

    assert options[-1]["code"] == 0
    assert options[-1]["declared"] == 0
    assert expected_options_size + 4 == total - SHB_OPTIONS_OFFSET - 4

    stream.seek(0)
    read_blocks = list(FileScanner(stream))
    assert read_blocks[0].options.get_all("opt_comment") == expected_comment_values


def _fixed_seed_comment(seed=0x5EED):
    """Pick a small comment that needs padding, reproducibly."""
    # All candidates end in a multi-byte UTF-8 character and occupy 3 bytes,
    # so one padding byte separates the text from the following option/block.
    family = ["A\u0080", "\u20ac", "q\u07ff"]
    assert all(len(value.encode("utf-8")) % 4 == 3 for value in family)
    return random.Random(seed).choice(family)


@pytest.mark.parametrize("endianness", ["<", ">"])
def test_fixed_seed_comment_boundary_is_distinct_from_next_block(endianness):
    text = _fixed_seed_comment()
    assert text == "A\u0080"
    encoded = text.encode("utf-8")
    assert len(text) == 2
    assert len(encoded) == 3
    assert len(encoded) != len(text)

    shb = blocks.SectionHeader(endianness=endianness, options={"opt_comment": text})
    stream = io.BytesIO()
    writer = FileWriter(stream, shb)
    idb = shb.new_member(blocks.InterfaceDescription)
    writer.write_block(idb)
    raw = stream.getvalue()

    total, options = _read_shb_options(raw, endianness)
    comment, end_marker = options
    padding = b"\x00" * ((-len(encoded)) % 4)

    assert comment["value_start"] == SHB_OPTIONS_OFFSET + 4
    assert comment["value_end"] == 31
    assert comment["padded_end"] == 32
    assert comment["declared"] == 3
    assert comment["value"] == encoded
    assert comment["value"][-1] == encoded[-1]
    assert comment["padding"] == padding
    assert len(comment["padding"]) == 1
    assert comment["value_end"] == comment["value_start"] + 3
    assert end_marker["start"] == comment["padded_end"]
    assert total == comment["value_end"] + 1 + 4 + 4
    assert total == 40
    assert raw[30] == 0x80  # final byte of the trailing two-byte character
    assert raw[31] == 0x00  # padding, not part of the comment

    # The SHB trailer ends exactly where the next block's type field begins.
    assert _u32(raw, total - 4, endianness) == total
    assert _u32(raw, total, endianness) == 0x00000001
    assert raw[total : total + 4] == struct.pack(endianness + "I", 0x00000001)
    assert total % 4 == 0

    stream.seek(0)
    read_blocks = list(FileScanner(stream))
    assert read_blocks[0].options.get_raw("opt_comment") == encoded
    assert read_blocks[0].options["opt_comment"] == text
    assert isinstance(read_blocks[1], blocks.InterfaceDescription)
