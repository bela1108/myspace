"""
Endianness validation for reading and writing Mach-O headers.

The tests below build a minimal 64-bit Mach-O image
(``mach_header_64`` + ``LC_SYMTAB`` + ``LC_UUID``) from an explicit
field map, once in big-endian and once in little-endian form.  Both
variants are checked with the same set of structure assertions,
covering the symbol flags, the load-command boundaries and the
reserved header field, and are serialized back to bytes to validate
the write path.  No sample binaries are loaded; the fixture is
entirely synthetic.
"""

import struct
import sys

from macholib import mach_o
from macholib.ptypes import sizeof

if sys.version_info[:2] <= (2, 6):
    import unittest2 as unittest
else:
    import unittest

CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64E = 0x00000002

EXPECTED_FLAGS = (
    mach_o.MH_NOUNDEFS | mach_o.MH_DYLDLINK | mach_o.MH_TWOLEVEL | mach_o.MH_PIE
)

UUID_BYTES = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff"

HEADER_SIZE = sizeof(mach_o.mach_header_64)
LOAD_COMMAND_SIZE = sizeof(mach_o.load_command)
SYMTAB_SIZE = sizeof(mach_o.symtab_command)
UUID_SIZE = sizeof(mach_o.uuid_command)

SYMTAB_OFFSET = HEADER_SIZE
UUID_OFFSET = SYMTAB_OFFSET + LOAD_COMMAND_SIZE + SYMTAB_SIZE
FIXTURE_SIZE = UUID_OFFSET + LOAD_COMMAND_SIZE + UUID_SIZE

# Explicit field map of the fixture:
# (field name, evidence offset, struct format, expected value)
FIELD_MAP = (
    ("magic", 0x00, "I", mach_o.MH_MAGIC_64),
    ("cputype", 0x04, "i", CPU_TYPE_ARM64),
    ("cpusubtype", 0x08, "I", CPU_SUBTYPE_ARM64E),
    ("filetype", 0x0C, "I", mach_o.MH_EXECUTE),
    ("ncmds", 0x10, "I", 2),
    ("sizeofcmds", 0x14, "I", FIXTURE_SIZE - HEADER_SIZE),
    ("flags", 0x18, "I", EXPECTED_FLAGS),
    ("reserved", 0x1C, "I", 0),
    ("symtab.cmd", SYMTAB_OFFSET, "I", mach_o.LC_SYMTAB),
    ("symtab.cmdsize", SYMTAB_OFFSET + 4, "I", LOAD_COMMAND_SIZE + SYMTAB_SIZE),
    ("symtab.symoff", SYMTAB_OFFSET + 8, "I", 0x1000),
    ("symtab.nsyms", SYMTAB_OFFSET + 12, "I", 3),
    ("symtab.stroff", SYMTAB_OFFSET + 16, "I", 0x1030),
    ("symtab.strsize", SYMTAB_OFFSET + 20, "I", 0x40),
    ("uuid.cmd", UUID_OFFSET, "I", mach_o.LC_UUID),
    ("uuid.cmdsize", UUID_OFFSET + 4, "I", LOAD_COMMAND_SIZE + UUID_SIZE),
    ("uuid.uuid", UUID_OFFSET + 8, "16s", UUID_BYTES),
)


def build_fixture(endian):
    """
    Pack the field map into a synthetic Mach-O image using ``endian``
    ("<" for little-endian, ">" for big-endian).
    """
    data = bytearray(FIXTURE_SIZE)
    for _name, offset, fmt, value in FIELD_MAP:
        struct.pack_into(endian + fmt, data, offset, value)
    return bytes(data)


def opposite(endian):
    return {"<": ">", ">": "<"}[endian]


def first_wrong_endian_field(data, endian):
    """
    Return (name, offset, value) of the first field whose value comes
    out wrong when the fixture is read with the opposite byte order.

    The magic word is skipped: it is the endianness discriminator
    itself, not payload.
    """
    wrong = opposite(endian)
    for name, offset, fmt, expected in FIELD_MAP:
        if name == "magic":
            continue
        size = struct.calcsize(fmt)
        (actual,) = struct.unpack(wrong + fmt, data[offset : offset + size])  # noqa: E203
        if actual != expected:
            return name, offset, actual
    return None


class FixtureAssertions(object):
    """
    Shared structure assertions, run identically against the
    big-endian and the little-endian variant of the fixture.
    """

    def assert_fixture(self, data, endian):
        # 1. every field of the explicit field map decodes as expected
        for name, offset, fmt, expected in FIELD_MAP:
            size = struct.calcsize(fmt)
            (actual,) = struct.unpack(
                endian + fmt, data[offset : offset + size]  # noqa: E203
            )
            self.assertEqual(
                actual,
                expected,
                "field %s at evidence offset 0x%02x" % (name, offset),
            )

        # 2. the magic word, always read big-endian, selects the variant
        (magic_as_read,) = struct.unpack(">I", data[:4])
        expected_magic = {
            ">": mach_o.MH_MAGIC_64,
            "<": mach_o.MH_CIGAM_64,
        }[endian]
        self.assertEqual(magic_as_read, expected_magic)

        kw = {"_endian_": endian}

        # 3. header: symbol flags and the reserved field
        header = mach_o.mach_header_64.from_str(data[:HEADER_SIZE], **kw)
        self.assertEqual(header.ncmds, 2)
        self.assertEqual(header.sizeofcmds, FIXTURE_SIZE - HEADER_SIZE)
        self.assertEqual(header.flags, EXPECTED_FLAGS)
        for flag in (
            mach_o.MH_NOUNDEFS,
            mach_o.MH_DYLDLINK,
            mach_o.MH_TWOLEVEL,
            mach_o.MH_PIE,
        ):
            self.assertTrue(
                header.flags & flag,
                "missing symbol flag %s" % (mach_o.MH_FLAGS_NAMES[flag],),
            )
        self.assertEqual(header.reserved, 0, "reserved field must be zero")

        # 4. load-command boundaries: commands are contiguous, start
        #    right after the header and exactly cover sizeofcmds
        commands = []
        offset = HEADER_SIZE
        for _index in range(header.ncmds):
            lc = mach_o.load_command.from_str(
                data[offset : offset + LOAD_COMMAND_SIZE], **kw  # noqa: E203
            )
            commands.append((offset, lc))
            offset += lc.cmdsize
        self.assertEqual(offset, FIXTURE_SIZE)
        self.assertEqual(offset - HEADER_SIZE, header.sizeofcmds)
        self.assertEqual(
            [off for off, _lc in commands], [SYMTAB_OFFSET, UUID_OFFSET]
        )
        self.assertEqual(
            [lc.cmdsize for _off, lc in commands],
            [LOAD_COMMAND_SIZE + SYMTAB_SIZE, LOAD_COMMAND_SIZE + UUID_SIZE],
        )

        # 5. symbol-table markers of the LC_SYMTAB command
        symtab_offset, symtab_lc = commands[0]
        uuid_offset, uuid_lc = commands[1]
        self.assertEqual(symtab_lc.cmd, mach_o.LC_SYMTAB)
        symtab = mach_o.symtab_command.from_str(
            data[
                symtab_offset + LOAD_COMMAND_SIZE : symtab_offset  # noqa: E203
                + LOAD_COMMAND_SIZE
                + SYMTAB_SIZE
            ],
            **kw
        )
        self.assertEqual(symtab.nsyms, 3)
        self.assertEqual(symtab.symoff, 0x1000)
        self.assertEqual(symtab.stroff, 0x1030)
        self.assertEqual(symtab.strsize, 0x40)
        self.assertEqual(
            symtab.stroff, symtab.symoff + symtab.nsyms * sizeof(mach_o.nlist_64)
        )

        self.assertEqual(uuid_lc.cmd, mach_o.LC_UUID)
        uuid_cmd = mach_o.uuid_command.from_str(
            data[
                uuid_offset + LOAD_COMMAND_SIZE : uuid_offset  # noqa: E203
                + LOAD_COMMAND_SIZE
                + UUID_SIZE
            ],
            **kw
        )
        self.assertEqual(uuid_cmd.uuid, UUID_BYTES)

        # 6. write path: serializing with the same endianness must
        #    reproduce the evidence bytes exactly
        self.assertEqual(header.to_str(), data[:HEADER_SIZE])
        self.assertEqual(
            symtab_lc.to_str() + symtab.to_str(), data[SYMTAB_OFFSET:UUID_OFFSET]
        )
        self.assertEqual(
            uuid_lc.to_str() + uuid_cmd.to_str(), data[UUID_OFFSET:]
        )
        self.assertEqual(
            header.to_str()
            + symtab_lc.to_str()
            + symtab.to_str()
            + uuid_lc.to_str()
            + uuid_cmd.to_str(),
            data,
        )


class TestEndianFixtures(FixtureAssertions, unittest.TestCase):
    def test_big_endian_fixture(self):
        self.assert_fixture(build_fixture(">"), ">")

    def test_little_endian_fixture(self):
        self.assert_fixture(build_fixture("<"), "<")

    def test_variants_parse_to_equal_structures(self):
        be_header = mach_o.mach_header_64.from_str(
            build_fixture(">")[:HEADER_SIZE], _endian_=">"
        )
        le_header = mach_o.mach_header_64.from_str(
            build_fixture("<")[:HEADER_SIZE], _endian_="<"
        )
        self.assertEqual(be_header, le_header)

    def test_first_field_read_with_wrong_endianness(self):
        for endian in ("<", ">"):
            data = build_fixture(endian)
            found = first_wrong_endian_field(data, endian)
            self.assertIsNotNone(found)
            name, offset, actual = found
            self.assertEqual(
                (name, offset),
                ("cputype", 0x04),
                "first field read with the wrong endianness: %s at "
                "evidence offset 0x%02x (value 0x%08x)" % (name, offset, actual),
            )
            header = mach_o.mach_header_64.from_str(
                data[:HEADER_SIZE], _endian_=opposite(endian)
            )
            self.assertEqual(header.cputype, 0x0C000001)


if __name__ == "__main__":
    unittest.main()

