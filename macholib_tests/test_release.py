import hashlib
import json
import os
import shutil
import struct
import sys
import tempfile

from macholib.release import (
    Approval,
    ReleaseNote,
    audit_release,
    compare_releases,
)

if sys.version_info[:2] <= (2, 6):
    import unittest2 as unittest
else:
    import unittest


SLICE_SIZE = 0x2000
SECTION_SIZE = 80
SEGMENT_COMMAND_SIZE = 72
HEADER_SIZE = 32

SECTIONS = [
    ("__text", 0x800, 0x40, 0),
    ("__const", 0x900, 0x30, 0),
    ("__cstring", 0xA00, 0x20, 0),
    ("__bss", 0, 0x100, 0x1),
]

CPU_X86_64 = 0x01000007
CPU_ARM64 = 0x0100000C
MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19


def _payload(name, size):
    token = name.encode("ascii")
    return (token * ((size // len(token)) + 1))[:size]


def _section_specs():
    return {item[0]: item for item in SECTIONS}


def build_slice(cpu_type, order=None, offsets=None, contents=None):
    specs = _section_specs()
    order = order or [item[0] for item in SECTIONS]
    offsets = offsets or {}
    contents = contents or {}
    count = len(order)
    header = struct.pack(
        ">IIIIIIII",
        MH_MAGIC_64,
        cpu_type,
        0,
        2,
        1,
        SEGMENT_COMMAND_SIZE + count * SECTION_SIZE,
        0,
        0,
    )
    packed_sections = []
    for name in order:
        _, default_offset, size, flags = specs[name]
        offset = offsets.get(name, default_offset)
        packed_sections.append(
            struct.pack(
                ">16s16sQQIIIIIIII",
                name.encode("ascii"),
                b"__TEXT",
                0,
                size,
                offset,
                0,
                0,
                0,
                flags,
                0,
                0,
                0,
            )
        )
    segment = struct.pack(
        ">16sQQQQiiII",
        b"__TEXT",
        0,
        SLICE_SIZE,
        0,
        SLICE_SIZE,
        7,
        5,
        count,
        0,
    )
    load_commands = (
        struct.pack(">II", LC_SEGMENT_64, SEGMENT_COMMAND_SIZE + count * SECTION_SIZE)
        + segment
        + b"".join(packed_sections)
    )
    data = bytearray(SLICE_SIZE)
    data[:HEADER_SIZE] = header
    data[HEADER_SIZE : HEADER_SIZE + len(load_commands)] = load_commands
    for name in order:
        _, default_offset, size, flags = specs[name]
        if flags == 0x1:
            continue
        offset = offsets.get(name, default_offset)
        section_data = contents.get(name, _payload(name, size))
        if len(section_data) != size:
            raise ValueError("wrong payload size for %s" % (name,))
        data[offset : offset + size] = section_data
    return data


def build_fat(path, slices, offsets):
    fat = struct.pack(">II", 0xCAFEBABE, len(slices))
    for (cpu_type, cpu_subtype, data), offset in zip(slices, offsets):
        fat += struct.pack(">IIIII", cpu_type, cpu_subtype, offset, len(data), 12)
    size = max(offset + len(data) for (_, _, data), offset in zip(slices, offsets))
    blob = bytearray(size)
    blob[: len(fat)] = fat
    for (_, _, data), offset in zip(slices, offsets):
        blob[offset : offset + len(data)] = data
    with open(path, "wb") as fp:
        fp.write(blob)


def mutate_section_offset(path, slice_offset, section_index, new_offset):
    with open(path, "rb") as fp:
        blob = bytearray(fp.read())
    section_start = slice_offset + HEADER_SIZE + 8 + 64 + section_index * SECTION_SIZE
    offset_field = section_start + 48
    old_offset = struct.unpack_from(">I", blob, offset_field)[0]
    size = struct.unpack_from(">Q", blob, section_start + 40)[0]
    struct.pack_into(">I", blob, offset_field, new_offset)
    blob[slice_offset + new_offset : slice_offset + new_offset + size] = blob[
        slice_offset + old_offset : slice_offset + old_offset + size
    ]
    with open(path, "wb") as fp:
        fp.write(blob)


def mutate_section_size(path, slice_offset, section_index, new_size):
    with open(path, "rb") as fp:
        blob = bytearray(fp.read())
    section_start = slice_offset + HEADER_SIZE + 8 + 64 + section_index * SECTION_SIZE
    struct.pack_into(">Q", blob, section_start + 40, new_size)
    with open(path, "wb") as fp:
        fp.write(blob)


class TestReleaseAudit(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmpdir)

    def path(self, name):
        return os.path.join(self.tmpdir, name)

    def make_pair(self, after_offsets=None, after_order=None, after_contents=None):
        before = self.path("before.bin")
        after = self.path("after.bin")
        x86 = build_slice(CPU_X86_64)
        arm = build_slice(CPU_ARM64)
        build_fat(before, [(CPU_X86_64, 0, x86), (CPU_ARM64, 0, arm)], (0x1000, 0x4000))
        x86_after = build_slice(
            CPU_X86_64,
            order=after_order,
            offsets=after_offsets,
            contents=after_contents,
        )
        arm_after = build_slice(CPU_ARM64)
        build_fat(
            after,
            [(CPU_X86_64, 0, x86_after), (CPU_ARM64, 0, arm_after)],
            (0x1000, 0x4000),
        )
        return before, after

    def test_two_valid_slices_pass_and_expose_read_back_references(self):
        path = self.path("two-slices.bin")
        build_fat(
            path,
            [
                (CPU_X86_64, 0, build_slice(CPU_X86_64)),
                (CPU_ARM64, 0, build_slice(CPU_ARM64)),
            ],
            (0x1000, 0x4000),
        )
        note = ReleaseNote.from_macho(path)
        report = audit_release(path, note)

        self.assertTrue(report.ok)
        self.assertEqual(report.reopened_layout, [])
        self.assertEqual(report.reopened_content, [])
        self.assertEqual(report.content_changes, [])
        self.assertEqual(report.layout_adjustments, [])
        self.assertEqual(len(report.checks), len(SECTIONS) * 2)

        check = next(
            item for item in report.checks if item.key == "slice0:__TEXT,__const"
        )
        self.assertEqual(check.content, "pass")
        self.assertEqual(check.reference.file_offset, 0x1000 + 0x900)
        self.assertEqual(check.read(), _payload("__const", 0x30))
        self.assertEqual(
            check.observed.digest, hashlib.sha256(check.read()).hexdigest()
        )

        zero_fill = next(
            item for item in report.checks if item.key == "slice0:__TEXT,__bss"
        )
        self.assertTrue(zero_fill.zero_fill)
        self.assertEqual(zero_fill.content, "zero_fill")
        self.assertEqual(zero_fill.readback, "skipped")
        self.assertIsNone(zero_fill.reference.read())

    def test_moving_one_section_reopens_only_that_sections_layout_check(self):
        before, after = self.make_pair()
        note = ReleaseNote.from_macho(before)
        baseline = audit_release(before, note)
        self.assertTrue(baseline.ok)
        mutate_section_offset(after, 0x1000, 1, 0xB00)

        report = audit_release(after, note)
        self.assertFalse(report.ok)
        self.assertEqual(report.reopened_layout, ["slice0:__TEXT,__const"])
        self.assertEqual(report.reopened_content, [])
        self.assertEqual(report.layout_adjustments, ["slice0:__TEXT,__const"])
        self.assertEqual(report.content_changes, [])
        self.assertEqual(report.approved_content_changes, [])

        check = next(
            item for item in report.checks if item.key == "slice0:__TEXT,__const"
        )
        self.assertEqual(check.layout, "reopened")
        self.assertEqual(check.content, "pass")
        self.assertEqual(check.range, "pass")
        self.assertEqual(check.readback, "pass")
        self.assertEqual(check.observed.offset, 0xB00)
        self.assertEqual(check.reference.file_offset, 0x1000 + 0xB00)
        self.assertEqual(check.read(), _payload("__const", 0x30))
        self.assertIn("offset moved", check.layout_reasons)

        for other in report.checks:
            if other.slice.index == 1:
                self.assertEqual(other.layout, "pass")
                if not other.zero_fill:
                    self.assertEqual(other.content, "pass")

        summary = report.summary()
        self.assertIn("layout checks to reopen: slice0:__TEXT,__const", summary)
        self.assertNotIn("content checks to reopen", summary)

    def test_content_change_reopens_only_the_content_check(self):
        before, after = self.make_pair()
        note = ReleaseNote.from_macho(before)
        with open(after, "rb") as fp:
            blob = bytearray(fp.read())
        blob[0x1000 + 0x900 + 1] ^= 0xFF
        with open(after, "wb") as fp:
            fp.write(blob)

        report = audit_release(after, note)
        self.assertEqual(report.reopened_layout, [])
        self.assertEqual(report.reopened_content, ["slice0:__TEXT,__const"])
        self.assertEqual(report.content_changes, ["slice0:__TEXT,__const"])

        check = next(
            item for item in report.checks if item.key == "slice0:__TEXT,__const"
        )
        self.assertEqual(check.layout, "pass")
        self.assertEqual(check.content, "reopened")
        self.assertEqual(len(check.content_diff), 1)
        self.assertEqual(check.content_diff[0]["offset"], 0x900 + 1)
        self.assertEqual(check.content_diff[0]["size"], 1)
        self.assertEqual(check.content_diff[0]["file_offset"], 0x1000 + 0x900 + 1)

    def test_approved_content_change_is_separate_from_layout(self):
        before, after = self.make_pair(
            after_contents={"__const": b"X" * 0x30},
        )
        note = ReleaseNote.from_macho(before)
        digest = hashlib.sha256(b"X" * 0x30).hexdigest()
        note.add_digest("x86_64", "__TEXT", "__const", digest)

        report = audit_release(after, note)
        self.assertTrue(report.ok)
        self.assertEqual(report.reopened_layout, [])
        self.assertEqual(report.reopened_content, [])
        self.assertEqual(report.approved_content_changes, ["slice0:__TEXT,__const"])

        check = next(
            item for item in report.checks if item.key == "slice0:__TEXT,__const"
        )
        self.assertEqual(check.layout, "pass")
        self.assertEqual(check.content, "approved_change")

    def test_layout_approval_keeps_a_move_from_reopening(self):
        before, after = self.make_pair()
        note = ReleaseNote.from_macho(before)
        note.approvals.append(
            Approval(
                "packaging-move-1",
                arch="x86_64",
                segment="__TEXT",
                section="__const",
                kinds=["layout"],
            )
        )
        mutate_section_offset(after, 0x1000, 1, 0xB00)

        report = audit_release(after, note)
        self.assertTrue(report.ok)
        self.assertEqual(report.reopened_layout, [])
        self.assertEqual(report.reopened_content, [])
        check = next(
            item for item in report.checks if item.key == "slice0:__TEXT,__const"
        )
        self.assertEqual(check.layout, "approved")
        self.assertIn(
            "packaging-move-1", [item.identifier for item in check.approved_by]
        )

    def test_section_order_change_only_reopens_layout_checks(self):
        before, after = self.make_pair(
            after_order=("__text", "__cstring", "__const", "__bss")
        )
        note = ReleaseNote.from_macho(before)

        report = audit_release(after, note)
        self.assertEqual(report.reopened_content, [])
        self.assertEqual(
            sorted(report.reopened_layout),
            ["slice0:__TEXT,__const", "slice0:__TEXT,__cstring"],
        )
        for key in report.reopened_layout:
            check = next(item for item in report.checks if item.key == key)
            self.assertEqual(check.content, "pass")
            self.assertIn("section order changed", check.layout_reasons)

    def test_out_of_slice_range_is_reported(self):
        before, after = self.make_pair()
        note = ReleaseNote.from_macho(before)
        mutate_section_offset(after, 0x1000, 1, SLICE_SIZE - 0x10)

        report = audit_release(after, note)
        self.assertFalse(report.ok)
        check = next(
            item for item in report.checks if item.key == "slice0:__TEXT,__const"
        )
        self.assertEqual(check.range, "fail")
        self.assertTrue(check.issues)

    def test_zero_fill_change_is_listed_separately(self):
        before, after = self.make_pair()
        note = ReleaseNote.from_macho(before)
        mutate_section_size(after, 0x1000, 3, 0x200)

        report = audit_release(after, note)
        self.assertEqual(report.reopened_content, [])
        self.assertEqual(report.zero_fill_changes, ["slice0:__TEXT,__bss"])
        self.assertIn("slice0:__TEXT,__bss", report.reopened_layout)
        check = next(
            item for item in report.checks if item.key == "slice0:__TEXT,__bss"
        )
        self.assertEqual(check.content, "zero_fill")
        self.assertEqual(check.readback, "skipped")

    def test_container_alignment_change_does_not_look_like_content(self):
        before = self.path("before.bin")
        after = self.path("after.bin")
        x86 = build_slice(CPU_X86_64)
        arm = build_slice(CPU_ARM64)
        build_fat(before, [(CPU_X86_64, 0, x86), (CPU_ARM64, 0, arm)], (0x1000, 0x4000))
        build_fat(after, [(CPU_X86_64, 0, x86), (CPU_ARM64, 0, arm)], (0x2000, 0x5000))

        report = compare_releases(before, after)
        self.assertEqual(report.reopened_layout, [])
        self.assertEqual(report.reopened_content, [])
        self.assertEqual(report.content_changes, [])
        self.assertEqual(len(report.container_changes), 2)
        self.assertTrue(
            all(
                item["kind"] == "container_alignment"
                for item in report.container_changes
            )
        )
        self.assertFalse(report.ok)

        note = ReleaseNote()
        note.approvals.append(Approval("container-repack", kinds=["container"]))
        approved = compare_releases(before, after, approvals=note)
        self.assertTrue(approved.ok)
        self.assertTrue(
            all(
                item["approved_by"] == ["container-repack"]
                for item in approved.container_changes
            )
        )

    def test_slice_padding_change_is_container_evidence(self):
        before, after = self.make_pair()
        with open(after, "rb") as fp:
            blob = bytearray(fp.read())
        blob[0x1000 + 0x700] = 0x7F
        with open(after, "wb") as fp:
            fp.write(blob)

        report = compare_releases(before, after)
        self.assertEqual(report.reopened_layout, [])
        self.assertEqual(report.reopened_content, [])
        self.assertEqual(report.content_changes, [])
        self.assertEqual(len(report.container_changes), 1)
        change = report.container_changes[0]
        self.assertEqual(change["kind"], "slice_padding")
        self.assertEqual(change["after"]["offset"], 0x700)
        self.assertEqual(change["after"]["file_offset"], 0x1000 + 0x700)
        self.assertFalse(report.ok)

        note = ReleaseNote()
        note.approvals.append(Approval("padding-repack", kinds=["container"]))
        approved = compare_releases(before, after, approvals=note)
        self.assertTrue(approved.ok)
        self.assertEqual(
            approved.container_changes[0]["approved_by"], ["padding-repack"]
        )

    def test_compare_reports_moved_section_as_layout_only(self):
        before, after = self.make_pair()
        mutate_section_offset(after, 0x1000, 1, 0xB00)

        report = compare_releases(before, after)
        self.assertEqual(report.reopened_layout, ["slice0:__TEXT,__const"])
        self.assertEqual(report.reopened_content, [])
        self.assertEqual(report.content_changes, [])
        self.assertEqual(report.container_changes, [])
        check = next(
            item for item in report.checks if item.key == "slice0:__TEXT,__const"
        )
        self.assertEqual(check.layout, "reopened")
        self.assertEqual(check.content, "pass")

    def test_release_note_round_trip_keeps_order_and_ranges(self):
        path = self.path("two-slices.bin")
        build_fat(
            path,
            [
                (CPU_X86_64, 0, build_slice(CPU_X86_64)),
                (CPU_ARM64, 0, build_slice(CPU_ARM64)),
            ],
            (0x1000, 0x4000),
        )
        note = ReleaseNote.from_macho(path)
        raw = json.loads(json.dumps(note.to_dict()))
        loaded = ReleaseNote.from_mapping(raw)

        self.assertEqual(len(loaded.sections), len(note.sections))
        self.assertEqual(loaded.sections[1].arch, "x86_64")
        self.assertEqual(loaded.sections[1].fruits["order"], 1)
        report = audit_release(path, loaded)
        self.assertTrue(report.ok)


if __name__ == "__main__":
    unittest.main()
