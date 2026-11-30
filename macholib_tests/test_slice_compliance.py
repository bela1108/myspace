"""
Tests for macholib.slice_compliance using plain handcrafted fixtures.

Every Mach-O binary below is assembled byte-by-byte with struct.pack; no
compiler or external toolchain is involved.  The central fixture is a fat
binary whose slices deliberately cover every report status, so the
generated compliance report contains gaps on purpose.
"""

import contextlib
import hashlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest

from macholib import mach_o, slice_compliance

CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C
CPU_TYPE_POWERPC64 = 0x01000012

MH_EXECUTE = 0x2

LIBSYSTEM = "/usr/lib/libSystem.B.dylib"
LIBFOO = "/usr/lib/libFoo.dylib"
LIBBAR = "/usr/lib/libBar.dylib"

TEST_UUID = bytes(range(16))


def _pack_version(major, minor, patch):
    return (major << 16) | (minor << 8) | patch


def lc_load_dylib(name, cmd=mach_o.LC_LOAD_DYLIB, current=(1, 2, 3),
                  compatibility=(1, 0, 0)):
    encoded = name.encode("utf-8") + b"\x00"
    cmdsize = 24 + len(encoded)
    cmdsize += (-cmdsize) % 8
    payload = struct.pack(
        ">IIIIII",
        cmd,
        cmdsize,
        24,  # name offset: sizeof(load_command) + sizeof(dylib_command)
        0,  # timestamp
        _pack_version(*current),
        _pack_version(*compatibility),
    )
    payload += encoded
    payload += b"\x00" * (cmdsize - len(payload))
    return payload


def lc_build_version(platform, minos, sdk):
    return struct.pack(
        ">IIIIII",
        mach_o.LC_BUILD_VERSION,
        24,
        platform,
        _pack_version(*minos),
        _pack_version(*sdk),
        0,  # ntools
    )


def lc_version_min_macosx(version, sdk):
    return struct.pack(
        ">IIII",
        mach_o.LC_VERSION_MIN_MACOSX,
        16,
        _pack_version(*version),
        _pack_version(*sdk),
    )


def lc_uuid(uuid_bytes=TEST_UUID):
    return struct.pack(">II16s", mach_o.LC_UUID, 24, uuid_bytes)


def thin_macho(cputype, load_commands, cpusubtype=0):
    sizeofcmds = sum(len(lc) for lc in load_commands)
    header = struct.pack(
        ">IIIIIIII",
        mach_o.MH_MAGIC_64,
        cputype,
        cpusubtype,
        MH_EXECUTE,
        len(load_commands),
        sizeofcmds,
        0,
        0,
    )
    return header + b"".join(load_commands)


def fat_macho(slices):
    """Assemble a fat binary from (cputype, cpusubtype, data) slices."""
    nfat_arch = len(slices)
    offset = 8 + 20 * nfat_arch
    entries = []
    blobs = []
    for cputype, cpusubtype, data in slices:
        offset += (-offset) % 8
        entries.append(
            struct.pack(">IIIII", cputype, cpusubtype, offset, len(data), 3)
        )
        blobs.append((offset, data))
        offset += len(data)
    result = [struct.pack(">II", mach_o.FAT_MAGIC, nfat_arch)]
    result.extend(entries)
    position = 8 + 20 * nfat_arch
    for slice_offset, data in blobs:
        result.append(b"\x00" * (slice_offset - position))
        result.append(data)
        position = slice_offset + len(data)
    return b"".join(result)


@contextlib.contextmanager
def temporary_binary(data):
    fd, path = tempfile.mkstemp(suffix=".macho")
    try:
        with os.fdopen(fd, "wb") as fileobj:
            fileobj.write(data)
        yield path
    finally:
        os.unlink(path)


def make_thin_declared():
    return thin_macho(
        CPU_TYPE_X86_64,
        [
            lc_load_dylib(LIBSYSTEM, current=(1, 2, 3),
                          compatibility=(1, 0, 0)),
            lc_build_version(1, (10, 15, 0), (11, 1, 0)),
            lc_uuid(),
        ],
    )


def make_gapped_fat():
    """Fat binary covering declared, empty and uncollectable slices."""
    x86_64_slice = thin_macho(
        CPU_TYPE_X86_64,
        [
            lc_load_dylib(LIBSYSTEM),
            lc_load_dylib(LIBFOO, cmd=mach_o.LC_LOAD_WEAK_DYLIB,
                          current=(4, 5, 6), compatibility=(4, 0, 0)),
            lc_build_version(1, (10, 15, 0), (11, 1, 0)),
            lc_uuid(),
        ],
    )
    arm64_slice = thin_macho(CPU_TYPE_ARM64, [lc_uuid()])
    corrupt_slice = b"\xde\xad\xbe\xef" + b"\x00" * 28
    return fat_macho(
        [
            (CPU_TYPE_X86_64, 3, x86_64_slice),
            (CPU_TYPE_ARM64, 0, arm64_slice),
            (CPU_TYPE_POWERPC64, 0, corrupt_slice),
        ]
    )


class TestInspectBinary(unittest.TestCase):
    def test_thin_slice_declared(self):
        with temporary_binary(make_thin_declared()) as path:
            slices = slice_compliance.inspect_binary(path)
        self.assertEqual(len(slices), 1)
        (slice_report,) = slices
        self.assertEqual(slice_report.arch, "x86_64")
        self.assertEqual(slice_report.status, slice_compliance.STATUS_DECLARED)
        self.assertEqual(len(slice_report.dependencies), 1)
        dep = slice_report.dependencies[0]
        self.assertEqual(dep.name, LIBSYSTEM)
        self.assertEqual(dep.command, "LC_LOAD_DYLIB")
        self.assertEqual(dep.current_version, "1.2.3")
        self.assertEqual(dep.compatibility_version, "1.0.0")
        self.assertEqual(
            slice_report.build_metadata["build_version"],
            {"platform": "macOS", "minos": "10.15.0", "sdk": "11.1.0"},
        )
        self.assertEqual(slice_report.uuid, "".join("%02x" % c for c in range(16)))

    def test_version_min_metadata(self):
        data = thin_macho(
            CPU_TYPE_ARM64,
            [lc_load_dylib(LIBSYSTEM), lc_version_min_macosx((11, 0, 0), (11, 3, 0))],
        )
        with temporary_binary(data) as path:
            (slice_report,) = slice_compliance.inspect_binary(path)
        self.assertEqual(slice_report.arch, "arm64")
        self.assertEqual(
            slice_report.build_metadata["LC_VERSION_MIN_MACOSX"],
            {"version": "11.0.0", "sdk": "11.3.0"},
        )

    def test_gapped_fat_slice_statuses(self):
        with temporary_binary(make_gapped_fat()) as path:
            slices = slice_compliance.inspect_binary(path)
        by_arch = {s.arch: s for s in slices}
        self.assertEqual(
            by_arch["x86_64"].status, slice_compliance.STATUS_DECLARED
        )
        self.assertEqual(by_arch["arm64"].status, slice_compliance.STATUS_EMPTY)
        self.assertEqual(by_arch["arm64"].dependencies, [])
        self.assertEqual(
            by_arch["powerpc64"].status,
            slice_compliance.STATUS_EVIDENCE_NOT_COLLECTED,
        )
        self.assertIn("unknown Mach-O header magic", by_arch["powerpc64"].error)

    def test_inspection_is_read_only(self):
        with temporary_binary(make_gapped_fat()) as path:
            with open(path, "rb") as fileobj:
                digest_before = hashlib.sha256(fileobj.read()).hexdigest()
            slice_compliance.inspect_binary(path)
            slice_compliance.verify_scope(
                path,
                required_dependencies=[LIBSYSTEM],
                expected_arches=["x86_64"],
            )
            with open(path, "rb") as fileobj:
                digest_after = hashlib.sha256(fileobj.read()).hexdigest()
        self.assertEqual(digest_before, digest_after)


class TestComplianceReport(unittest.TestCase):
    def test_complete_report(self):
        with temporary_binary(make_thin_declared()) as path:
            report = slice_compliance.verify_scope(
                path, required_dependencies=[LIBSYSTEM]
            )
        self.assertTrue(report.is_complete)
        self.assertEqual(report.gaps(), [])
        self.assertEqual(report.certified_by(LIBSYSTEM), ["x86_64"])
        self.assertEqual(report.certification_matrix(), {LIBSYSTEM: ["x86_64"]})
        text = report.format_text()
        self.assertIn("Result: COMPLETE", text)
        self.assertIn("CERTIFIED", text)

    def test_gapped_report_distinguishes_gap_kinds(self):
        with temporary_binary(make_gapped_fat()) as path:
            report = slice_compliance.verify_scope(
                path,
                required_dependencies=[LIBSYSTEM, LIBFOO, LIBBAR],
                expected_arches=["x86_64", "arm64", "powerpc64", "i386"],
            )
        self.assertFalse(report.is_complete)

        # A dependency can be traced to the exact architecture that
        # certified it.
        self.assertEqual(report.certified_by(LIBSYSTEM), ["x86_64"])
        self.assertEqual(report.certified_by(LIBFOO), ["x86_64"])
        self.assertEqual(report.certified_by(LIBBAR), [])

        gaps = report.gaps()
        self.assertEqual(len(gaps), 3)
        self.assertTrue(any("powerpc64" in g and "evidence page" in g
                            for g in gaps))
        self.assertTrue(any("i386" in g and "no slice" in g for g in gaps))
        self.assertTrue(any(LIBBAR in g and "not certified" in g for g in gaps))

        statuses = {s.arch: s.status for s in report.slices}
        self.assertEqual(statuses["arm64"], slice_compliance.STATUS_EMPTY)
        self.assertEqual(statuses["i386"], slice_compliance.STATUS_ARCH_MISSING)

        text = report.format_text()
        self.assertIn("arch_missing", text)
        self.assertIn("evidence_not_collected", text)
        self.assertIn("UNCERTIFIED", text)
        self.assertIn("Result: INCOMPLETE (3 gaps)", text)

    def test_empty_slice_is_not_a_gap(self):
        data = thin_macho(CPU_TYPE_ARM64, [lc_uuid()])
        with temporary_binary(data) as path:
            report = slice_compliance.verify_scope(path)
        self.assertTrue(report.is_complete)
        (slice_report,) = report.slices
        self.assertEqual(slice_report.status, slice_compliance.STATUS_EMPTY)

    def test_to_dict_is_json_serializable(self):
        with temporary_binary(make_gapped_fat()) as path:
            report = slice_compliance.verify_scope(
                path,
                required_dependencies=[LIBSYSTEM],
                expected_arches=["i386"],
            )
        payload = json.loads(json.dumps(report.to_dict()))
        self.assertTrue(payload["read_only"])
        self.assertFalse(payload["complete"])
        self.assertEqual(payload["certification"], {LIBSYSTEM: ["x86_64"]})
        self.assertEqual(len(payload["slices"]), 4)


class TestCommandLine(unittest.TestCase):
    def test_main_exit_codes(self):
        with temporary_binary(make_thin_declared()) as path:
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(
                    slice_compliance.main([path, "--require", LIBSYSTEM]), 0
                )
            self.assertIn("Result: COMPLETE", stdout.getvalue())
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(slice_compliance.main([path, "--json"]), 0)
            payload = json.loads(stdout.getvalue())
            self.assertTrue(payload["complete"])
        with temporary_binary(make_gapped_fat()) as path:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(
                    slice_compliance.main(
                        [path, "--require", LIBBAR, "--expect-arch", "i386"]
                    ),
                    1,
                )
                # Even without a scope the uncollectable slice is a gap.
                self.assertEqual(slice_compliance.main([path, "--json"]), 1)


if __name__ == "__main__":
    unittest.main()
