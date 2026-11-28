import contextlib
import json
import os
import struct
import sys
import tempfile

from macholib import mach_o
from macholib.acceptance import (
    ApprovalStore,
    Policy,
    Reference,
    accept,
    iter_references,
)
from macholib.macho_accept import main as accept_main

if sys.version_info[:2] <= (2, 6):
    import unittest2 as unittest
else:
    import unittest

CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C
MH_FILETYPE_EXECUTE = 0x2

LIB_SYSTEM = "/usr/lib/libSystem.B.dylib"
LIB_FONT = "@rpath/libFontProcessing.dylib"
LIB_ANALYTICS = "@rpath/libOptionalAnalytics.dylib"
LIB_ANALYTICS_V2 = "@rpath/libOptionalAnalytics2.dylib"
LIB_LANG = "@rpath/libLanguageResources.dylib"


def lc_dylib(cmd, name):
    payload = name.encode("utf-8") + b"\x00"
    cmdsize = 24 + len(payload)
    cmdsize += (-cmdsize) % 8
    command = struct.pack(">IIIIII", cmd, cmdsize, 24, 0, 0, 0)
    return command + payload.ljust(cmdsize - 24, b"\x00")


def thin_slice(cputype, load_commands):
    header = struct.pack(
        ">IIIIIIII",
        mach_o.MH_MAGIC_64,
        cputype,
        0,
        MH_FILETYPE_EXECUTE,
        len(load_commands),
        sum(len(command) for command in load_commands),
        0,
        0,
    )
    return header + b"".join(load_commands)


def fat_macho(slices):
    offset = 8 + 20 * len(slices)
    entries = []
    parts = []
    for cputype, data in slices:
        offset += (-offset) % 16
        entries.append((cputype, offset, len(data)))
        parts.append((offset, data))
        offset += len(data)

    result = bytearray()
    result += struct.pack(">II", mach_o.FAT_MAGIC, len(slices))
    for cputype, slice_offset, slice_size in entries:
        result += struct.pack(">IIIII", cputype, 0, slice_offset, slice_size, 4)
    for slice_offset, data in parts:
        result += b"\x00" * (slice_offset - len(result))
        result += data
    return bytes(result)


def make_slices(analytics_name=LIB_ANALYTICS):
    x86_64 = thin_slice(
        CPU_TYPE_X86_64,
        [
            lc_dylib(mach_o.LC_LOAD_DYLIB, LIB_SYSTEM),
            lc_dylib(mach_o.LC_LOAD_WEAK_DYLIB, LIB_FONT),
            lc_dylib(mach_o.LC_LOAD_WEAK_DYLIB, analytics_name),
            lc_dylib(mach_o.LC_LOAD_DYLIB, LIB_LANG),
        ],
    )
    arm64 = thin_slice(
        CPU_TYPE_ARM64,
        [
            lc_dylib(mach_o.LC_LOAD_DYLIB, LIB_SYSTEM),
            lc_dylib(mach_o.LC_LOAD_DYLIB, LIB_FONT),
            lc_dylib(mach_o.LC_LOAD_DYLIB, LIB_LANG),
        ],
    )
    return [(CPU_TYPE_X86_64, x86_64), (CPU_TYPE_ARM64, arm64)]


@contextlib.contextmanager
def temporary_macho(slices):
    fd, path = tempfile.mkstemp(suffix=".macho")
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(fat_macho(slices))
        yield path
    finally:
        os.unlink(path)


def make_policy(extra_linkage=()):
    linkage = [
        {"arch": "*", "category": "strong", "name": LIB_SYSTEM},
        {"arch": "*", "category": "strong", "name": LIB_LANG},
        {"arch": "arm64", "category": "strong", "name": LIB_FONT},
        {"arch": "x86_64", "category": "weak", "name": LIB_FONT},
        {"arch": "x86_64", "category": "weak", "name": LIB_ANALYTICS},
    ]
    linkage.extend(extra_linkage)
    return Policy.from_dict(
        {
            "linkage": linkage,
            "features": [
                {
                    "name": "font-processing",
                    "arch": "arm64",
                    "requires": [LIB_FONT],
                },
                {
                    "name": "font-processing",
                    "arch": "x86_64",
                    "requires": [LIB_FONT],
                    "allow_weak": True,
                },
                {
                    "name": "language-resources",
                    "arch": "*",
                    "requires": [LIB_LANG],
                },
            ],
        }
    )


def make_approvals(references, policy):
    store = ApprovalStore()
    for reference in references:
        store.approve(reference.key)
    for arch in ("arm64", "x86_64"):
        for rule in policy.features_for(arch):
            store.approve(rule.key(arch))
    return store


def findings_for(report, feature):
    return [
        finding
        for finding in report.feature_findings
        if finding.rule.name == feature
    ]


class TestAcceptance(unittest.TestCase):
    def test_iter_references_reads_every_slice(self):
        with temporary_macho(make_slices()) as path:
            references = sorted(
                iter_references(path),
                key=lambda ref: (ref.arch, ref.category, ref.name),
            )
        self.assertEqual(
            references,
            [
                Reference("arm64", "strong", LIB_SYSTEM),
                Reference("arm64", "strong", LIB_FONT),
                Reference("arm64", "strong", LIB_LANG),
                Reference("x86_64", "strong", LIB_SYSTEM),
                Reference("x86_64", "strong", LIB_LANG),
                Reference("x86_64", "weak", LIB_FONT),
                Reference("x86_64", "weak", LIB_ANALYTICS),
            ],
        )

    def test_accept_two_slices(self):
        policy = make_policy()
        with temporary_macho(make_slices()) as path:
            references = list(iter_references(path))
            approvals = make_approvals(references, policy)
            report = accept(path, policy, approvals)

        self.assertTrue(report.ok, report.violations)
        self.assertEqual(report.unapproved_references, [])
        self.assertEqual(report.unsigned_references, [])
        for finding in report.feature_findings:
            self.assertTrue(finding.satisfied, finding)
            self.assertTrue(finding.approved, finding)

    def test_unapproved_weak_dependency_is_rejected(self):
        policy = make_policy()
        policy.linkage = [
            rule for rule in policy.linkage if rule.name != LIB_ANALYTICS
        ]
        with temporary_macho(make_slices()) as path:
            report = accept(path, policy)

        self.assertFalse(report.ok)
        self.assertEqual(
            report.unapproved_references,
            [Reference("x86_64", "weak", LIB_ANALYTICS)],
        )
        self.assertEqual(len(report.violations), 1)
        self.assertIn("weak", report.violations[0])
        self.assertIn(LIB_ANALYTICS, report.violations[0])

    def test_missing_language_resources_breaks_feature(self):
        slices = make_slices()
        arm64 = thin_slice(
            CPU_TYPE_ARM64,
            [
                lc_dylib(mach_o.LC_LOAD_DYLIB, LIB_SYSTEM),
                lc_dylib(mach_o.LC_LOAD_DYLIB, LIB_FONT),
            ],
        )
        slices[1] = (CPU_TYPE_ARM64, arm64)
        with temporary_macho(slices) as path:
            report = accept(path, make_policy())

        self.assertFalse(report.ok)
        language = findings_for(report, "language-resources")
        self.assertEqual(
            [(finding.arch, finding.available) for finding in language],
            [("arm64", False), ("x86_64", True)],
        )
        self.assertTrue(
            any("language-resources" in text for text in report.violations)
        )

    def test_weak_dependency_change_keeps_language_resource_approval(self):
        policy = make_policy(
            extra_linkage=[
                {"arch": "x86_64", "category": "weak", "name": LIB_ANALYTICS_V2},
            ]
        )

        with temporary_macho(make_slices()) as path:
            references = list(iter_references(path))
            approvals = make_approvals(references, policy)
            report = accept(path, policy, approvals)
            self.assertTrue(report.ok, report.violations)

        # The build team modifies one weak dependency; its independent
        # sign-off no longer covers the new install name.
        with temporary_macho(make_slices(analytics_name=LIB_ANALYTICS_V2)) as path:
            report = accept(path, policy, approvals)

        self.assertFalse(report.ok)
        self.assertEqual(
            report.unsigned_references,
            [Reference("x86_64", "weak", LIB_ANALYTICS_V2)],
        )
        self.assertEqual(len(report.violations), 1)
        self.assertIn(LIB_ANALYTICS_V2, report.violations[0])

        # The independent approval of the language resources feature
        # is not affected by the weak dependency change.
        language = findings_for(report, "language-resources")
        self.assertEqual(len(language), 2)
        for finding in language:
            self.assertTrue(finding.satisfied, finding)
            self.assertTrue(finding.approved, finding)
        self.assertFalse(
            any("language-resources" in text for text in report.violations)
        )

    def test_approval_store_roundtrip(self):
        with temporary_macho(make_slices()) as path:
            references = list(iter_references(path))
        store = make_approvals(references, make_policy())

        fd, filename = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            store.save(filename)
            loaded = ApprovalStore.load(filename)
        finally:
            os.unlink(filename)
        self.assertEqual(loaded.approved, store.approved)

    def test_command_line(self):
        policy = make_policy()
        with temporary_macho(make_slices()) as path:
            approvals = make_approvals(list(iter_references(path)), policy)

            fd, policy_path = tempfile.mkstemp(suffix=".json")
            os.close(fd)
            fd, approvals_path = tempfile.mkstemp(suffix=".json")
            os.close(fd)
            try:
                with open(policy_path, "w") as fp:
                    json.dump(
                        {
                            "linkage": [
                                {
                                    "arch": rule.arch,
                                    "category": rule.category,
                                    "name": rule.name,
                                }
                                for rule in policy.linkage
                            ],
                            "features": [
                                {
                                    "name": rule.name,
                                    "arch": rule.arch,
                                    "requires": list(rule.requires),
                                    "allow_weak": rule.allow_weak,
                                }
                                for rule in policy.features
                            ],
                        },
                        fp,
                    )
                approvals.save(approvals_path)

                argv = ["--policy", policy_path, "--approvals", approvals_path]
                self.assertEqual(accept_main(argv + [path]), 0)

                with temporary_macho(
                    make_slices(analytics_name=LIB_ANALYTICS_V2)
                ) as changed:
                    self.assertEqual(accept_main(argv + [changed]), 1)
            finally:
                os.unlink(policy_path)
                os.unlink(approvals_path)


if __name__ == "__main__":
    unittest.main()
