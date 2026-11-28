import json
import os
import shutil
import struct
import sys
import tempfile

from macholib.manifest import format_manifest, main, verify_package

if sys.version_info[:2] <= (2, 6):
    import unittest2 as unittest
else:
    import unittest


MH_MAGIC_64 = 0xFEEDFACF
MH_EXECUTE = 2
MH_DYLIB = 6
MH_BUNDLE = 8

LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_ID_DYLIB = 0xD
LC_RPATH = 0x8000001C

CPU_ARM64 = 0x0100000C
CPU_X86_64 = 0x01000007
CPU_SUBTYPE_ARM64_ALL = 0
CPU_SUBTYPE_X86_64_ALL = 3


def _align(value, alignment):
    return (value + alignment - 1) & ~(alignment - 1)


def _load_command(command, payload):
    return struct.pack("<II", command, 8 + len(payload)) + payload


def _dylib_command(command, name):
    payload = struct.pack("<IIII", 24, 0, 0x10000, 0x10000)
    payload += name.encode("utf-8") + b"\x00"
    return _load_command(command, payload)


def _rpath_command(path):
    payload = struct.pack("<I", 12) + path.encode("utf-8") + b"\x00"
    return _load_command(LC_RPATH, payload)


def _macho_slice(arch, filetype, install_name=None, references=(), rpaths=()):
    if arch == "arm64":
        cputype, cpusubtype = CPU_ARM64, CPU_SUBTYPE_ARM64_ALL
    else:
        cputype, cpusubtype = CPU_X86_64, CPU_SUBTYPE_X86_64_ALL

    commands = []
    if install_name is not None:
        commands.append(_dylib_command(LC_ID_DYLIB, install_name))
    for command, reference in references:
        commands.append(_dylib_command(command, reference))
    for rpath in rpaths:
        commands.append(_rpath_command(rpath))

    sizeofcmds = sum(len(command) for command in commands)
    header = struct.pack(
        "<IIIIIIII",
        MH_MAGIC_64,
        cputype,
        cpusubtype,
        filetype,
        len(commands),
        sizeofcmds,
        0,
        0,
    )
    return header + b"".join(commands)


def _fat_binary(slices):
    count = len(slices)
    offset = _align(8 + 20 * count, 4096)
    entries = []
    cursor = offset
    for data in slices:
        cputype, cpusubtype = struct.unpack("<II", data[4:12])
        entries.append((cputype, cpusubtype, cursor, len(data), 12))
        cursor = _align(cursor + len(data), 4096)

    result = struct.pack(">II", 0xCAFEBABE, count)
    for entry in entries:
        result += struct.pack(">IIIII", *entry)
    result += b"\x00" * (offset - len(result))
    for data in slices:
        result += data
        result += b"\x00" * (_align(len(result), 4096) - len(result))
    return result


def _write(path, data):
    directory = os.path.dirname(path)
    if not os.path.isdir(directory):
        os.makedirs(directory)
    with open(path, "wb") as output:
        output.write(data)


def _build_bundle(root, hidden=False):
    absolute_reference = os.path.join(
        root, "Contents", "Frameworks", "libShared.dylib"
    )

    arm_rpaths = [
        "@executable_path/../PlugIns/Extra",
        "@executable_path/../Frameworks",
    ]
    x86_rpaths = [
        "@loader_path/../PlugIns/Extra",
        "@executable_path/../Frameworks",
    ]
    arm_references = [
        (LC_LOAD_DYLIB, "@rpath/libShared.dylib"),
        (LC_LOAD_DYLIB, absolute_reference),
    ]
    x86_references = [
        (LC_LOAD_DYLIB, "@rpath/libShared.dylib"),
        (LC_LOAD_DYLIB, absolute_reference),
    ]
    if hidden:
        arm_rpaths.append("@executable_path/../Resources")
        arm_references.append((LC_LOAD_DYLIB, "@rpath/libHidden.dylib"))

    sample = _fat_binary(
        [
            _macho_slice(
                "arm64", MH_EXECUTE, references=arm_references, rpaths=arm_rpaths
            ),
            _macho_slice(
                "x86_64", MH_EXECUTE, references=x86_references, rpaths=x86_rpaths
            ),
        ]
    )
    _write(os.path.join(root, "Contents", "MacOS", "Sample"), sample)

    shared = _fat_binary(
        [
            _macho_slice(
                "arm64", MH_DYLIB, install_name="@rpath/libShared.dylib"
            ),
            _macho_slice(
                "x86_64", MH_DYLIB, install_name="@rpath/libShared.dylib"
            ),
        ]
    )
    _write(
        os.path.join(root, "Contents", "Frameworks", "libShared.dylib"), shared
    )

    extra = _macho_slice(
        "arm64", MH_DYLIB, install_name="@rpath/libShared.dylib"
    )
    _write(
        os.path.join(root, "Contents", "PlugIns", "Extra", "libShared.dylib"),
        extra,
    )

    vendor = _fat_binary(
        [
            _macho_slice(
                "arm64",
                MH_BUNDLE,
                install_name="@rpath/Vendor.framework/Versions/A/Vendor",
                references=[
                    (LC_LOAD_DYLIB, "@loader_path/../../../libShared.dylib")
                ],
            ),
            _macho_slice(
                "x86_64",
                MH_BUNDLE,
                install_name="@rpath/Vendor.framework/Versions/A/Vendor",
                references=[
                    (LC_LOAD_DYLIB, "@loader_path/../../../libShared.dylib")
                ],
            ),
        ]
    )
    _write(
        os.path.join(
            root,
            "Contents",
            "Frameworks",
            "Vendor.framework",
            "Versions",
            "A",
            "Vendor",
        ),
        vendor,
    )

    if hidden:
        hidden_library = _macho_slice(
            "arm64", MH_DYLIB, install_name="@rpath/libHidden.dylib"
        )
        _write(
            os.path.join(root, "Contents", "Resources", "libHidden.dylib"),
            hidden_library,
        )

    return absolute_reference


class TestStaticManifest(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.mkdtemp(prefix="macholib-manifest-")
        self.addCleanup(shutil.rmtree, self.tempdir, ignore_errors=True)
        self.bundle = os.path.join(self.tempdir, "Sample.app")
        self.absolute_reference = _build_bundle(self.bundle)

    def _verify(self, bundle=None, absolute_allowlist=None, **kwargs):
        if bundle is None:
            bundle = self.bundle
        if absolute_allowlist is None:
            absolute_allowlist = [self.absolute_reference]
        options = {
            "approved_locations": ["Contents/Frameworks", "Contents/PlugIns"],
            "absolute_allowlist": absolute_allowlist,
            "executable": "Contents/MacOS/Sample",
        }
        options.update(kwargs)
        return verify_package(bundle, **options)

    def _decision(self, report, arch, reference, loader=None):
        for decision in report["audit_decisions"]:
            if decision["arch"] != arch or decision["reference"] != reference:
                continue
            if loader is not None and decision["loader"] != loader:
                continue
            return decision
        raise AssertionError("decision not found for %r %r" % (arch, reference))

    def _declared(self, report, arch, reference, loader=None):
        for declared in report["declared_references"]:
            if declared["arch"] != arch or declared["reference"] != reference:
                continue
            if loader is not None and declared["loader"] != loader:
                continue
            return declared
        raise AssertionError("reference not found for %r %r" % (arch, reference))

    def _candidates(self, report, reference_id):
        return [
            candidate
            for candidate in report["candidate_landings"]
            if candidate["reference_id"] == reference_id
        ]

    def test_manifest_sections_are_separate(self):
        report = self._verify()
        self.assertTrue(report["ok"], format_manifest(report))
        self.assertEqual(report["schema"], "macholib.static-manifest/1")

        self.assertEqual(report["summary"]["declared_references"], 6)
        self.assertEqual(report["summary"]["candidate_landings"], 8)
        self.assertEqual(report["summary"]["rejected"], 0)
        self.assertEqual(report["summary"]["unresolved"], 0)

        candidate_ids = set()
        for candidate in report["candidate_landings"]:
            self.assertNotIn(candidate["id"], candidate_ids)
            candidate_ids.add(candidate["id"])

        declared_ids = set()
        for declared in report["declared_references"]:
            declared_ids.add(declared["id"])
            for candidate_id in declared["candidate_ids"]:
                self.assertIn(candidate_id, candidate_ids)
        for decision in report["audit_decisions"]:
            self.assertIn(decision["reference_id"], declared_ids)
            for candidate_id in decision["candidate_ids"]:
                self.assertIn(candidate_id, candidate_ids)

    def test_per_arch_rpath_keeps_both_duplicate_candidates(self):
        report = self._verify()

        arm = self._decision(report, "ARM64", "@rpath/libShared.dylib")
        x86 = self._decision(report, "x86_64", "@rpath/libShared.dylib")
        self.assertEqual(arm["status"], "allowed")
        self.assertEqual(x86["status"], "allowed")

        arm_declared = self._declared(report, "ARM64", "@rpath/libShared.dylib")
        x86_declared = self._declared(report, "x86_64", "@rpath/libShared.dylib")
        self.assertEqual(
            [entry["path"] for entry in arm_declared["rpaths"]],
            [
                "@executable_path/../PlugIns/Extra",
                "@executable_path/../Frameworks",
            ],
        )
        self.assertEqual(
            [entry["path"] for entry in x86_declared["rpaths"]],
            [
                "@loader_path/../PlugIns/Extra",
                "@executable_path/../Frameworks",
            ],
        )
        self.assertEqual(arm_declared["executable_rpaths"], [])
        self.assertEqual(x86_declared["executable_rpaths"], [])

        arm_candidates = self._candidates(report, arm["reference_id"])
        self.assertEqual(len(arm_candidates), 2)
        self.assertEqual(
            [candidate["path"] for candidate in arm_candidates],
            [
                "Contents/PlugIns/Extra/libShared.dylib",
                "Contents/Frameworks/libShared.dylib",
            ],
        )
        self.assertEqual(
            [os.path.basename(candidate["path"]) for candidate in arm_candidates],
            ["libShared.dylib", "libShared.dylib"],
        )
        for candidate in arm_candidates:
            self.assertTrue(candidate["exists"])
            self.assertTrue(candidate["approved"])
            self.assertTrue(candidate["arch_match"])
            self.assertEqual(candidate["approval"], "approved_location")
            self.assertEqual(candidate["rpath_source"], "loader")
            self.assertIsNotNone(candidate["rpath"])
            self.assertIsNotNone(candidate["rpath_index"])
            self.assertIsNotNone(candidate["rpath_order"])

        self.assertTrue(arm["ambiguous"])
        self.assertEqual(len(arm["approved_candidate_ids"]), 2)
        self.assertEqual(
            arm["selected_path"], "Contents/PlugIns/Extra/libShared.dylib"
        )

        x86_candidates = self._candidates(report, x86["reference_id"])
        self.assertEqual(len(x86_candidates), 2)
        extra = x86_candidates[0]
        frameworks = x86_candidates[1]
        self.assertEqual(
            extra["path"], "Contents/PlugIns/Extra/libShared.dylib"
        )
        self.assertEqual(extra["architectures"], ["ARM64"])
        self.assertFalse(extra["arch_match"])
        self.assertTrue(frameworks["arch_match"])
        self.assertEqual(x86["selected_path"], "Contents/Frameworks/libShared.dylib")
        self.assertEqual(len(x86["approved_candidate_ids"]), 1)
        self.assertFalse(x86["ambiguous"])

    def test_loader_path_reference_reaches_approved_framework(self):
        report = self._verify()
        loader = "Contents/Frameworks/Vendor.framework/Versions/A/Vendor"
        reference = "@loader_path/../../../libShared.dylib"
        decision = self._decision(report, "ARM64", reference, loader=loader)
        self.assertEqual(decision["status"], "allowed")
        self.assertEqual(decision["reference_kind"], "loader_path")
        self.assertEqual(
            decision["selected_path"], "Contents/Frameworks/libShared.dylib"
        )
        candidates = self._candidates(report, decision["reference_id"])
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["kind"], "loader_path")

    def test_absolute_reference_requires_explicit_allowlist(self):
        without_allowlist = self._verify(absolute_allowlist=[])
        self.assertFalse(without_allowlist["ok"])
        for arch in ("ARM64", "x86_64"):
            decision = self._decision(
                without_allowlist, arch, self.absolute_reference
            )
            self.assertEqual(decision["status"], "rejected")
            self.assertEqual(decision["reason"], "absolute_not_allowlisted")
            candidates = self._candidates(
                without_allowlist, decision["reference_id"]
            )
            self.assertEqual(len(candidates), 1)
            self.assertTrue(candidates[0]["exists"])
            self.assertTrue(candidates[0]["inside_package"])
            self.assertFalse(candidates[0]["approved"])

        with_allowlist = self._verify()
        for arch in ("ARM64", "x86_64"):
            decision = self._decision(with_allowlist, arch, self.absolute_reference)
            self.assertEqual(decision["status"], "allowed")
            self.assertEqual(decision["reason"], "absolute_allowlist")
            candidates = self._candidates(with_allowlist, decision["reference_id"])
            self.assertEqual(candidates[0]["approval"], "absolute_allowlist")
            self.assertEqual(
                candidates[0]["approval_entry"], self.absolute_reference
            )

    def test_unapproved_location_is_rejected(self):
        bundle = os.path.join(self.tempdir, "Hidden.app")
        absolute_reference = _build_bundle(bundle, hidden=True)
        report = self._verify(
            bundle=bundle, absolute_allowlist=[absolute_reference]
        )
        self.assertFalse(report["ok"])

        decision = self._decision(report, "ARM64", "@rpath/libHidden.dylib")
        self.assertEqual(decision["status"], "rejected")
        self.assertEqual(decision["reason"], "not_approved_location")
        candidates = self._candidates(report, decision["reference_id"])
        hidden_candidates = [
            candidate
            for candidate in candidates
            if candidate["path"] == "Contents/Resources/libHidden.dylib"
        ]
        self.assertEqual(len(hidden_candidates), 1)
        self.assertTrue(hidden_candidates[0]["exists"])
        self.assertFalse(hidden_candidates[0]["approved"])

    def test_allowlisted_absolute_path_may_be_absent(self):
        bundle = os.path.join(self.tempdir, "Missing.app")
        ghost = os.path.join(self.tempdir, "not-present", "libGhost.dylib")
        sample = _macho_slice(
            "arm64",
            MH_EXECUTE,
            references=[(LC_LOAD_DYLIB, ghost)],
        )
        _write(
            os.path.join(bundle, "Contents", "MacOS", "Missing"), sample
        )

        report = verify_package(
            bundle,
            approved_locations=["Contents/Frameworks"],
            absolute_allowlist=[ghost],
            executable="Contents/MacOS/Missing",
        )
        self.assertEqual(len(report["audit_decisions"]), 1)
        decision = report["audit_decisions"][0]
        self.assertEqual(decision["status"], "allowed")
        self.assertEqual(decision["reason"], "absolute_allowlist")
        self.assertFalse(decision["arch_checked"])
        candidate = report["candidate_landings"][0]
        self.assertFalse(candidate["exists"])
        self.assertTrue(candidate["approved"])
        self.assertIsNone(candidate["arch_match"])

        report = verify_package(
            bundle,
            approved_locations=["Contents/Frameworks"],
            executable="Contents/MacOS/Missing",
        )
        decision = report["audit_decisions"][0]
        self.assertEqual(decision["status"], "rejected")
        self.assertEqual(decision["reason"], "absolute_not_allowlisted")

    def test_weak_and_reexport_references_are_declared(self):
        bundle = os.path.join(self.tempdir, "Variants.app")
        absolute_reference = _build_bundle(bundle)
        variant = _macho_slice(
            "arm64",
            MH_DYLIB,
            install_name="@rpath/libVariants.dylib",
            references=[
                (LC_LOAD_WEAK_DYLIB, "@rpath/libShared.dylib"),
                (LC_REEXPORT_DYLIB, "@rpath/libShared.dylib"),
            ],
            rpaths=["@loader_path"],
        )
        _write(
            os.path.join(bundle, "Contents", "Frameworks", "libVariants.dylib"),
            variant,
        )
        report = self._verify(
            bundle=bundle, absolute_allowlist=[absolute_reference]
        )
        loader = "Contents/Frameworks/libVariants.dylib"
        declarations = [
            declared
            for declared in report["declared_references"]
            if declared["loader"] == loader
        ]
        self.assertEqual(
            sorted(declared["command"] for declared in declarations),
            ["load_weak_dylib", "reexport_dylib"],
        )
        for declared in declarations:
            decision = self._decision(
                report, declared["arch"], declared["reference"], loader=loader
            )
            self.assertEqual(decision["status"], "allowed")

    def test_executable_rpaths_are_a_fallback_for_dylib_dependencies(self):
        bundle = os.path.join(self.tempdir, "Fallback.app")
        absolute_reference = _build_bundle(bundle)
        fallback = _macho_slice(
            "arm64",
            MH_DYLIB,
            install_name="@rpath/libFallback.dylib",
            references=[(LC_LOAD_DYLIB, "@rpath/libShared.dylib")],
        )
        _write(
            os.path.join(bundle, "Contents", "Frameworks", "libFallback.dylib"),
            fallback,
        )
        report = self._verify(
            bundle=bundle, absolute_allowlist=[absolute_reference]
        )
        loader = "Contents/Frameworks/libFallback.dylib"
        decision = self._decision(
            report, "ARM64", "@rpath/libShared.dylib", loader=loader
        )
        declared = self._declared(
            report, "ARM64", "@rpath/libShared.dylib", loader=loader
        )
        self.assertEqual(declared["rpaths"], [])
        self.assertEqual(
            [entry["path"] for entry in declared["executable_rpaths"]],
            [
                "@executable_path/../PlugIns/Extra",
                "@executable_path/../Frameworks",
            ],
        )
        self.assertEqual(decision["status"], "allowed")
        self.assertEqual(
            decision["selected_path"], "Contents/PlugIns/Extra/libShared.dylib"
        )
        candidates = self._candidates(report, decision["reference_id"])
        self.assertEqual(len(candidates), 2)
        for candidate in candidates:
            self.assertEqual(candidate["rpath_source"], "executable")
            self.assertTrue(candidate["approved"])
            self.assertTrue(candidate["arch_match"])

    def test_symlink_escape_is_rejected_unless_target_is_allowlisted(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symbolic links are not supported")
        bundle = os.path.join(self.tempdir, "Escape.app")
        absolute_reference = _build_bundle(bundle)

        outside = os.path.join(self.tempdir, "outside", "libEscaped.dylib")
        _write(
            outside,
            _macho_slice(
                "arm64", MH_DYLIB, install_name="@rpath/libEscaped.dylib"
            ),
        )
        os.symlink(
            outside,
            os.path.join(bundle, "Contents", "Frameworks", "libEscaped.dylib"),
        )
        linker = _macho_slice(
            "arm64",
            MH_DYLIB,
            install_name="@rpath/libLinker.dylib",
            references=[(LC_LOAD_DYLIB, "@rpath/libEscaped.dylib")],
            rpaths=["@loader_path"],
        )
        _write(
            os.path.join(bundle, "Contents", "Frameworks", "libLinker.dylib"),
            linker,
        )

        report = self._verify(
            bundle=bundle, absolute_allowlist=[absolute_reference]
        )
        loader = "Contents/Frameworks/libLinker.dylib"
        decision = self._decision(
            report, "ARM64", "@rpath/libEscaped.dylib", loader=loader
        )
        self.assertEqual(decision["status"], "rejected")
        self.assertEqual(decision["reason"], "symlink_escape")
        candidates = self._candidates(report, decision["reference_id"])
        link_candidates = [
            candidate
            for candidate in candidates
            if candidate["path"] == "Contents/Frameworks/libEscaped.dylib"
        ]
        self.assertEqual(len(link_candidates), 1)
        self.assertTrue(link_candidates[0]["exists"])
        self.assertTrue(link_candidates[0]["inside_package"])
        self.assertFalse(link_candidates[0]["approved"])

        report = self._verify(
            bundle=bundle, absolute_allowlist=[absolute_reference, outside]
        )
        decision = self._decision(
            report, "ARM64", "@rpath/libEscaped.dylib", loader=loader
        )
        self.assertEqual(decision["status"], "allowed")
        self.assertEqual(decision["reason"], "absolute_allowlist")
        candidates = self._candidates(report, decision["reference_id"])
        link_candidates = [
            candidate
            for candidate in candidates
            if candidate["path"] == "Contents/Frameworks/libEscaped.dylib"
        ]
        self.assertEqual(link_candidates[0]["approval_entry"], outside)

    def test_cli_writes_manifest_and_reports_failure(self):
        output = os.path.join(self.tempdir, "manifest.json")
        status = main(
            [
                self.bundle,
                "--approved-location",
                "Contents/Frameworks",
                "--approved-location",
                "Contents/PlugIns",
                "--allow-absolute",
                self.absolute_reference,
                "--executable",
                "Contents/MacOS/Sample",
                "--output",
                output,
            ]
        )
        self.assertEqual(status, 0)
        with open(output) as input_file:
            report = json.load(input_file)
        self.assertTrue(report["ok"])
        self.assertIn("declared_references", report)
        self.assertIn("candidate_landings", report)
        self.assertIn("audit_decisions", report)

        failing_output = os.path.join(self.tempdir, "failing.json")
        status = main(
            [
                self.bundle,
                "--approved-location",
                "Contents/Frameworks",
                "--approved-location",
                "Contents/PlugIns",
                "--executable",
                "Contents/MacOS/Sample",
                "--output",
                failing_output,
            ]
        )
        self.assertEqual(status, 1)
        with open(failing_output) as input_file:
            failing = json.load(input_file)
        self.assertFalse(failing["ok"])


if __name__ == "__main__":
    unittest.main()
