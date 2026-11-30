"""
Slice-level read-only compliance reporting for Mach-O binaries.

A universal (fat) binary carries one Mach-O header per architecture slice,
and each slice may declare a different set of dylib dependencies and build
metadata.  This module inspects every slice independently -- without ever
modifying the audited file -- and checks a *regulatory scope* (a set of
required dependency install names plus, optionally, the architectures the
release is expected to ship) against the collected evidence.

Each slice is classified as one of:

* declared -- evidence collected, at least one dependency declared.
* empty -- evidence collected, the slice genuinely declares no
  dependencies.
* evidence_not_collected -- the slice is present but its evidence page
  could not be collected (for example a corrupt or truncated header).
* arch_missing -- an architecture required by the scope has no slice
  in the binary at all.

The resulting ComplianceReport records which architecture certified each
required dependency and lists every gap that keeps the report from being
complete.
"""

from __future__ import print_function

import argparse
import json
import struct
import sys

from macholib.MachO import MachOHeader, lc_str_value
from macholib.mach_o import (
    CPU_TYPE_NAMES,
    FAT_MAGIC,
    FAT_MAGIC_64,
    LC_BUILD_VERSION,
    LC_LOAD_DYLIB,
    LC_LOAD_UPWARD_DYLIB,
    LC_LOAD_WEAK_DYLIB,
    LC_PREBOUND_DYLIB,
    LC_REEXPORT_DYLIB,
    LC_UUID,
    MH_CIGAM,
    MH_CIGAM_64,
    MH_MAGIC,
    MH_MAGIC_64,
    mach_header,
    mach_header_64,
)

__all__ = [
    "STATUS_DECLARED",
    "STATUS_EMPTY",
    "STATUS_EVIDENCE_NOT_COLLECTED",
    "STATUS_ARCH_MISSING",
    "DependencyDeclaration",
    "SliceReport",
    "ComplianceReport",
    "inspect_binary",
    "verify_scope",
    "main",
]

STATUS_DECLARED = "declared"
STATUS_EMPTY = "empty"
STATUS_EVIDENCE_NOT_COLLECTED = "evidence_not_collected"
STATUS_ARCH_MISSING = "arch_missing"

_DEPENDENCY_COMMANDS = {
    LC_LOAD_DYLIB: "LC_LOAD_DYLIB",
    LC_LOAD_UPWARD_DYLIB: "LC_LOAD_UPWARD_DYLIB",
    LC_LOAD_WEAK_DYLIB: "LC_LOAD_WEAK_DYLIB",
    LC_PREBOUND_DYLIB: "LC_PREBOUND_DYLIB",
    LC_REEXPORT_DYLIB: "LC_REEXPORT_DYLIB",
}

_VERSION_MIN_COMMANDS = {
    0x24: "LC_VERSION_MIN_MACOSX",
    0x25: "LC_VERSION_MIN_IPHONEOS",
    0x2F: "LC_VERSION_MIN_TVOS",
    0x30: "LC_VERSION_MIN_WATCHOS",
}

_PLATFORM_NAMES = {
    1: "macOS",
    2: "iOS",
    3: "tvOS",
    4: "watchOS",
    5: "bridgeOS",
    6: "macCatalyst",
    7: "iOSSimulator",
    8: "tvOSSimulator",
    9: "watchOSSimulator",
    10: "driverKit",
}

_HEADER_LAYOUTS = {
    MH_MAGIC: (mach_header, ">"),
    MH_CIGAM: (mach_header, "<"),
    MH_MAGIC_64: (mach_header_64, ">"),
    MH_CIGAM_64: (mach_header_64, "<"),
}


def _version_string(value):
    """Decode a packed xxxx.yy.zz version integer."""
    value = int(value)
    return "%d.%d.%d" % ((value >> 16) & 0xFFFF, (value >> 8) & 0xFF, value & 0xFF)


def _arch_name(cputype):
    """Normalize a cpu type to a lower-case architecture name."""
    name = CPU_TYPE_NAMES.get(int(cputype))
    if name is None:
        return "cpu%d" % (int(cputype),)
    return name.lower()


class DependencyDeclaration(object):
    """A single dylib dependency declared by one architecture slice."""

    def __init__(self, name, command, current_version, compatibility_version):
        self.name = name
        self.command = command
        self.current_version = current_version
        self.compatibility_version = compatibility_version

    def to_dict(self):
        return {
            "name": self.name,
            "command": self.command,
            "current_version": self.current_version,
            "compatibility_version": self.compatibility_version,
        }

    def __repr__(self):
        return "<DependencyDeclaration %r (%s)>" % (self.name, self.command)


class SliceReport(object):
    """Evidence collected (or not) for one architecture slice."""

    def __init__(self, arch, status, cputype=None, cpusubtype=None, offset=0,
                 size=0, dependencies=None, build_metadata=None, uuid=None,
                 error=None):
        self.arch = arch
        self.status = status
        self.cputype = cputype
        self.cpusubtype = cpusubtype
        self.offset = offset
        self.size = size
        self.dependencies = dependencies if dependencies is not None else []
        self.build_metadata = build_metadata if build_metadata is not None else {}
        self.uuid = uuid
        self.error = error

    @property
    def evidence_collected(self):
        return self.status in (STATUS_DECLARED, STATUS_EMPTY)

    def declares(self, name):
        return any(dep.name == name for dep in self.dependencies)

    def to_dict(self):
        return {
            "arch": self.arch,
            "status": self.status,
            "cputype": self.cputype,
            "cpusubtype": self.cpusubtype,
            "offset": self.offset,
            "size": self.size,
            "dependencies": [dep.to_dict() for dep in self.dependencies],
            "build_metadata": dict(self.build_metadata),
            "uuid": self.uuid,
            "error": self.error,
        }

    def __repr__(self):
        return "<SliceReport arch=%r status=%r>" % (self.arch, self.status)


class _SliceParent(object):
    """Minimal parent shim so MachOHeader can parse a single slice."""

    def __init__(self, filename):
        self.filename = filename
        self.loader_path = ""
        self.graphident = filename


def _slice_layout(fileobj):
    """
    Return (offset, size, cputype, cpusubtype) for every slice.

    The cpu type information comes from the fat header when available so
    that even a slice whose evidence page cannot be collected is still
    attributed to its architecture.  For thin files the cpu type is left
    as None and read from the Mach-O header itself.
    """
    fileobj.seek(0, 2)
    file_size = fileobj.tell()
    fileobj.seek(0)
    raw = fileobj.read(4)
    if len(raw) < 4:
        raise ValueError("File too small to be a Mach-O binary")
    (magic,) = struct.unpack(">I", raw)
    if magic == FAT_MAGIC:
        fileobj.seek(4)
        (nfat_arch,) = struct.unpack(">I", fileobj.read(4))
        archs = [struct.unpack(">IIIII", fileobj.read(20))
                 for _i in range(nfat_arch)]
        return [(offset, size, cputype, cpusubtype)
                for cputype, cpusubtype, offset, size, _a in archs]
    elif magic == FAT_MAGIC_64:
        fileobj.seek(4)
        (nfat_arch,) = struct.unpack(">I", fileobj.read(4))
        archs = [struct.unpack(">IIQQII", fileobj.read(32))
                 for _i in range(nfat_arch)]
        return [(offset, size, cputype, cpusubtype)
                for cputype, cpusubtype, offset, size, _a, _r in archs]
    else:
        return [(0, file_size, None, None)]


def _extract_slice(header):
    """Build the evidence page for one parsed MachOHeader."""
    dependencies = []
    build_metadata = {}
    slice_uuid = None
    for cmd_info in header.commands:
        cmd_load, cmd_cmd, cmd_data = cmd_info
        cmd = cmd_load.cmd
        if cmd in _DEPENDENCY_COMMANDS:
            raw_name = lc_str_value(cmd_cmd.name, cmd_info)
            name = raw_name.decode("utf-8", "replace")
            dependencies.append(DependencyDeclaration(
                name=name,
                command=_DEPENDENCY_COMMANDS[cmd],
                current_version=str(cmd_cmd.current_version),
                compatibility_version=str(cmd_cmd.compatibility_version),
            ))
        elif cmd == LC_BUILD_VERSION:
            build_metadata["build_version"] = {
                "platform": _PLATFORM_NAMES.get(
                    int(cmd_cmd.platform), "platform%d" % int(cmd_cmd.platform)),
                "minos": _version_string(cmd_cmd.minos),
                "sdk": _version_string(cmd_cmd.sdk),
            }
        elif cmd in _VERSION_MIN_COMMANDS:
            build_metadata[_VERSION_MIN_COMMANDS[cmd]] = {
                "version": _version_string(cmd_cmd.version),
                "sdk": _version_string(cmd_cmd.sdk),
            }
        elif cmd == LC_UUID:
            slice_uuid = "".join("%02x" % c for c in bytearray(cmd_cmd.uuid))
    return dependencies, build_metadata, slice_uuid


def inspect_binary(filename):
    """
    Read-only inspection of every architecture slice in *filename*.

    Returns a list of SliceReport, one per slice found in the file.
    Slices that cannot be parsed are reported with status
    evidence_not_collected instead of raising.
    """
    reports = []
    with open(filename, "rb") as fileobj:
        for offset, size, cputype, cpusubtype in _slice_layout(fileobj):
            if cputype is not None:
                arch = _arch_name(cputype)
            else:
                arch = "slice@%d" % offset
            fileobj.seek(offset)
            raw = fileobj.read(4)
            if len(raw) < 4:
                reports.append(SliceReport(
                    arch=arch,
                    status=STATUS_EVIDENCE_NOT_COLLECTED,
                    cputype=cputype,
                    cpusubtype=cpusubtype,
                    offset=offset,
                    size=size,
                    error="slice header is truncated",
                ))
                continue
            (magic,) = struct.unpack(">I", raw)
            layout = _HEADER_LAYOUTS.get(magic)
            if layout is None:
                reports.append(SliceReport(
                    arch=arch,
                    status=STATUS_EVIDENCE_NOT_COLLECTED,
                    cputype=cputype,
                    cpusubtype=cpusubtype,
                    offset=offset,
                    size=size,
                    error="unknown Mach-O header magic 0x%08x" % magic,
                ))
                continue
            header_class, endian = layout
            try:
                header = MachOHeader(
                    _SliceParent(filename), fileobj, offset, size,
                    magic, header_class, endian,
                    allow_unknown_load_commands=True,
                )
            except Exception as exc:
                reports.append(SliceReport(
                    arch=arch,
                    status=STATUS_EVIDENCE_NOT_COLLECTED,
                    cputype=cputype,
                    cpusubtype=cpusubtype,
                    offset=offset,
                    size=size,
                    error="%s: %s" % (type(exc).__name__, exc),
                ))
                continue
            dependencies, build_metadata, slice_uuid = _extract_slice(header)
            status = STATUS_DECLARED if dependencies else STATUS_EMPTY
            reports.append(SliceReport(
                arch=_arch_name(header.header.cputype),
                status=status,
                cputype=int(header.header.cputype),
                cpusubtype=int(header.header.cpusubtype),
                offset=offset,
                size=size,
                dependencies=dependencies,
                build_metadata=build_metadata,
                uuid=slice_uuid,
            ))
    return reports


class ComplianceReport(object):
    """Slice-level verification of a regulatory scope against a binary."""

    def __init__(self, filename, slices, required_dependencies,
                 expected_arches):
        self.filename = filename
        self.slices = list(slices)
        self.required_dependencies = list(required_dependencies)
        self.expected_arches = list(expected_arches)

    def collected_slices(self):
        return [s for s in self.slices if s.evidence_collected]

    def certified_by(self, name):
        """
        Return the list of architecture names whose collected evidence
        declares the dependency *name*.
        """
        return sorted(s.arch for s in self.collected_slices()
                      if s.declares(name))

    def certification_matrix(self):
        """Map every scoped dependency to the architectures certifying it."""
        return {name: self.certified_by(name)
                for name in self.required_dependencies}

    def gaps(self):
        """Human-readable list of every gap in the report."""
        result = []
        for slice_report in self.slices:
            if slice_report.status == STATUS_ARCH_MISSING:
                result.append(
                    "architecture %s is required by the scope but has no "
                    "slice in the binary" % slice_report.arch)
            elif slice_report.status == STATUS_EVIDENCE_NOT_COLLECTED:
                result.append(
                    "slice %s: evidence page not collected (%s)"
                    % (slice_report.arch, slice_report.error))
        for name in self.required_dependencies:
            if not self.certified_by(name):
                result.append(
                    "dependency %s is not certified by any collected slice"
                    % name)
        return result

    @property
    def is_complete(self):
        return not self.gaps()

    def to_dict(self):
        return {
            "filename": self.filename,
            "read_only": True,
            "required_dependencies": list(self.required_dependencies),
            "expected_arches": list(self.expected_arches),
            "slices": [s.to_dict() for s in self.slices],
            "certification": self.certification_matrix(),
            "gaps": self.gaps(),
            "complete": self.is_complete,
        }

    def format_text(self):
        lines = []
        lines.append("Slice-level compliance report: %s (read-only)"
                     % self.filename)
        lines.append("Scope: %d required dependencies, %d expected "
                     "architectures"
                     % (len(self.required_dependencies),
                        len(self.expected_arches)))
        lines.append("")
        lines.append("Slices:")
        for slice_report in self.slices:
            if slice_report.status == STATUS_ARCH_MISSING:
                lines.append("  %-10s arch_missing" % slice_report.arch)
            elif slice_report.status == STATUS_EVIDENCE_NOT_COLLECTED:
                lines.append("  %-10s evidence_not_collected (%s)"
                             % (slice_report.arch, slice_report.error))
            else:
                parts = ["%d dependencies" % len(slice_report.dependencies)]
                if slice_report.build_metadata:
                    meta = slice_report.build_metadata
                    key = sorted(meta)[0]
                    entry = meta[key]
                    if "minos" in entry:
                        parts.append("build: %s %s sdk %s"
                                     % (entry["platform"], entry["minos"],
                                        entry["sdk"]))
                    else:
                        parts.append("build: %s sdk %s"
                                     % (entry["version"], entry["sdk"]))
                if slice_report.uuid:
                    parts.append("uuid %s" % slice_report.uuid)
                lines.append("  %-10s %-7s %s"
                             % (slice_report.arch, slice_report.status,
                                "  ".join(parts)))
        lines.append("")
        lines.append("Dependency certification:")
        for name in self.required_dependencies:
            arches = self.certified_by(name)
            if arches:
                lines.append("  %-40s CERTIFIED    arches: %s"
                             % (name, ", ".join(arches)))
            else:
                lines.append("  %-40s UNCERTIFIED  no collected slice "
                             "declares it" % name)
        gaps = self.gaps()
        lines.append("")
        if gaps:
            lines.append("Gaps:")
            for gap in gaps:
                lines.append("  - %s" % gap)
            lines.append("Result: INCOMPLETE (%d gaps)" % len(gaps))
        else:
            lines.append("Result: COMPLETE")
        return "\n".join(lines)

    def __repr__(self):
        return "<ComplianceReport filename=%r complete=%r>" % (
            self.filename, self.is_complete)


def verify_scope(filename, required_dependencies=(), expected_arches=()):
    """
    Inspect *filename* read-only and verify the regulatory scope.

    *required_dependencies* is an iterable of dylib install names that
    must be certified by at least one slice; *expected_arches* is an
    iterable of architecture names the release is expected to ship.
    Architectures present in the binary are always included in the
    report; expected architectures absent from the binary are reported
    as arch_missing.
    """
    slices = inspect_binary(filename)
    present = {s.arch for s in slices}
    for arch in expected_arches:
        normalized = arch.lower()
        if normalized not in present:
            slices.append(SliceReport(arch=normalized,
                                      status=STATUS_ARCH_MISSING))
    expected = sorted(present | {a.lower() for a in expected_arches})
    return ComplianceReport(filename, slices, required_dependencies,
                            expected)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Slice-level read-only dependency compliance report "
                    "for Mach-O binaries.")
    parser.add_argument("filename", help="Mach-O binary to inspect")
    parser.add_argument("--require", action="append", default=[],
                        metavar="DYLIB",
                        help="dependency install name required by the "
                             "regulatory scope (repeatable)")
    parser.add_argument("--expect-arch", action="append", default=[],
                        metavar="ARCH",
                        help="architecture the release is expected to ship "
                             "(repeatable)")
    parser.add_argument("--json", action="store_true",
                        help="emit the report as JSON")
    args = parser.parse_args(argv)

    report = verify_scope(args.filename, required_dependencies=args.require,
                          expected_arches=args.expect_arch)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(report.format_text())
    return 0 if report.is_complete else 1


if __name__ == "__main__":
    sys.exit(main())
