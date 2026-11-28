"""
Static verification of dynamic library references in release bundles.

This module is meant to run before code signing.  It never consults the
host dyld search path or the host environment: every reference is resolved
against the bundle contents and against paths explicitly supplied by the
caller.  The resulting manifest deliberately keeps three pieces of
information apart:

* the references declared by each Mach-O slice (``declared_references``),
* every candidate landing point examined for those references
  (``candidate_landings``), and
* the audit decision for each reference (``audit_decisions``).

Absolute references are accepted only when the concrete path appears in an
explicit absolute-path allowlist.  A path merely being inside the bundle or
inside an approved directory is not sufficient for an absolute reference.
"""

from __future__ import print_function

import argparse
import json
import os
import sys

from macholib.MachO import MachO
from macholib.mach_o import (
    CPU_TYPE_NAMES,
    LC_LAZY_LOAD_DYLIB,
    LC_LOAD_DYLIB,
    LC_LOAD_UPWARD_DYLIB,
    LC_LOAD_WEAK_DYLIB,
    LC_PREBOUND_DYLIB,
    LC_REEXPORT_DYLIB,
    LC_RPATH,
    get_cpu_subtype,
)
from macholib.ptypes import sizeof
from macholib.util import is_platform_file, iter_platform_files

__all__ = [
    "ManifestVerifier",
    "format_manifest",
    "verify_package",
]

_SCHEMA = "macholib.static-manifest/1"

_REFERENCE_COMMANDS = {
    LC_LOAD_DYLIB: "load_dylib",
    LC_LOAD_WEAK_DYLIB: "load_weak_dylib",
    LC_REEXPORT_DYLIB: "reexport_dylib",
    LC_LOAD_UPWARD_DYLIB: "load_upward_dylib",
    LC_PREBOUND_DYLIB: "prebound_dylib",
    LC_LAZY_LOAD_DYLIB: "lazy_load_dylib",
}


def _fs_decode(data):
    encoding = sys.getfilesystemencoding() or "utf-8"
    try:
        return data.decode(encoding)
    except (LookupError, UnicodeError):
        return data.decode("utf-8", "replace")


def _lc_string(field_offset, lc, cmd, data):
    """Decode an ``lc_str`` value from a parsed load command."""
    offset = field_offset - sizeof(lc.__class__) - sizeof(cmd.__class__)
    if offset < 0 or offset > len(data):
        return None
    end = data.find(b"\x00", offset)
    if end < 0:
        end = len(data)
    return _fs_decode(data[offset:end])


def _arch_name(cputype):
    return CPU_TYPE_NAMES.get(cputype, "cpu_%d" % (cputype,))


def _arch_record(header):
    cputype = int(header.header.cputype)
    cpusubtype = int(header.header.cpusubtype)
    return {
        "name": _arch_name(cputype),
        "cputype": cputype,
        "cpusubtype": cpusubtype,
        "cpusubtype_name": get_cpu_subtype(cputype, cpusubtype),
    }


def _reference_kind(reference):
    if reference.startswith("@executable_path/"):
        return "executable_path"
    if reference.startswith("@loader_path/"):
        return "loader_path"
    if reference.startswith("@rpath/"):
        return "rpath"
    if os.path.isabs(reference):
        return "absolute"
    return "relative"


def _is_inside(path, root):
    path = os.path.normpath(path)
    root = os.path.normpath(root)
    return path == root or path.startswith(root + os.sep)


class ManifestVerifier(object):
    """Build a static dependency manifest for a release bundle."""

    def __init__(
        self,
        root,
        approved_locations=(),
        absolute_allowlist=(),
        executable=None,
    ):
        self.root = os.path.abspath(root)
        if not os.path.isdir(self.root):
            raise ValueError("%r is not a directory" % (root,))

        self.approved_locations = [
            self._normalize_location(value) for value in approved_locations
        ]
        self.absolute_allowlist = [
            self._normalize_absolute_entry(value) for value in absolute_allowlist
        ]
        self.executable = self._resolve_executable(executable)

        self.declared_references = []
        self.candidate_landings = []
        self.audit_decisions = []
        self.scan_errors = []
        self._file_info_cache = {}
        self._executable_rpath_cache = {}

    # -- configuration helpers -------------------------------------------

    def _normalize_location(self, value):
        if not value:
            raise ValueError("approved locations must not be empty")
        if os.path.isabs(value):
            candidate = os.path.normpath(os.path.abspath(value))
            if not _is_inside(candidate, self.root):
                raise ValueError(
                    "approved location %r is outside %r" % (value, self.root)
                )
            value = os.path.relpath(candidate, self.root)
        value = os.path.normpath(value).replace(os.sep, "/")
        return value

    def _normalize_absolute_entry(self, value):
        if not os.path.isabs(value):
            raise ValueError(
                "absolute allowlist entries must be absolute paths: %r" % (value,)
            )
        is_prefix = value.endswith("/") or value.endswith(os.sep)
        return {
            "value": os.path.normpath(value),
            "prefix": is_prefix,
        }

    def _resolve_executable(self, executable):
        if executable is None:
            macos = os.path.join(self.root, "Contents", "MacOS")
            if os.path.isdir(macos):
                for name in sorted(os.listdir(macos)):
                    candidate = os.path.join(macos, name)
                    if is_platform_file(candidate):
                        return os.path.normpath(candidate)
            return None
        if os.path.isabs(executable):
            return os.path.normpath(executable)
        return os.path.normpath(os.path.join(self.root, executable))

    # -- path helpers ----------------------------------------------------

    def _display(self, path):
        if path is None:
            return None
        path = os.path.normpath(path)
        if _is_inside(path, self.root):
            return os.path.relpath(path, self.root).replace(os.sep, "/")
        return path

    def _matches_approved_location(self, realpath):
        if not _is_inside(realpath, self.root):
            return False
        relative = os.path.relpath(realpath, self.root).replace(os.sep, "/")
        for location in self.approved_locations:
            location = location.strip("/")
            if not location or location == ".":
                return True
            if relative == location or relative.startswith(location + "/"):
                return True
        return False

    def _match_absolute_entry(self, path, realpath):
        path = os.path.normpath(path)
        realpath = os.path.normpath(realpath)
        for entry in self.absolute_allowlist:
            value = entry["value"]
            if path == value or realpath == value:
                return value
            if entry["prefix"]:
                boundary = value + os.sep
                if path.startswith(boundary) or realpath.startswith(boundary):
                    return value
        return None

    # -- scanning --------------------------------------------------------

    def _scan_files(self):
        paths = list(iter_platform_files(self.root))
        paths.sort()
        return paths

    def _scan_file(self, path):
        try:
            macho = MachO(path, allow_unknown_load_commands=True)
        except Exception as error:  # pragma: no cover - malformed input
            self.scan_errors.append(
                {
                    "path": self._display(path),
                    "absolute_path": path,
                    "error": "%s: %s" % (type(error).__name__, error),
                }
            )
            return

        for header in macho.headers:
            self._scan_header(path, header)

    def _scan_header(self, path, header):
        arch = _arch_record(header)
        loader = self._display(path)

        rpaths = []
        install_name = None
        if header.id_cmd is not None:
            lc, cmd, data = header.commands[header.id_cmd]
            install_name = _lc_string(int(cmd.name), lc, cmd, data)

        for command_index, (lc, cmd, data) in enumerate(header.commands):
            if lc.cmd != LC_RPATH:
                continue
            value = _lc_string(int(cmd.path), lc, cmd, data)
            if value is None:
                continue
            rpaths.append(
                {
                    "index": len(rpaths),
                    "command_index": command_index,
                    "path": value,
                }
            )

        for command_index, (lc, cmd, data) in enumerate(header.commands):
            command_name = _REFERENCE_COMMANDS.get(lc.cmd)
            if command_name is None:
                continue
            reference = _lc_string(int(cmd.name), lc, cmd, data)
            if not reference:
                continue
            self._scan_reference(
                path=path,
                loader=loader,
                arch=arch,
                filetype=header.filetype,
                command_index=command_index,
                command_name=command_name,
                reference=reference,
                rpaths=rpaths,
                install_name=install_name,
            )

    def _scan_reference(
        self,
        path,
        loader,
        arch,
        filetype,
        command_index,
        command_name,
        reference,
        rpaths,
        install_name,
    ):
        kind = _reference_kind(reference)
        declared = {
            "id": "ref%02d" % (len(self.declared_references),),
            "loader": loader,
            "loader_absolute": path,
            "arch": arch["name"],
            "cputype": arch["cputype"],
            "cpusubtype": arch["cpusubtype"],
            "cpusubtype_name": arch["cpusubtype_name"],
            "filetype": filetype,
            "command": command_name,
            "command_index": command_index,
            "reference": reference,
            "reference_kind": kind,
            "rpaths": list(rpaths),
            "executable_rpaths": [],
            "install_name": install_name,
            "candidate_ids": [],
        }
        if kind == "rpath" and self.executable is not None:
            loader_real = os.path.realpath(path)
            executable_real = os.path.realpath(self.executable)
            if loader_real != executable_real:
                declared["executable_rpaths"] = list(
                    self._executable_rpaths(arch["cputype"])
                )
        self.declared_references.append(declared)

        candidates = self._candidate_paths(declared)
        if not candidates:
            if kind == "rpath" and not rpaths:
                declared["empty_reason"] = "no_rpath"
            elif kind == "executable_path" and self.executable is None:
                declared["empty_reason"] = "no_executable"
            else:
                declared["empty_reason"] = "missing"
        for candidate_kind, rpath_entry, candidate_path in candidates:
            candidate = self._inspect_candidate(
                declared, candidate_kind, rpath_entry, candidate_path
            )
            candidate["id"] = "cand%02d" % (len(self.candidate_landings),)
            declared["candidate_ids"].append(candidate["id"])
            self.candidate_landings.append(candidate)

        self.audit_decisions.append(self._decide(declared))

    # -- resolution ------------------------------------------------------

    def _expand_rpath(self, rpath, loader_dir, executable_dir):
        if rpath == "@executable_path":
            if executable_dir is None:
                return None, "no_executable"
            return executable_dir, "executable_path"
        if rpath.startswith("@executable_path/"):
            if executable_dir is None:
                return None, "no_executable"
            return (
                os.path.join(executable_dir, rpath[len("@executable_path/") :]),
                "executable_path",
            )
        if rpath == "@loader_path":
            return loader_dir, "loader_path"
        if rpath.startswith("@loader_path/"):
            return (
                os.path.join(loader_dir, rpath[len("@loader_path/") :]),
                "loader_path",
            )
        if os.path.isabs(rpath):
            return os.path.normpath(rpath), "absolute"
        return os.path.normpath(os.path.join(self.root, rpath)), "relative"

    def _candidate_paths(self, declared):
        reference = declared["reference"]
        kind = declared["reference_kind"]
        loader_dir = os.path.dirname(declared["loader_absolute"])
        executable_dir = (
            os.path.dirname(self.executable) if self.executable is not None else None
        )

        if kind == "executable_path":
            if executable_dir is None:
                return []
            rest = reference[len("@executable_path/") :]
            return [
                (
                    "executable_path",
                    None,
                    os.path.join(executable_dir, rest),
                )
            ]

        if kind == "loader_path":
            rest = reference[len("@loader_path/") :]
            return [("loader_path", None, os.path.join(loader_dir, rest))]

        if kind == "rpath":
            rest = reference[len("@rpath/") :]
            result = []
            loader_rpaths = [
                dict(entry, source="loader") for entry in declared["rpaths"]
            ]
            executable_rpaths = []
            if self.executable is not None:
                loader_real = os.path.realpath(declared["loader_absolute"])
                executable_real = os.path.realpath(self.executable)
                if loader_real != executable_real:
                    loader_values = set(entry["path"] for entry in loader_rpaths)
                    executable_rpaths = [
                        dict(entry, source="executable")
                        for entry in self._executable_rpaths(declared["cputype"])
                        if entry["path"] not in loader_values
                    ]
            order = 0
            seen_paths = set()
            for rpath_entry in loader_rpaths + executable_rpaths:
                rpath_loader_dir = loader_dir
                if rpath_entry["source"] == "executable":
                    rpath_loader_dir = executable_dir
                expanded, _rpath_kind = self._expand_rpath(
                    rpath_entry["path"], rpath_loader_dir, executable_dir
                )
                if expanded is None:
                    continue
                candidate_path = os.path.normpath(os.path.join(expanded, rest))
                if candidate_path in seen_paths:
                    continue
                seen_paths.add(candidate_path)
                ordered_entry = dict(rpath_entry, order=order)
                order += 1
                result.append(
                    (
                        "rpath",
                        ordered_entry,
                        candidate_path,
                    )
                )
            return result

        if kind == "absolute":
            return [("absolute", None, reference)]

        return [("relative", None, os.path.join(self.root, reference))]

    def _file_info(self, path):
        key = os.path.realpath(path)
        if key in self._file_info_cache:
            return self._file_info_cache[key]
        try:
            macho = MachO(path, allow_unknown_load_commands=True)
        except Exception as error:
            info = {
                "macho": False,
                "architectures": [],
                "error": "%s: %s" % (type(error).__name__, error),
            }
        else:
            info = {
                "macho": True,
                "architectures": [
                    _arch_record(header) for header in macho.headers
                ],
                "error": None,
            }
        self._file_info_cache[key] = info
        return info

    def _executable_rpaths(self, cputype):
        if self.executable is None:
            return []
        if cputype in self._executable_rpath_cache:
            return self._executable_rpath_cache[cputype]
        try:
            macho = MachO(self.executable, allow_unknown_load_commands=True)
        except Exception:
            self._executable_rpath_cache[cputype] = []
            return []
        result = []
        for header in macho.headers:
            if int(header.header.cputype) != cputype:
                continue
            for command_index, (lc, cmd, data) in enumerate(header.commands):
                if lc.cmd != LC_RPATH:
                    continue
                value = _lc_string(int(cmd.path), lc, cmd, data)
                if value is None:
                    continue
                result.append(
                    {
                        "index": len(result),
                        "command_index": command_index,
                        "path": value,
                    }
                )
            break
        self._executable_rpath_cache[cputype] = result
        return result

    def _inspect_candidate(self, declared, kind, rpath_entry, path):
        path = os.path.normpath(path)
        exists = os.path.isfile(path)
        realpath = os.path.normpath(os.path.realpath(path))
        info = self._file_info(path) if exists else None

        arch_match = None
        architectures = []
        macho = None
        error = None
        if info is not None:
            macho = info["macho"]
            error = info["error"]
            architectures = [record["name"] for record in info["architectures"]]
            arch_match = any(
                record["cputype"] == declared["cputype"]
                for record in info["architectures"]
            )

        approved, approval, approval_reason = self._approve(declared, path, realpath)
        approval_entry = None
        if approval == "absolute_allowlist":
            approval_entry = self._match_absolute_entry(path, realpath)

        candidate = {
            "reference_id": declared["id"],
            "reference": declared["reference"],
            "loader": declared["loader"],
            "arch": declared["arch"],
            "kind": kind,
            "path": self._display(path),
            "absolute_path": path,
            "realpath": self._display(realpath),
            "inside_package": _is_inside(path, self.root),
            "rpath": None,
            "rpath_index": None,
            "rpath_order": None,
            "rpath_source": None,
            "rpath_kind": None,
            "exists": exists,
            "macho": macho,
            "architectures": architectures,
            "arch_match": arch_match,
            "approved": approved,
            "approval": approval,
            "approval_reason": approval_reason,
            "approval_entry": approval_entry,
        }
        if rpath_entry is not None:
            candidate["rpath"] = rpath_entry["path"]
            candidate["rpath_index"] = rpath_entry["index"]
            candidate["rpath_order"] = rpath_entry["order"]
            candidate["rpath_source"] = rpath_entry["source"]
            rpath_loader_dir = os.path.dirname(declared["loader_absolute"])
            if rpath_entry["source"] == "executable":
                rpath_loader_dir = os.path.dirname(self.executable)
            candidate["rpath_kind"] = self._expand_rpath(
                rpath_entry["path"],
                rpath_loader_dir,
                os.path.dirname(self.executable) if self.executable else None,
            )[1]
        if error is not None:
            candidate["error"] = error
        return candidate

    def _approve(self, declared, path, realpath):
        if declared["reference_kind"] == "absolute":
            entry = self._match_absolute_entry(path, realpath)
            if entry is not None:
                return True, "absolute_allowlist", "absolute_allowlist"
            return False, "denied", "absolute_not_allowlisted"

        lexical_inside = _is_inside(path, self.root)
        real_inside = _is_inside(realpath, self.root)

        if lexical_inside and not real_inside:
            entry = self._match_absolute_entry(path, realpath)
            if entry is not None:
                return True, "absolute_allowlist", "absolute_allowlist"
            return False, "denied", "symlink_escape"

        if real_inside and self._matches_approved_location(realpath):
            return True, "approved_location", "approved_location"

        entry = self._match_absolute_entry(path, realpath)
        if entry is not None:
            return True, "absolute_allowlist", "absolute_allowlist"

        if real_inside:
            return False, "denied", "not_approved_location"
        return False, "denied", "absolute_not_allowlisted"

    def _decide(self, declared):
        candidates = [
            candidate
            for candidate in self.candidate_landings
            if candidate["reference_id"] == declared["id"]
        ]
        selected = None
        for candidate in candidates:
            if candidate["exists"] and candidate["arch_match"]:
                selected = candidate
                break

        eligible = [
            candidate
            for candidate in candidates
            if candidate["exists"]
            and candidate["arch_match"]
            and candidate["approved"]
        ]
        approved_ids = [
            candidate["id"]
            for candidate in candidates
            if candidate["approved"] and candidate["arch_match"] is not False
        ]
        ambiguous = len(eligible) > 1

        if selected is None:
            if declared["reference_kind"] == "absolute" and candidates:
                candidate = candidates[0]
                if not candidate["approved"]:
                    status = "rejected"
                    reason = "absolute_not_allowlisted"
                    detail = "absolute reference is not explicitly allowed"
                elif not candidate["exists"]:
                    status = "allowed"
                    reason = "absolute_allowlist"
                    selected = candidate
                    detail = (
                        "explicitly allowlisted; no local file to inspect "
                        "(for example a shared-cache library)"
                    )
                elif candidate["macho"] is False:
                    status = "rejected"
                    reason = "not_macho"
                    detail = "candidate exists but is not a Mach-O file"
                elif candidate["arch_match"] is False:
                    status = "rejected"
                    reason = "arch_mismatch"
                    detail = (
                        "candidate exists but has no slice for %s"
                        % (declared["arch"],)
                    )
                else:
                    status = "allowed"
                    reason = "absolute_allowlist"
                    selected = candidate
                    detail = (
                        "explicitly allowlisted and matches %s"
                        % (declared["arch"],)
                    )
            elif any(candidate["exists"] for candidate in candidates):
                existing = [
                    candidate for candidate in candidates if candidate["exists"]
                ]
                if all(candidate["macho"] is False for candidate in existing):
                    status = "rejected"
                    reason = "not_macho"
                    detail = "candidate exists but is not a Mach-O file"
                else:
                    status = "rejected"
                    reason = "arch_mismatch"
                    detail = (
                        "candidate exists but has no slice for %s"
                        % (declared["arch"],)
                    )
            else:
                status = "unresolved"
                reason = declared.get("empty_reason", "missing")
                if reason == "no_rpath":
                    detail = "no LC_RPATH entries for this architecture"
                elif reason == "no_executable":
                    detail = "@executable_path used without a main executable"
                else:
                    detail = "no candidate landing point exists"
        elif selected["approved"]:
            status = "allowed"
            reason = selected["approval_reason"]
            if ambiguous:
                detail = (
                    "%d approved candidates match; dyld selects the first in "
                    "search order" % (len(eligible),)
                )
            else:
                detail = "selected first matching candidate"
        else:
            status = "rejected"
            reason = selected["approval_reason"]
            detail = "first matching candidate is not approved"

        return {
            "reference_id": declared["id"],
            "loader": declared["loader"],
            "arch": declared["arch"],
            "reference": declared["reference"],
            "reference_kind": declared["reference_kind"],
            "status": status,
            "reason": reason,
            "selected_candidate": selected["id"] if selected else None,
            "selected_path": selected["path"] if selected else None,
            "candidate_ids": list(declared["candidate_ids"]),
            "approved_candidate_ids": approved_ids,
            "ambiguous": ambiguous,
            "arch_checked": bool(
                selected is not None
                and selected.get("arch_match") is not None
            ),
            "detail": detail,
        }

    # -- public ----------------------------------------------------------

    def run(self):
        for path in self._scan_files():
            self._scan_file(path)
        return self._report()

    def _report(self):
        counts = {
            "declared_references": len(self.declared_references),
            "candidate_landings": len(self.candidate_landings),
            "allowed": 0,
            "rejected": 0,
            "unresolved": 0,
            "scan_errors": len(self.scan_errors),
        }
        for decision in self.audit_decisions:
            counts[decision["status"]] = counts.get(decision["status"], 0) + 1

        ok = not self.scan_errors and not any(
            decision["status"] != "allowed" for decision in self.audit_decisions
        )
        report = {
            "schema": _SCHEMA,
            "package_root": self.root,
            "executable": self._display(self.executable),
            "executable_absolute": self.executable,
            "approved_locations": list(self.approved_locations),
            "absolute_allowlist": [
                entry["value"] for entry in self.absolute_allowlist
            ],
            "declared_references": self.declared_references,
            "candidate_landings": self.candidate_landings,
            "audit_decisions": self.audit_decisions,
            "scan_errors": self.scan_errors,
            "summary": counts,
            "violations": [
                decision["reference_id"]
                for decision in self.audit_decisions
                if decision["status"] != "allowed"
            ],
            "ok": ok,
        }
        return report


def verify_package(
    root,
    approved_locations=(),
    absolute_allowlist=(),
    executable=None,
):
    """Verify a bundle and return its static manifest."""
    return ManifestVerifier(
        root,
        approved_locations=approved_locations,
        absolute_allowlist=absolute_allowlist,
        executable=executable,
    ).run()


def format_manifest(report):
    """Serialize a manifest report as stable, human-readable JSON."""
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -mmacholib verify",
        description=(
            "Verify dynamic library references before signing a bundle.  "
            "Absolute references are accepted only through --allow-absolute."
        ),
    )
    parser.add_argument("bundle", help="bundle directory to verify")
    parser.add_argument(
        "--approved-location",
        action="append",
        default=[],
        metavar="PATH",
        help="package-relative directory that may contain shipped dylibs "
        "(repeatable)",
    )
    parser.add_argument(
        "--allow-absolute",
        action="append",
        default=[],
        metavar="PATH",
        help="absolute path that an absolute reference may resolve to "
        "(repeatable)",
    )
    parser.add_argument(
        "--executable",
        default=None,
        metavar="PATH",
        help="main executable (package-relative or absolute)",
    )
    parser.add_argument(
        "--output",
        default=None,
        metavar="FILE",
        help="write the JSON manifest to FILE instead of stdout",
    )
    args = parser.parse_args(argv)

    report = verify_package(
        args.bundle,
        approved_locations=args.approved_location,
        absolute_allowlist=args.allow_absolute,
        executable=args.executable,
    )
    rendered = format_manifest(report)
    if args.output is not None:
        with open(args.output, "w") as output:
            output.write(rendered)
    else:
        sys.stdout.write(rendered)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
