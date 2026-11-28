# -*- coding: utf-8 -*-
"""
Extract build-configuration evidence from .NET assemblies.

Two independent sources of truth are read from each assembly:

* the Assembly table flags (afEnableJITcompileTracking and
  afDisableJITcompileOptimizer, both documented in corhdr.h as
  'From DebuggableAttribute'), and
* the System.Diagnostics.DebuggableAttribute custom attribute, whose
  DebuggingModes fixed argument records how the assembly was compiled.

Everything is extracted offline; nothing is executed.
"""

import enum
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

import pefile

import dnfile


class DebuggingModes(enum.IntFlag):
    """System.Diagnostics.DebuggableAttribute.DebuggingModes."""

    DEFAULT = 0x1
    IGNORE_SYMBOL_STORE_SEQUENCE_POINTS = 0x2
    ENABLE_EDIT_AND_CONTINUE = 0x4
    DISABLE_OPTIMIZATIONS = 0x100


#: DebuggingModes bits that mark an assembly as a debug build.
DEBUG_MODE_BITS = (
    DebuggingModes.DISABLE_OPTIMIZATIONS | DebuggingModes.ENABLE_EDIT_AND_CONTINUE
)

_DEBUGGABLE_NAMESPACE = "System.Diagnostics"
_DEBUGGABLE_NAME = "DebuggableAttribute"

_DOTNET_SUFFIXES = (".dll", ".exe")


@dataclass
class AssemblyRefDecl:
    """A dependency declaration (AssemblyRef row) inside an assembly."""

    name: str
    version: str


@dataclass
class AssemblyEvidence:
    """Offline-extractable build evidence for one assembly."""

    path: str
    name: str
    version: str
    assembly_flags: int = 0
    jit_compile_tracking: bool = False
    jit_optimizer_disabled: bool = False
    debuggable_present: bool = False
    debugging_modes: Optional[int] = None
    declared_refs: List[AssemblyRefDecl] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def debug_signals(self) -> List[str]:
        """Human-readable debug-build signals backed by extracted evidence."""
        signals = []
        if self.jit_compile_tracking:
            signals.append("AssemblyFlags.afEnableJITcompileTracking")
        if self.jit_optimizer_disabled:
            signals.append("AssemblyFlags.afDisableJITcompileOptimizer")
        if self.debugging_modes is not None:
            modes = DebuggingModes(self.debugging_modes)
            for bit, label in (
                (DebuggingModes.DISABLE_OPTIMIZATIONS, "DisableOptimizations"),
                (DebuggingModes.ENABLE_EDIT_AND_CONTINUE, "EnableEditAndContinue"),
            ):
                if modes & bit:
                    signals.append("DebuggableAttribute." + label)
        return signals

    @property
    def has_debug_evidence(self) -> bool:
        return bool(self.debug_signals)

    @property
    def has_any_build_evidence(self) -> bool:
        """True when any field that could decide debug-vs-release exists."""
        return (
            self.debuggable_present
            or self.jit_compile_tracking
            or self.jit_optimizer_disabled
        )


@dataclass
class PackageEvidence:
    """Evidence for a whole package (a directory of assemblies)."""

    root: str
    assemblies: List[AssemblyEvidence] = field(default_factory=list)
    skipped: List[Tuple[str, str]] = field(default_factory=list)

    def by_name(self) -> dict:
        return {a.name.lower(): a for a in self.assemblies}


def _format_version(major: int, minor: int, build: int, revision: int) -> str:
    return "{}.{}.{}.{}".format(major, minor, build, revision)


def _resolve_coded_row(coded_index):
    """Resolve a dnfile coded index to its target row, or None."""
    table = getattr(coded_index, "table", None)
    row_index = getattr(coded_index, "row_index", None)
    if table is None or not row_index:
        return None
    try:
        return table.get_with_row_index(row_index)
    except Exception:
        return None


def _parse_debuggable_value(value: bytes) -> Optional[int]:
    """Parse the DebuggingModes fixed argument of DebuggableAttribute.

    Blob layout: prolog 0x0001, then the int32 enum value, then the
    named-argument count (uint16).  Returns None when malformed.
    """
    if value is None or len(value) < 8:
        return None
    prolog, modes = struct.unpack_from("<Hi", value, 0)
    if prolog != 0x0001:
        return None
    return modes


def _find_debuggable_modes(pe, notes: List[str]) -> Tuple[bool, Optional[int]]:
    """Locate DebuggableAttribute on the assembly and parse its modes."""
    mdtables = pe.net.mdtables
    ca_table = getattr(mdtables, "CustomAttribute", None)
    if ca_table is None:
        return False, None
    for row in ca_table.rows:
        parent = getattr(row, "Parent", None)
        parent_table = getattr(getattr(parent, "table", None), "name", None)
        if parent_table != "Assembly":
            continue
        ctor_ref = _resolve_coded_row(getattr(row, "Type", None))
        if ctor_ref is None:
            continue
        type_ref = _resolve_coded_row(getattr(ctor_ref, "Class", None))
        if type_ref is None:
            continue
        if (
            getattr(type_ref, "TypeName", None) == _DEBUGGABLE_NAME
            and getattr(type_ref, "TypeNamespace", None) == _DEBUGGABLE_NAMESPACE
        ):
            raw_value = getattr(row, "Value", None)
            value = getattr(raw_value, "value", raw_value)
            modes = _parse_debuggable_value(value)
            if modes is None:
                notes.append("DebuggableAttribute value blob is malformed")
                return True, None
            return True, modes
    return False, None


def _heap_str(value) -> Optional[str]:
    """Normalize a dnfile heap string (or plain str) to a plain str."""
    if value is None:
        return None
    text = str(value)
    return text or None


def extract_assembly(path) -> AssemblyEvidence:
    """Extract build-configuration evidence from one .NET assembly file."""
    path = Path(path)
    pe = dnfile.dnPE(str(path))
    notes: List[str] = []
    if pe.net is None or pe.net.mdtables is None:
        raise ValueError("not a .NET assembly: {}".format(path))

    mdtables = pe.net.mdtables

    name = path.stem
    version = "0.0.0.0"
    flags_value = 0
    jit_tracking = False
    jit_optimizer_disabled = False

    assembly_table = getattr(mdtables, "Assembly", None)
    if assembly_table is not None and assembly_table.rows:
        row = assembly_table.rows[0]
        row_name = _heap_str(getattr(row, "Name", None))
        if row_name:
            name = row_name
        version = _format_version(
            row.MajorVersion, row.MinorVersion, row.BuildNumber, row.RevisionNumber
        )
        flags = getattr(row, "Flags", None)
        if flags is not None:
            flags_value = row.struct.Flags
            jit_tracking = bool(getattr(flags, "afEnableJITcompileTracking", False))
            jit_optimizer_disabled = bool(
                getattr(flags, "afDisableJITcompileOptimizer", False)
            )
    else:
        notes.append("no Assembly table; identity taken from file name")

    debuggable_present, debugging_modes = _find_debuggable_modes(pe, notes)

    declared_refs: List[AssemblyRefDecl] = []
    ref_table = getattr(mdtables, "AssemblyRef", None)
    if ref_table is not None:
        for row in ref_table.rows:
            ref_name = _heap_str(getattr(row, "Name", None))
            if not ref_name:
                continue
            declared_refs.append(
                AssemblyRefDecl(
                    name=ref_name,
                    version=_format_version(
                        row.MajorVersion,
                        row.MinorVersion,
                        row.BuildNumber,
                        row.RevisionNumber,
                    ),
                )
            )

    for warning in dict.fromkeys(pe.get_warnings()):
        notes.append("parser: {}".format(warning))

    return AssemblyEvidence(
        path=str(path),
        name=name,
        version=version,
        assembly_flags=flags_value,
        jit_compile_tracking=jit_tracking,
        jit_optimizer_disabled=jit_optimizer_disabled,
        debuggable_present=debuggable_present,
        debugging_modes=debugging_modes,
        declared_refs=declared_refs,
        notes=notes,
    )


def extract_package(root) -> PackageEvidence:
    """Extract evidence for every .NET assembly found under a directory."""
    root = Path(root)
    package = PackageEvidence(root=str(root))
    candidates = sorted(
        p
        for p in root.rglob("*")
        if p.is_file() and p.suffix.lower() in _DOTNET_SUFFIXES
    )
    for candidate in candidates:
        try:
            package.assemblies.append(extract_assembly(candidate))
        except (ValueError, pefile.PEFormatError) as exc:
            package.skipped.append((str(candidate), str(exc)))
    return package
