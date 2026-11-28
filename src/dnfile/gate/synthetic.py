# -*- coding: utf-8 -*-
"""
Build minimal synthetic .NET assemblies for offline gate demos and tests.

No .NET toolchain is required: the builder emits just enough PE/CLR
structure (CLR header, metadata root, #~/#Strings/#Blob streams, and the
Module/TypeRef/MemberRef/CustomAttribute/Assembly/AssemblyRef tables)
for dnfile to extract the same evidence it would read from a real
compiler output.
"""

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

from ..utils import compress_int

_MSCORLIB = ("mscorlib", (4, 0, 0, 0))

# table numbers
_T_MODULE = 0
_T_TYPEREF = 1
_T_MEMBERREF = 10
_T_CUSTOMATTRIBUTE = 12
_T_ASSEMBLY = 32
_T_ASSEMBLYREF = 35

# coded index tags
_TAG_SCOPE_ASSEMBLYREF = 2
_TAG_MEMBERREFPARENT_TYPEREF = 1
_TAG_HCA_ASSEMBLY = 14
_TAG_CATYPE_MEMBERREF = 3


@dataclass
class AssemblySpec:
    """Declarative description of one synthetic assembly."""

    name: str
    version: Tuple[int, int, int, int] = (1, 0, 0, 0)
    debuggable: bool = True
    debugging_modes: int = 0x102
    assembly_flags: int = 0
    refs: Tuple[Tuple[str, Tuple[int, int, int, int]], ...] = ()
    file_name: Optional[str] = None


class _StringHeap:
    def __init__(self) -> None:
        self.buf = bytearray(bytes(1))
        self.offsets = {}

    def add(self, value: str) -> int:
        if value in self.offsets:
            return self.offsets[value]
        offset = len(self.buf)
        self.buf += value.encode("utf-8") + bytes(1)
        self.offsets[value] = offset
        return offset


class _BlobHeap:
    def __init__(self) -> None:
        self.buf = bytearray(bytes(1))

    def add(self, data: bytes) -> int:
        offset = len(self.buf)
        self.buf += compress_int(len(data)) + data
        return offset


def _pad4(data: bytes) -> bytes:
    remainder = len(data) % 4
    if remainder:
        data += bytes(4 - remainder)
    return data


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def _filler(length: int) -> bytes:
    """Deterministic varied padding.

    Keeps pefile's truncation heuristic (a single byte dominating the
    file) quiet without changing any parsed structure.
    """
    pattern = bytes(((i * 7 + 13) & 0xFF) or 0x01 for i in range(256))
    repeats = length // len(pattern) + 1
    return (pattern * repeats)[:length]


def _build_tables_stream(spec: AssemblySpec, strings: _StringHeap, blobs: _BlobHeap) -> bytes:
    refs = list(spec.refs)
    if spec.debuggable and not any(r[0] == _MSCORLIB[0] for r in refs):
        refs.insert(0, _MSCORLIB)

    module_name = spec.file_name or (spec.name + ".dll")

    rows = {}
    row_counts = {}

    # Module
    rows[_T_MODULE] = struct.pack(
        "<HHHHH", 0, strings.add(module_name), 1, 0, 0
    )
    row_counts[_T_MODULE] = 1

    if spec.debuggable:
        # TypeRef: System.Diagnostics.DebuggableAttribute, scoped to refs[0]
        scope_coded = (1 << 2) | _TAG_SCOPE_ASSEMBLYREF
        rows[_T_TYPEREF] = struct.pack(
            "<HHH",
            scope_coded,
            strings.add("DebuggableAttribute"),
            strings.add("System.Diagnostics"),
        )
        row_counts[_T_TYPEREF] = 1

        # MemberRef: .ctor of the attribute type
        signature = blobs.add(bytes([0x20, 0x01, 0x01, 0x08]))
        class_coded = (1 << 3) | _TAG_MEMBERREFPARENT_TYPEREF
        rows[_T_MEMBERREF] = struct.pack(
            "<HHH", class_coded, strings.add(".ctor"), signature
        )
        row_counts[_T_MEMBERREF] = 1

        # CustomAttribute on the Assembly row
        value = blobs.add(struct.pack("<HiH", 0x0001, spec.debugging_modes, 0))
        parent_coded = (1 << 5) | _TAG_HCA_ASSEMBLY
        type_coded = (1 << 3) | _TAG_CATYPE_MEMBERREF
        rows[_T_CUSTOMATTRIBUTE] = struct.pack(
            "<HHH", parent_coded, type_coded, value
        )
        row_counts[_T_CUSTOMATTRIBUTE] = 1

    # Assembly
    major, minor, build, revision = spec.version
    rows[_T_ASSEMBLY] = struct.pack(
        "<IHHHHIHHH",
        0x00008004,
        major,
        minor,
        build,
        revision,
        spec.assembly_flags,
        0,
        strings.add(spec.name),
        0,
    )
    row_counts[_T_ASSEMBLY] = 1

    # AssemblyRef rows
    ref_rows = bytearray()
    for ref_name, ref_version in refs:
        r_major, r_minor, r_build, r_revision = ref_version
        ref_rows += struct.pack(
            "<HHHHIHHHH",
            r_major,
            r_minor,
            r_build,
            r_revision,
            0,
            0,
            strings.add(ref_name),
            0,
            0,
        )
    if refs:
        rows[_T_ASSEMBLYREF] = bytes(ref_rows)
        row_counts[_T_ASSEMBLYREF] = len(refs)

    valid_mask = 0
    for table_number in row_counts:
        valid_mask |= 1 << table_number

    stream = bytearray()
    stream += struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, valid_mask, 0)
    for table_number in sorted(row_counts):
        stream += struct.pack("<I", row_counts[table_number])
    for table_number in sorted(rows):
        stream += rows[table_number]
    return bytes(stream)


def _build_metadata(spec: AssemblySpec) -> bytes:
    strings = _StringHeap()
    blobs = _BlobHeap()
    tables = _build_tables_stream(spec, strings, blobs)

    streams = [
        (b"#~", tables),
        (b"#Strings", bytes(strings.buf)),
        (b"#GUID", bytes(16)),
        (b"#Blob", bytes(blobs.buf)),
    ]

    version = _pad4(b"v4.0.30319" + bytes(1))
    header_size = 16 + len(version) + 4
    stream_headers_size = sum(8 + len(_pad4(name + bytes(1))) for name, _ in streams)

    offset = header_size + stream_headers_size
    entries = bytearray()
    bodies = bytearray()
    for name, data in streams:
        entries += struct.pack("<II", offset, len(data))
        entries += _pad4(name + bytes(1))
        bodies += data
        offset += len(data)

    metadata = bytearray()
    metadata += struct.pack("<IHHII", 0x424A5342, 1, 1, 0, len(version))
    metadata += version
    metadata += struct.pack("<HH", 0, len(streams))
    metadata += entries
    metadata += bodies
    return bytes(metadata)


def build_assembly(spec: AssemblySpec) -> bytes:
    """Build a minimal .NET PE image for the given spec."""
    metadata = _build_metadata(spec)

    section_rva = 0x2000
    clr_header_size = 72
    metadata_rva = section_rva + clr_header_size

    clr_header = struct.pack(
        "<IHH" + "I" * 16,
        clr_header_size,
        2,
        5,
        metadata_rva,
        len(metadata),
        0x00000001,  # COMIMAGE_FLAGS_ILONLY
        0,
        *([0] * 12),
    )
    section_data = clr_header + metadata

    file_alignment = 0x200
    section_alignment = 0x2000
    raw_size = max(_align(len(section_data), file_alignment), 0x600)
    size_of_image = section_rva + _align(len(section_data), section_alignment)
    size_of_headers = 0x200

    dos_header = bytearray(0x80)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)

    coff_header = struct.pack(
        "<4sHHIIIHH",
        b"PE" + bytes(2),
        0x014C,  # IMAGE_FILE_MACHINE_I386
        1,
        0,
        0,
        0,
        0xE0,
        0x2102,  # EXECUTABLE_IMAGE | 32BIT_MACHINE | DLL
    )

    optional_header = struct.pack(
        "<HBBIIIIII",
        0x10B,  # PE32
        8,
        0,
        raw_size,
        0,
        0,
        section_rva,
        section_rva,
        0,
    )
    optional_header += struct.pack(
        "<IIIHHHHHHIIIIHHIIIIII",
        0x400000,
        section_alignment,
        file_alignment,
        4,
        0,
        0,
        0,
        4,
        0,
        0,
        size_of_image,
        size_of_headers,
        0,
        3,  # IMAGE_SUBSYSTEM_WINDOWS_CUI
        0,
        0x100000,
        0x1000,
        0x100000,
        0x1000,
        0,
        16,
    )
    directories = bytearray(16 * 8)
    struct.pack_into("<II", directories, 14 * 8, section_rva, clr_header_size)
    optional_header += bytes(directories)

    section_header = struct.pack(
        "<8sIIIIIIHHI",
        b".text" + bytes(3),
        len(section_data),
        section_rva,
        raw_size,
        size_of_headers,
        0,
        0,
        0,
        0,
        0x60000020,  # CODE | EXECUTE | READ
    )

    image = bytearray()
    image += dos_header
    image += coff_header
    image += optional_header
    image += section_header
    image += _filler(size_of_headers - len(image))
    image += section_data
    image += _filler(raw_size - len(section_data))
    return bytes(image)


def write_package(root, specs: List[AssemblySpec]) -> List[Path]:
    """Write a package of synthetic assemblies to a directory."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    paths = []
    for spec in specs:
        path = root / (spec.file_name or (spec.name + ".dll"))
        path.write_bytes(build_assembly(spec))
        paths.append(path)
    return paths
