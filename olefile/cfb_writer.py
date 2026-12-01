"""
Minimal deterministic writer for Compound File Binary (CFB / OLE2) files.

The license-review workbench only needs tiny, ordinary streams (well below the
4096-byte mini-stream cutoff).  This module implements just enough of the
[MS-CFB] layout for those fixtures:

* 512-byte regular sectors and one FAT sector;
* one directory sector chain with root + storage/stream entries;
* 64-byte mini sectors, one MiniFAT sector and a mini-stream container.

Files produced here are readable by :mod:`olefile` and by standard CFB
parsers.  It is a test/fixture helper, not a full CFB authoring library.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Union


MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

SECTOR_SIZE = 512
MINI_SECTOR_SIZE = 64
MINI_STREAM_CUTOFF = 0x1000

FREESECT = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE
FATSECT = 0xFFFFFFFD
NOSTREAM = 0xFFFFFFFF

STGTY_EMPTY = 0
STGTY_STORAGE = 1
STGTY_STREAM = 2
STGTY_ROOT = 5

_FAT_ENTRIES_PER_SECTOR = SECTOR_SIZE // 4
_MINI_FAT_ENTRIES_PER_SECTOR = SECTOR_SIZE // 4
_DIRETORY_ENTRIES_PER_SECTOR = SECTOR_SIZE // 128
_DIFAT_ENTRIES = 109


class CfbWriterError(ValueError):
    """Raised when a fixture cannot be represented by this minimal writer."""


@dataclass
class CfbNode:
    """A directory node: either a storage (directory) or a stream (file)."""

    name: str
    kind: str = "storage"
    data: bytes = b""
    children: List["CfbNode"] = field(default_factory=list)
    sid: int = -1

    @classmethod
    def storage(cls, name: str, children: Optional[Sequence["CfbNode"]] = None) -> "CfbNode":
        return cls(name=name, kind="storage", children=list(children or []))

    @classmethod
    def stream(cls, name: str, data: Union[bytes, bytearray, str]) -> "CfbNode":
        if isinstance(data, str):
            data = data.encode("utf-8")
        return cls(name=name, kind="stream", data=bytes(data))

    @property
    def is_stream(self) -> bool:
        return self.kind == "stream"


def _encode_name(name: str) -> bytes:
    try:
        encoded = name.encode("utf-16-le") + b"\x00\x00"
    except UnicodeEncodeError as exc:
        raise CfbWriterError("CFB entry name %r is not encodable as UTF-16LE" % name) from exc
    if len(encoded) > 64:
        raise CfbWriterError("CFB entry name %r is longer than 31 characters" % name)
    return encoded.ljust(64, b"\x00")


def _dir_entry(
    *,
    name: str,
    entry_type: int,
    left: int = NOSTREAM,
    right: int = NOSTREAM,
    child: int = NOSTREAM,
    start: int = ENDOFCHAIN,
    size: int = 0,
) -> bytes:
    name_field = _encode_name(name)
    name_length = len(name.encode("utf-16-le")) + 2
    return struct.pack(
        "<64sHBBIII16sIQQIII",
        name_field,
        name_length,
        entry_type,
        1,  # color: black
        left,
        right,
        child,
        b"\x00" * 16,  # CLSID
        0,  # user flags
        0,  # creation time
        0,  # modification time
        start & 0xFFFFFFFF,
        size & 0xFFFFFFFF,
        (size >> 32) & 0xFFFFFFFF,
    )


def _flatten(nodes: Sequence[CfbNode]) -> List[CfbNode]:
    """Assign SIDs in pre-order (root entry is SID 0, children start at 1)."""
    flat: List[CfbNode] = []

    def walk(items: Iterable[CfbNode]) -> None:
        for node in items:
            node.sid = len(flat) + 1
            flat.append(node)
            if node.kind == "storage":
                walk(node.children)
            elif node.children:
                raise CfbWriterError("stream %r cannot have children" % node.name)

    walk(nodes)
    return flat


def build_cfb_bytes(nodes: Sequence[CfbNode], root_name: str = "Root Entry") -> bytes:
    """Return the bytes of a minimal CFB file containing ``nodes``."""
    if not isinstance(nodes, (list, tuple)):
        nodes = list(nodes)
    flat = _flatten(nodes)
    entry_count = 1 + len(flat)
    directory_sector_count = (
        entry_count + _DIRETORY_ENTRIES_PER_SECTOR - 1
    ) // _DIRETORY_ENTRIES_PER_SECTOR

    for node in flat:
        if node.is_stream and len(node.data) >= MINI_STREAM_CUTOFF:
            raise CfbWriterError(
                "cfb_writer only supports streams smaller than %d bytes; "
                "%r is %d bytes" % (MINI_STREAM_CUTOFF, node.name, len(node.data))
            )

    # --- Mini sectors / MiniFAT / mini-stream image -----------------------
    mini_allocations = {}  # sid -> (first_mini_sector, chain_length)
    mini_sector_cursor = 0
    mini_image = bytearray()
    for node in flat:
        if not node.is_stream or not node.data:
            continue
        sector_count = (len(node.data) + MINI_SECTOR_SIZE - 1) // MINI_SECTOR_SIZE
        first = mini_sector_cursor
        mini_allocations[node.sid] = (first, sector_count)
        mini_sector_cursor += sector_count
        needed = mini_sector_cursor * MINI_SECTOR_SIZE
        if len(mini_image) < needed:
            mini_image.extend(b"\x00" * (needed - len(mini_image)))
        offset = first * MINI_SECTOR_SIZE
        mini_image[offset:offset + len(node.data)] = node.data

    mini_sector_count = mini_sector_cursor
    if mini_sector_count > _MINI_FAT_ENTRIES_PER_SECTOR:
        raise CfbWriterError("fixture mini stream needs more than one MiniFAT sector")

    minifat = [FREESECT] * _MINI_FAT_ENTRIES_PER_SECTOR
    for sid, (first, sector_count) in mini_allocations.items():
        for index in range(sector_count):
            mini_sector = first + index
            if index + 1 < sector_count:
                minifat[mini_sector] = first + index + 1
            else:
                minifat[mini_sector] = ENDOFCHAIN

    mini_stream_size = mini_sector_count * MINI_SECTOR_SIZE
    mini_container_sector_count = (
        (mini_stream_size + SECTOR_SIZE - 1) // SECTOR_SIZE if mini_stream_size else 0
    )

    # --- Regular sector allocation -----------------------------------------
    fat_sector = 0
    directory_start = 1
    minifat_sector = directory_start + directory_sector_count
    mini_container_start = minifat_sector + 1
    total_sectors = mini_container_start + mini_container_sector_count

    fat = [FREESECT] * _FAT_ENTRIES_PER_SECTOR
    fat[fat_sector] = FATSECT
    for index in range(directory_sector_count):
        sector = directory_start + index
        fat[sector] = (
            directory_start + index + 1
            if index + 1 < directory_sector_count
            else ENDOFCHAIN
        )
    if mini_sector_count:
        fat[minifat_sector] = ENDOFCHAIN
    for index in range(mini_container_sector_count):
        sector = mini_container_start + index
        fat[sector] = (
            mini_container_start + index + 1
            if index + 1 < mini_container_sector_count
            else ENDOFCHAIN
        )

    # --- Directory stream ---------------------------------------------------
    directory = bytearray(directory_sector_count * SECTOR_SIZE)

    def put_entry(slot: int, entry_bytes: bytes) -> None:
        offset = slot * 128
        directory[offset:offset + 128] = entry_bytes

    root_start = mini_container_start if mini_container_sector_count else ENDOFCHAIN
    root_size = mini_stream_size

    # Canonical CFB directory trees: the children of each storage form a
    # right-chain ordered by name (left pointers stay NOSTREAM).  SIDs were
    # assigned in pre-order above; tree links may point at any SID.
    right_pointer: Dict[int, int] = {}
    child_root: Dict[int, int] = {}

    def order_children(items: Sequence[CfbNode]) -> List[CfbNode]:
        return sorted(items, key=lambda node: node.name.lower())

    def wire_tree(items: Sequence[CfbNode], owner_sid: Optional[int]) -> None:
        ordered = order_children(items)
        if owner_sid is not None:
            child_root[owner_sid] = ordered[0].sid if ordered else NOSTREAM
        for index, node in enumerate(ordered):
            right_pointer[node.sid] = (
                ordered[index + 1].sid if index + 1 < len(ordered) else NOSTREAM
            )
            if node.kind == "storage":
                wire_tree(node.children, node.sid)

    wire_tree(nodes, None)
    root_child = order_children(nodes)[0].sid if nodes else NOSTREAM

    put_entry(
        0,
        _dir_entry(
            name=root_name,
            entry_type=STGTY_ROOT,
            child=root_child,
            start=root_start,
            size=root_size,
        ),
    )

    for node in flat:
        right_sid = right_pointer.get(node.sid, NOSTREAM)
        if node.is_stream:
            first_mini, _count = mini_allocations.get(node.sid, (ENDOFCHAIN, 0))
            put_entry(
                node.sid,
                _dir_entry(
                    name=node.name,
                    entry_type=STGTY_STREAM,
                    right=right_sid,
                    start=first_mini if node.data else ENDOFCHAIN,
                    size=len(node.data),
                ),
            )
        else:
            put_entry(
                node.sid,
                _dir_entry(
                    name=node.name,
                    entry_type=STGTY_STORAGE,
                    child=child_root.get(node.sid, NOSTREAM),
                    right=right_sid,
                ),
            )

    # --- Sector images ------------------------------------------------------
    sectors: List[bytes] = [b""] * total_sectors
    sectors[fat_sector] = struct.pack("<%dI" % _FAT_ENTRIES_PER_SECTOR, *fat)
    for index in range(directory_sector_count):
        start = index * SECTOR_SIZE
        sectors[directory_start + index] = bytes(directory[start:start + SECTOR_SIZE])
    if mini_sector_count:
        sectors[minifat_sector] = struct.pack(
            "<%dI" % _MINI_FAT_ENTRIES_PER_SECTOR, *minifat
        )
    for index in range(mini_container_sector_count):
        start = index * SECTOR_SIZE
        chunk = bytes(mini_image[start:start + SECTOR_SIZE]).ljust(SECTOR_SIZE, b"\x00")
        sectors[mini_container_start + index] = chunk

    # --- Header --------------------------------------------------------------
    difat = [fat_sector] + [FREESECT] * (_DIFAT_ENTRIES - 1)
    header_prefix = struct.pack(
        "<8s16sHHHHHHLLLLLLLLLL",
        MAGIC,
        b"\x00" * 16,
        0x003E,  # minor version
        3,  # major (DLL) version: 512-byte sectors
        0xFFFE,  # byte order (little-endian)
        9,  # sector shift -> 512
        6,  # mini sector shift -> 64
        0,  # reserved
        0,  # reserved
        0,  # number of directory sectors (must be 0 for v3)
        1,  # number of FAT sectors
        directory_start,
        0,  # transaction signature
        MINI_STREAM_CUTOFF,
        minifat_sector if mini_sector_count else ENDOFCHAIN,
        1 if mini_sector_count else 0,
        ENDOFCHAIN,  # first DIFAT sector (none)
        0,  # number of DIFAT sectors
    )
    header = header_prefix + struct.pack("<%dI" % _DIFAT_ENTRIES, *difat)
    if len(header) != SECTOR_SIZE:
        raise CfbWriterError("internal error: header is %d bytes" % len(header))

    return header + b"".join(sectors)


def write_cfb(
    path: Union[str, Path],
    nodes: Sequence[CfbNode],
    root_name: str = "Root Entry",
) -> Path:
    """Build a CFB file at ``path`` and return the resolved :class:`Path`."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(build_cfb_bytes(nodes, root_name=root_name))
    return target
