"""Minimal, deterministic writer for bbolt files.

This is test-fixture tooling only: it emits the exact on-disk structures that
``dissect.database.bbolt`` reads (page headers, ``leafPageElement`` arrays with
element-relative ``pos`` offsets, ``Meta`` pages and bucket leaf values that
serialize an ``InBucket`` root pgid). The review path itself never writes;
it only reads through :class:`dissect.database.bbolt.Bbolt`.

The layout produced here is intentionally simple (every bucket fits a single
leaf page, no overflow pages) but structurally faithful to the bbolt page
format, so the generated exports can be inspected page by page.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

from dissect.database.bbolt.c_bbolt import BucketLeafFlag, PageFlag

MAGIC = 0xED0CDAED
VERSION = 2
DEFAULT_PAGE_SIZE = 4096
META_PAGE_COUNT = 2


@dataclass
class BucketNode:
    """Declarative bucket tree. ``name=None`` denotes the database root."""

    name: str | None
    records: list[tuple[str | bytes, bytes]] = field(default_factory=list)
    buckets: list[BucketNode] = field(default_factory=list)
    pgid: int = field(default=-1, repr=False)


@dataclass
class DatabaseImage:
    data: bytes
    page_size: int
    total_pages: int
    root_pgid: int
    freelist_pgid: int
    bucket_pgids: dict[tuple[str, ...], int]


def _pack_page_header(page_id: int, flags: int, count: int, overflow: int = 0) -> bytes:
    return struct.pack("<QHHI", page_id, flags, count, overflow)


def build_leaf_page(page_id: int, entries: list[tuple[int, bytes, bytes]], page_size: int) -> bytes:
    """Build one leaf page image.

    ``entries`` is a list of ``(flags, key, value)``. Keys are sorted
    lexicographically (bbolt requires sorted leaf keys). Each leaf element's
    ``pos`` is relative to the element start, exactly as bbolt encodes it, so
    the key/value blob follows at ``element_offset + pos``.
    """
    ordered = sorted(entries, key=lambda entry: entry[1])
    count = len(ordered)
    element_array_size = 16 * count
    data_cursor = 16 + element_array_size

    located: list[tuple[int, bytes, bytes, int, int]] = []
    for flags_value, key, value in ordered:
        key_page_offset = data_cursor
        located.append((flags_value, key, value, key_page_offset, len(key) + len(value)))
        data_cursor += len(key) + len(value)

    if data_cursor > page_size:
        raise ValueError(
            f"leaf page {page_id} overflows page_size={page_size}: need {data_cursor} bytes"
        )

    page = bytearray(page_size)
    page[0:16] = _pack_page_header(page_id, int(PageFlag.Leaf), count)

    for index, (flags_value, key, value, key_page_offset, _blob_len) in enumerate(located):
        element_page_offset = 16 + (index * 16)
        relative_pos = key_page_offset - element_page_offset
        struct.pack_into(
            "<IIII",
            page,
            element_page_offset,
            flags_value,
            relative_pos,
            len(key),
            len(value),
        )

    for _flags_value, key, value, key_page_offset, _blob_len in located:
        page[key_page_offset : key_page_offset + len(key)] = key
        value_start = key_page_offset + len(key)
        page[value_start : value_start + len(value)] = value

    return bytes(page)


def build_meta_page(
    page_id: int,
    *,
    page_size: int,
    root_pgid: int,
    freelist_pgid: int,
    next_pgid: int,
    txid: int,
    checksum: int = 0,
) -> bytes:
    """Build a meta page (the ``c_bbolt.Meta`` layout, 80 fixed bytes)."""
    meta = b"".join(
        [
            _pack_page_header(page_id, int(PageFlag.Meta), 0),
            struct.pack("<IIII", MAGIC, VERSION, page_size, 0),  # magic, version, pageSize, flags
            struct.pack("<QQ", root_pgid, 0),  # root InBucket{root, sequence}
            struct.pack("<QQQQ", freelist_pgid, next_pgid, txid, checksum),
        ]
    )
    if len(meta) > page_size:
        raise ValueError("meta page exceeds page size")
    page = bytearray(page_size)
    page[: len(meta)] = meta
    return bytes(page)


def build_freelist_page(page_id: int, page_size: int) -> bytes:
    page = bytearray(page_size)
    page[0:16] = _pack_page_header(page_id, int(PageFlag.Freelist), 0)
    return bytes(page)


def _assign_pgids(node: BucketNode, next_pgid: int) -> int:
    """Pre-order pgid assignment: root first, then children in declaration order."""
    node.pgid = next_pgid
    next_pgid += 1
    for child in node.buckets:
        next_pgid = _assign_pgids(child, next_pgid)
    return next_pgid


def _bucket_path_map(node: BucketNode, prefix: tuple[str, ...] = ()) -> dict[tuple[str, ...], int]:
    paths: dict[tuple[str, ...], int] = {}
    for child in node.buckets:
        child_path = prefix + (child.name or "",)
        paths[child_path] = child.pgid
        paths.update(_bucket_path_map(child, child_path))
    return paths


def build_database_image(
    root: BucketNode,
    *,
    txid: int,
    page_size: int = DEFAULT_PAGE_SIZE,
) -> DatabaseImage:
    """Serialize a declarative bucket tree into a complete bbolt file image."""
    if root.name is not None:
        raise ValueError("The root BucketNode must have name=None")

    next_pgid = META_PAGE_COUNT  # pgid 0 and 1 are the two meta pages
    next_pgid = _assign_pgids(root, next_pgid)
    freelist_pgid = next_pgid
    next_pgid += 1
    total_pages = next_pgid

    pages: dict[int, bytes] = {}
    pages[0] = build_meta_page(
        0,
        page_size=page_size,
        root_pgid=root.pgid,
        freelist_pgid=freelist_pgid,
        next_pgid=total_pages,
        txid=txid,
    )
    pages[1] = build_meta_page(
        1,
        page_size=page_size,
        root_pgid=root.pgid,
        freelist_pgid=freelist_pgid,
        next_pgid=total_pages,
        txid=max(0, txid - 1),
    )

    def render(node: BucketNode) -> None:
        entries: list[tuple[int, bytes, bytes]] = []
        for key, value in node.records:
            key_bytes = key.encode("utf-8") if isinstance(key, str) else key
            entries.append((0, key_bytes, value))
        for child in node.buckets:
            entries.append((BucketLeafFlag, child.name.encode("utf-8"), struct.pack("<QQ", child.pgid, 0)))
        pages[node.pgid] = build_leaf_page(node.pgid, entries, page_size)
        for child in node.buckets:
            render(child)

    render(root)
    pages[freelist_pgid] = build_freelist_page(freelist_pgid, page_size)

    missing = [pgid for pgid in range(total_pages) if pgid not in pages]
    if missing:
        raise RuntimeError(f"internal error: unassigned pages {missing}")

    data = b"".join(pages[pgid] for pgid in range(total_pages))
    return DatabaseImage(
        data=data,
        page_size=page_size,
        total_pages=total_pages,
        root_pgid=root.pgid,
        freelist_pgid=freelist_pgid,
        bucket_pgids=_bucket_path_map(root),
    )


def write_database(root: BucketNode, destination: str | Path, *, txid: int, page_size: int = DEFAULT_PAGE_SIZE) -> DatabaseImage:
    image = build_database_image(root, txid=txid, page_size=page_size)
    destination_path = Path(destination)
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    destination_path.write_bytes(image.data)
    return image
