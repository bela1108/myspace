"""Deterministic bbolt fixture builder for stable-sampling tests.

The evaluation environment has no Go/bbolt toolchain and the upstream LFS
fixtures are pointers, so this helper writes valid bbolt page structures
directly: two meta pages, leaf and branch pages, bucket-leaf InBucket values
and overflow spans. The same logical tree can be materialized with different
physical layouts (small fragmented leaf groups plus stale/freelist pages vs.
dense compacted pages), reproducing the page-number instability that a
compaction causes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PAGE_SIZE = 4096
MAGIC = 0xED0CDAED

FLAG_BRANCH = 0x01
FLAG_LEAF = 0x02
FLAG_META = 0x04
FLAG_FREELIST = 0x10
BUCKET_LEAF = 0x01

PAGE_HEADER = struct.Struct("<QHHL")  # pgid, flags, count, overflow
LEAF_ELEMENT = struct.Struct("<IIII")  # flags, pos, ksize, vsize
BRANCH_ELEMENT = struct.Struct("<IIQ")  # pos, ksize, child pgid
IN_BUCKET_HEADER = struct.Struct("<QQ")  # root pgid, sequence

Bucket = dict[bytes, Any]


@dataclass(frozen=True)
class LayoutProfile:
    """Physical packing policy for one materialization of a logical tree."""

    name: str
    leaf_max_entries: int
    leaf_max_data_bytes: int
    stale_pages: int = 0
    write_freelist: bool = False
    meta_txid: int = 1


HISTORICAL_LAYOUT = LayoutProfile(
    name="historical-fragmented",
    leaf_max_entries=5,
    leaf_max_data_bytes=1400,
    stale_pages=3,
    write_freelist=True,
    meta_txid=1,
)

COMPACTED_LAYOUT = LayoutProfile(
    name="compacted-dense",
    leaf_max_entries=48,
    leaf_max_data_bytes=3700,
    stale_pages=0,
    write_freelist=False,
    meta_txid=2,
)


@dataclass
class BuildResult:
    """What the builder produced, including page-level layout markers."""

    path: Path
    profile: LayoutProfile
    root_pgid: int
    file_size: int
    leaf_pages: list[int] = field(default_factory=list)
    leaf_boundary_keys: list[bytes] = field(default_factory=list)
    stale_page_pgids: list[int] = field(default_factory=list)
    freelist_pgid: int | None = None


def build_standard_dataset() -> Bucket:
    """Return the shared logical dataset used by the two-layout re-check.

    The dataset contains 188 user key/value pairs across the root bucket and
    three nested buckets (one of them two levels deep), plus one value large
    enough to force an overflow leaf page.
    """
    import hashlib

    root: Bucket = {}

    for index in range(120):
        key = f"evt/{index:04d}".encode()
        digest = hashlib.sha256(f"evt-{index}".encode()).digest()[:16]
        root[key] = f"event-record-{index:04d}-".encode() + digest

    # Large value forces a multi-page (overflow) leaf in both layouts.
    root[b"evt/0077"] = b"Q" * 6000 + b"evt-0077-tail"

    metrics: Bucket = {}
    for index in range(32):
        metrics[f"cpu/{index:02d}".encode()] = f"{(index * 7) % 100}.{index % 10}".encode()
    root[b"metrics"] = metrics

    logs: Bucket = {f"line/{index:03d}".encode(): f"log-line-{index}".encode() for index in range(24)}
    root[b"logs"] = logs

    audit_q4: Bucket = {f"a/{index:03d}".encode(): f"audit-q4-{index}".encode() for index in range(12)}
    root[b"audit"] = {b"q4": audit_q4}

    return root


class BboltFileBuilder:
    """Build a bbolt file from a nested logical tree with a layout profile."""

    def __init__(self, path: Path | str, page_size: int = PAGE_SIZE) -> None:
        self.path = Path(path)
        self.page_size = page_size
        self._images: dict[int, bytes] = {}
        # pgid 0 and 1 are reserved for the two meta pages.
        self._cursor = 2
        self.leaf_pages: list[int] = []
        self.leaf_boundary_keys: list[bytes] = []
        self.stale_page_pgids: list[int] = []
        self.freelist_pgid: int | None = None

    def _alloc(self, span_pages: int = 1) -> int:
        pgid = self._cursor
        self._cursor += span_pages
        return pgid

    def _put_image(self, pgid: int, image: bytes) -> None:
        self._images[pgid] = image

    def _leaf_image(self, pgid: int, entries: list[tuple[int, bytes, bytes]]) -> bytes:
        """Serialize one leaf page (possibly spanning overflow pages)."""
        count = len(entries)
        elements = bytearray()
        data = bytearray()
        for index, (flags, key, value) in enumerate(entries):
            element_rel = 16 + index * LEAF_ELEMENT.size
            key_rel = 16 + count * LEAF_ELEMENT.size + len(data)
            pos = key_rel - element_rel
            elements += LEAF_ELEMENT.pack(flags, pos, len(key), len(value))
            data += key + value

        needed = 16 + count * LEAF_ELEMENT.size + len(data)
        span_pages = max(1, (needed + self.page_size - 1) // self.page_size)
        image = bytearray(span_pages * self.page_size)
        image[0 : PAGE_HEADER.size] = PAGE_HEADER.pack(pgid, FLAG_LEAF, count, span_pages - 1)
        element_end = 16 + count * LEAF_ELEMENT.size
        image[16:element_end] = elements
        data_start = element_end
        image[data_start : data_start + len(data)] = data
        return bytes(image)

    def _branch_image(self, pgid: int, children: list[tuple[bytes, int]]) -> bytes:
        """Serialize one branch page pointing at the given child pages."""
        count = len(children)
        elements = bytearray()
        data = bytearray()
        for index, (key, child_pgid) in enumerate(children):
            element_rel = 16 + index * BRANCH_ELEMENT.size
            key_rel = 16 + count * BRANCH_ELEMENT.size + len(data)
            pos = key_rel - element_rel
            elements += BRANCH_ELEMENT.pack(pos, len(key), child_pgid)
            data += key

        needed = 16 + count * BRANCH_ELEMENT.size + len(data)
        if needed > self.page_size:
            raise ValueError(f"branch page at pgid={pgid} does not fit one page: {needed}")
        image = bytearray(self.page_size)
        image[0 : PAGE_HEADER.size] = PAGE_HEADER.pack(pgid, FLAG_BRANCH, count, 0)
        element_end = 16 + count * BRANCH_ELEMENT.size
        image[16:element_end] = elements
        image[element_end : element_end + len(data)] = data
        return bytes(image)

    def _build_bucket(self, bucket: Bucket, profile: LayoutProfile) -> int:
        """Materialize one bucket B+tree and return its root page pgid."""
        resolved: list[tuple[bytes, int, bytes]] = []
        for key in sorted(bucket.keys()):
            value = bucket[key]
            if isinstance(value, dict):
                child_root = self._build_bucket(value, profile)
                resolved.append((key, BUCKET_LEAF, IN_BUCKET_HEADER.pack(child_root, 0)))
            else:
                resolved.append((key, 0, bytes(value)))

        groups: list[list[tuple[bytes, int, bytes]]] = []
        current: list[tuple[bytes, int, bytes]] = []
        current_data = 0
        for item in resolved:
            key, _flags, value = item
            item_data = len(key) + len(value)
            if current and (
                len(current) >= profile.leaf_max_entries or current_data + item_data > profile.leaf_max_data_bytes
            ):
                groups.append(current)
                current = []
                current_data = 0
            current.append(item)
            current_data += item_data
        if current:
            groups.append(current)

        leaf_pgids: list[int] = []
        boundary_keys: list[bytes] = []
        for group in groups:
            needed = 16 + len(group) * LEAF_ELEMENT.size + sum(len(key) + len(value) for key, _f, value in group)
            span_pages = max(1, (needed + self.page_size - 1) // self.page_size)
            pgid = self._alloc(span_pages)
            entries = [(flags, key, value) for key, flags, value in group]
            self._put_image(pgid, self._leaf_image(pgid, entries))
            leaf_pgids.append(pgid)
            boundary_keys.append(group[0][0])
            self.leaf_pages.append(pgid)
            self.leaf_boundary_keys.append(group[0][0])

        if len(leaf_pgids) == 1:
            return leaf_pgids[0]

        branch_pgid = self._alloc(1)
        self._put_image(
            branch_pgid,
            self._branch_image(branch_pgid, list(zip(boundary_keys, leaf_pgids, strict=True))),
        )
        return branch_pgid

    def _write_meta(self, pgid: int, root_pgid: int, txid: int) -> None:
        body = struct.pack("<IIII", MAGIC, 2, self.page_size, 0)
        body += IN_BUCKET_HEADER.pack(root_pgid, 0)
        body += struct.pack("<QQQQ", self.freelist_pgid or 0, self._cursor, txid, 0)
        image = bytearray(self.page_size)
        image[0 : PAGE_HEADER.size] = PAGE_HEADER.pack(pgid, FLAG_META, 0, 0)
        image[16 : 16 + len(body)] = body
        self._put_image(pgid, bytes(image))

    def _write_extras(self, profile: LayoutProfile) -> None:
        for index in range(profile.stale_pages):
            pgid = self._alloc(1)
            image = bytearray(self.page_size)
            image[0 : PAGE_HEADER.size] = PAGE_HEADER.pack(pgid, FLAG_LEAF, 2, 0)
            marker = f"stale-free-page-{index}-pgid-{pgid}\n".encode()
            image[64 : 64 + len(marker)] = marker
            self._put_image(pgid, bytes(image))
            self.stale_page_pgids.append(pgid)

        if profile.write_freelist:
            freelist_pgid = self._alloc(1)
            ids = self.stale_page_pgids
            image = bytearray(self.page_size)
            image[0 : PAGE_HEADER.size] = PAGE_HEADER.pack(freelist_pgid, FLAG_FREELIST, len(ids), 0)
            for index, free_pgid in enumerate(ids):
                image[16 + index * 8 : 16 + (index + 1) * 8] = struct.pack("<Q", free_pgid)
            self._put_image(freelist_pgid, bytes(image))
            self.freelist_pgid = freelist_pgid

    def build(self, dataset: Bucket, profile: LayoutProfile) -> BuildResult:
        """Materialize dataset according to profile and write the file."""
        root_pgid = self._build_bucket(dataset, profile)
        self._write_extras(profile)
        self._write_meta(0, root_pgid, profile.meta_txid)
        self._write_meta(1, root_pgid, profile.meta_txid + 1)

        file_size = self._cursor * self.page_size
        output = bytearray(file_size)
        for pgid, image in self._images.items():
            offset = pgid * self.page_size
            output[offset : offset + len(image)] = image

        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_bytes(bytes(output))
        return BuildResult(
            path=self.path,
            profile=profile,
            root_pgid=root_pgid,
            file_size=file_size,
            leaf_pages=list(self.leaf_pages),
            leaf_boundary_keys=list(self.leaf_boundary_keys),
            stale_page_pgids=list(self.stale_page_pgids),
            freelist_pgid=self.freelist_pgid,
        )


def build_database(path: Path | str, dataset: Bucket, profile: LayoutProfile) -> BuildResult:
    """Build one database file from a dataset and layout profile."""
    return BboltFileBuilder(path).build(dataset, profile)


def build_layout_pair(directory: Path | str) -> tuple[BuildResult, BuildResult]:
    """Build the shared dataset as a fragmented and a dense database."""
    base = Path(directory)
    dataset = build_standard_dataset()
    historical = build_database(base / "layout-historical.db", dataset, HISTORICAL_LAYOUT)
    compacted = build_database(base / "layout-compacted.db", dataset, COMPACTED_LAYOUT)
    return historical, compacted
