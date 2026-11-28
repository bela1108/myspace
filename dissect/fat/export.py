"""Selective file export with an evidence manifest.

When a file that spans multiple clusters has to be handed over to an external
party for review, only approved cluster fragments may be released. This module
builds an evidence manifest that maps logical file positions to fragments of
the source image, explicitly records the ranges that were not handed over as
gaps, and guarantees conservation: fragment lengths and gap lengths always add
up to the file size.

A receiver that only has the handed-over fragment data and the manifest can
reassemble the approved data from logical file positions, without access to
the source image.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING

from dissect.fat.exceptions import NotHandedOverError

if TYPE_CHECKING:
    from collections.abc import Iterable

    from dissect.fat.fat import DirectoryEntry

__all__ = [
    "ExportManifest",
    "Fragment",
    "Gap",
    "build_manifest",
    "export",
    "read_range",
    "reassemble",
]


@dataclass
class Fragment:
    """A handed-over range, mapping a logical file position to the source image."""

    logical_offset: int
    image_offset: int
    length: int


@dataclass
class Gap:
    """A range that was explicitly not handed over."""

    logical_offset: int
    length: int


@dataclass
class ExportManifest:
    """Evidence list mapping logical file positions to source image fragments.

    Entries are sorted by logical offset and cover the file exactly once, so
    the total is conserved: sum of fragment lengths + sum of gap lengths == size.
    """

    name: str
    size: int
    cluster_size: int
    entries: list[Fragment | Gap]

    @property
    def fragments(self) -> list[Fragment]:
        return [entry for entry in self.entries if isinstance(entry, Fragment)]

    @property
    def gaps(self) -> list[Gap]:
        return [entry for entry in self.entries if isinstance(entry, Gap)]

    @property
    def fragment_size(self) -> int:
        """Total amount of handed-over data, i.e. the size of the fragment blob."""
        return sum(entry.length for entry in self.fragments)

    def verify(self) -> None:
        """Verify that the entries conserve the total file size."""
        position = 0
        for entry in self.entries:
            if entry.logical_offset != position:
                raise ValueError(f"Manifest entries are not contiguous at logical offset {position}")
            if entry.length <= 0:
                raise ValueError(f"Manifest entry at logical offset {position} has invalid length {entry.length}")
            position += entry.length
        if position != self.size:
            raise ValueError(f"Manifest entries cover {position} bytes, expected {self.size}")

    def to_dict(self) -> dict:
        entries = []
        for entry in self.entries:
            if isinstance(entry, Fragment):
                entries.append(
                    {
                        "type": "fragment",
                        "logical_offset": entry.logical_offset,
                        "image_offset": entry.image_offset,
                        "length": entry.length,
                    }
                )
            else:
                entries.append(
                    {
                        "type": "gap",
                        "logical_offset": entry.logical_offset,
                        "length": entry.length,
                    }
                )
        return {
            "name": self.name,
            "size": self.size,
            "cluster_size": self.cluster_size,
            "entries": entries,
        }

    @classmethod
    def from_dict(cls, manifest: dict) -> ExportManifest:
        entries = []
        for entry in manifest["entries"]:
            if entry["type"] == "fragment":
                entries.append(Fragment(entry["logical_offset"], entry["image_offset"], entry["length"]))
            elif entry["type"] == "gap":
                entries.append(Gap(entry["logical_offset"], entry["length"]))
            else:
                raise ValueError(f"Unknown manifest entry type: {entry['type']!r}")
        result = cls(manifest["name"], manifest["size"], manifest["cluster_size"], entries)
        result.verify()
        return result

    def dumps(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def loads(cls, data: str) -> ExportManifest:
        return cls.from_dict(json.loads(data))


def _segments(entry: DirectoryEntry) -> list[tuple[int, int, int]]:
    """Map a file to (logical_offset, image_offset, length) segments, clipped to the file size."""
    fs = entry.fs
    cluster_size = fs.cluster_size
    data_offset = getattr(fs.data_stream, "offset", 0)

    segments = []
    logical_offset = 0
    for run_start, run_length in entry.dataruns():
        if logical_offset >= entry.size:
            break
        length = min(run_length * cluster_size, entry.size - logical_offset)
        segments.append((logical_offset, data_offset + run_start * cluster_size, length))
        logical_offset += length
    return segments


def _normalize_ranges(ranges: Iterable[tuple[int, int]], size: int) -> list[tuple[int, int]]:
    """Clip approved (offset, length) ranges to the file, sort and merge them."""
    normalized = []
    for offset, length in ranges:
        if offset < 0 or length < 0:
            raise ValueError(f"Invalid approved range: ({offset}, {length})")
        start = offset
        end = min(offset + length, size)
        if start < end:
            normalized.append((start, end))
    normalized.sort()

    merged = []
    for start, end in normalized:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def build_manifest(entry: DirectoryEntry, approved: Iterable[tuple[int, int]] | None = None) -> ExportManifest:
    """Build an evidence manifest for a file.

    Args:
        entry: The file to export.
        approved: Iterable of approved logical (offset, length) ranges to hand over.
            Everything outside these ranges is recorded as a gap. None approves the whole file.
    """
    size = entry.size
    approved_ranges = [(0, size)] if approved is None else _normalize_ranges(approved, size)
    approved_ranges = [r for r in approved_ranges if r[0] < r[1]]

    entries: list[Fragment | Gap] = []
    position = 0
    range_index = 0
    for logical_offset, image_offset, length in _segments(entry):
        end = logical_offset + length
        while position < end:
            while range_index < len(approved_ranges) and approved_ranges[range_index][1] <= position:
                range_index += 1
            if range_index < len(approved_ranges) and approved_ranges[range_index][0] < end:
                start, approved_end = approved_ranges[range_index]
                if position < start:
                    entries.append(Gap(position, start - position))
                    position = start
                else:
                    split = min(approved_end, end)
                    entries.append(Fragment(position, image_offset + (position - logical_offset), split - position))
                    position = split
            else:
                entries.append(Gap(position, end - position))
                position = end

    manifest = ExportManifest(entry.name, size, entry.fs.cluster_size, entries)
    manifest.verify()
    return manifest


def export(entry: DirectoryEntry, approved: Iterable[tuple[int, int]] | None = None) -> tuple[ExportManifest, bytes]:
    """Export a file as an evidence manifest and a blob of concatenated fragment data.

    Only the approved ranges are read from the source image and handed over.
    """
    manifest = build_manifest(entry, approved)

    fh = entry.fs.fh
    blob = []
    for fragment in manifest.fragments:
        fh.seek(fragment.image_offset)
        blob.append(fh.read(fragment.length))
    return manifest, b"".join(blob)


def _fragment_offsets(manifest: ExportManifest) -> list[tuple[Fragment, int]]:
    """Pair each fragment with its offset in the fragment blob."""
    result = []
    blob_offset = 0
    for fragment in manifest.fragments:
        result.append((fragment, blob_offset))
        blob_offset += fragment.length
    return result


def reassemble(manifest: ExportManifest, data: bytes) -> bytes:
    """Reassemble the full logical file from handed-over fragment data.

    Gaps that were not handed over are zero-filled.
    """
    if len(data) != manifest.fragment_size:
        raise ValueError(f"Fragment data is {len(data)} bytes, expected {manifest.fragment_size}")

    blob_offsets = {id(fragment): offset for fragment, offset in _fragment_offsets(manifest)}
    result = bytearray(manifest.size)
    for entry in manifest.entries:
        if isinstance(entry, Fragment):
            blob_offset = blob_offsets[id(entry)]
            result[entry.logical_offset : entry.logical_offset + entry.length] = data[
                blob_offset : blob_offset + entry.length
            ]
    return bytes(result)


def read_range(manifest: ExportManifest, data: bytes, offset: int, length: int | None = None) -> bytes:
    """Read a logical file range from handed-over fragment data.

    Raises:
        NotHandedOverError: If the requested range overlaps a gap that was not handed over.
    """
    if offset < 0 or offset > manifest.size:
        raise ValueError(f"Invalid offset {offset} for file of size {manifest.size}")
    length = manifest.size - offset if length is None else length
    if length < 0 or offset + length > manifest.size:
        raise ValueError(f"Invalid length {length} at offset {offset} for file of size {manifest.size}")
    if len(data) != manifest.fragment_size:
        raise ValueError(f"Fragment data is {len(data)} bytes, expected {manifest.fragment_size}")

    end = offset + length
    result = bytearray()
    position = offset
    for fragment, blob_offset in _fragment_offsets(manifest):
        fragment_end = fragment.logical_offset + fragment.length
        if fragment_end <= position:
            continue
        if fragment.logical_offset > position:
            raise NotHandedOverError(
                f"Logical range ({position}, {fragment.logical_offset - position}) was not handed over"
            )
        if fragment_end >= end:
            start = blob_offset + (position - fragment.logical_offset)
            result += data[start : start + (end - position)]
            return bytes(result)
        start = blob_offset + (position - fragment.logical_offset)
        result += data[start : start + (fragment_end - position)]
        position = fragment_end
    if position < end:
        raise NotHandedOverError(f"Logical range ({position}, {end - position}) was not handed over")
    return bytes(result)
