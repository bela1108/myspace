from __future__ import annotations

import io
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypeAlias

from dissect.fat.c_fat import Fattype
from dissect.fat.exfat import ExFAT
from dissect.fat.fat import FATFS, RootDirectory

if TYPE_CHECKING:
    from collections.abc import Iterable
    from typing import BinaryIO

    from dissect.fat.fat import DirectoryEntry


@dataclass(frozen=True, slots=True)
class CollectionRange:
    """A byte range that was successfully collected from the evidence image.

    ``start`` and ``end`` are absolute image offsets and ``end`` is exclusive.
    A two-item tuple passed to :func:`analyze_evidence` is interpreted the same
    way: ``(start, end)``.  Use :meth:`from_offset_size` when the second value
    is a length instead of an end offset.

    Args:
        start: First collected byte in the image.
        end: First byte after the collected range.
        source: Optional stable label for the acquired segment.  It is copied to
            the per-file coverage rows so a corrected segment can be traced.
    """

    start: int
    end: int
    source: str | None = None

    def __post_init__(self) -> None:
        if self.start < 0:
            raise ValueError(f"Collection range start must not be negative: {self.start}")
        if self.end < self.start:
            raise ValueError(f"Collection range end precedes start: {self.start}:{self.end}")

    @property
    def offset(self) -> int:
        """Alias for ``start``, matching ``offset``/``length`` terminology."""
        return self.start

    @property
    def length(self) -> int:
        return self.end - self.start

    @classmethod
    def from_offset_size(cls, offset: int, size: int, source: str | None = None) -> CollectionRange:
        """Create a range from an absolute offset and a byte count."""
        if size < 0:
            raise ValueError(f"Collection range size must not be negative: {size}")
        return cls(offset, offset + size, source)

    @classmethod
    def from_value(cls, value: RangeLike, source: str | None = None) -> CollectionRange:
        """Normalise common range representations into a collection range."""
        if isinstance(value, cls):
            return value

        if isinstance(value, range):
            if value.step != 1:
                raise ValueError(f"Only contiguous ranges are supported: {value!r}")
            return cls(value.start, value.stop, source)

        if isinstance(value, Mapping):
            range_source = value.get("source", source)
            if "start" in value and "end" in value:
                return cls(int(value["start"]), int(value["end"]), range_source)
            if "offset" in value and "length" in value:
                return cls.from_offset_size(int(value["offset"]), int(value["length"]), range_source)
            if "offset" in value and "size" in value:
                return cls.from_offset_size(int(value["offset"]), int(value["size"]), range_source)
            raise ValueError(f"Unsupported collection range mapping: {value!r}")

        if isinstance(value, (tuple, list)) and len(value) == 2:
            return cls(int(value[0]), int(value[1]), source)

        start = getattr(value, "start", None)
        end = getattr(value, "end", None)
        if start is not None and end is not None:
            return cls(int(start), int(end), source)

        offset = getattr(value, "offset", None)
        size = getattr(value, "size", None)
        if offset is not None and size is not None:
            return cls.from_offset_size(int(offset), int(size), source)

        raise TypeError(f"Unsupported collection range: {value!r}")

    def to_dict(self) -> dict[str, int | str | None]:
        return {"start": self.start, "end": self.end, "length": self.length, "source": self.source}


RangeLike: TypeAlias = CollectionRange | range | Mapping[str, Any] | Sequence[int]


@dataclass(frozen=True, slots=True)
class ImageSegment:
    """One acquired image segment placed at its logical image offset."""

    range: CollectionRange
    fh: BinaryIO
    file_offset: int = 0

    def __post_init__(self) -> None:
        if self.file_offset < 0:
            raise ValueError(f"Segment file offset must not be negative: {self.file_offset}")


class SegmentedImage(io.RawIOBase):
    """A read-only, seekable view over the segments that were acquired.

    Bytes between segments are returned as zeroes so a filesystem parser can
    still reach later segments.  The same :class:`CollectionRange` objects are
    exposed as :attr:`ranges`; pass them to ``evidence()`` so bytes in the gaps
    are never reported as confirmed evidence.
    """

    def __init__(
        self,
        segments: Iterable[ImageSegment | tuple[RangeLike, BinaryIO]],
        size: int | None = None,
    ) -> None:
        super().__init__()
        normalised: list[ImageSegment] = []
        for segment in segments:
            if isinstance(segment, ImageSegment):
                normalised.append(segment)
            else:
                range_value, fh = segment
                normalised.append(ImageSegment(CollectionRange.from_value(range_value), fh))

        self.segments = sorted(normalised, key=lambda item: item.range.start)
        maximum = max((item.range.end for item in self.segments), default=0)
        if size is not None and size < maximum:
            raise ValueError(f"Image size {size} is smaller than segment end {maximum}")
        self.size = maximum if size is None else size
        self._position = 0

    @property
    def ranges(self) -> list[CollectionRange]:
        return [item.range for item in self.segments]

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._position

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            position = offset
        elif whence == io.SEEK_CUR:
            position = self._position + offset
        elif whence == io.SEEK_END:
            position = self.size + offset
        else:
            raise ValueError(f"Invalid whence: {whence}")
        if position < 0:
            raise ValueError(f"Negative seek position: {position}")
        self._position = position
        return self._position

    def read(self, size: int | None = -1) -> bytes:
        if size is None or size < 0:
            size = self.size - self._position
        end = min(self.size, self._position + size)
        result = bytearray()
        while self._position < end:
            segment = self._segment_at(self._position)
            if segment is None:
                next_start = min(
                    (item.range.start for item in self.segments if item.range.start > self._position),
                    default=end,
                )
                stop = min(end, next_start)
                result.extend(b"\x00" * (stop - self._position))
                self._position = stop
                continue

            stop = min(end, segment.range.end)
            segment.fh.seek(segment.file_offset + (self._position - segment.range.start))
            data = segment.fh.read(stop - self._position)
            if not data:
                result.extend(b"\x00" * (stop - self._position))
                self._position = stop
                continue
            result.extend(data)
            self._position += len(data)
        return bytes(result)

    def _segment_at(self, position: int) -> ImageSegment | None:
        for segment in self.segments:
            if segment.range.start <= position < segment.range.end:
                return segment
        return None


@dataclass(frozen=True, slots=True)
class FileRange:
    """A confirmed byte range relative to the start of a file."""

    offset: int
    length: int
    sources: tuple[str, ...] = ()

    @property
    def end(self) -> int:
        return self.offset + self.length

    def to_dict(self) -> dict[str, Any]:
        return {"offset": self.offset, "end": self.end, "length": self.length, "sources": list(self.sources)}


@dataclass(frozen=True, slots=True)
class ContentGap:
    """A file-content range that could not be confirmed from the collection."""

    offset: int
    length: int
    image_offset: int | None
    reason: str
    detail: str = ""

    @property
    def end(self) -> int:
        return self.offset + self.length

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "end": self.end,
            "length": self.length,
            "image_offset": self.image_offset,
            "reason": self.reason,
            "detail": self.detail,
        }


@dataclass(slots=True)
class DirectoryGap:
    """A gap in the directory evidence for one candidate file."""

    offset: int
    length: int
    reason: str
    path: str = ""
    logical_offset: int | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "length": self.length,
            "reason": self.reason,
            "path": self.path,
            "logical_offset": self.logical_offset,
            "detail": self.detail,
        }


@dataclass(slots=True)
class DirectoryEvidence:
    """Completeness of the directory evidence supporting a candidate file."""

    entry_complete: bool
    listing_complete: bool
    path_complete: bool
    entry_offsets: list[int]
    gaps: list[DirectoryGap]

    @property
    def complete(self) -> bool:
        return self.entry_complete and self.listing_complete and self.path_complete

    def to_dict(self) -> dict[str, Any]:
        return {
            "complete": self.complete,
            "entry_complete": self.entry_complete,
            "listing_complete": self.listing_complete,
            "path_complete": self.path_complete,
            "entry_offsets": self.entry_offsets,
            "gaps": [gap.to_dict() for gap in self.gaps],
        }


@dataclass(slots=True)
class ContentCoverage:
    """Byte-level confirmation for a candidate file's content."""

    total_bytes: int
    mapped_bytes: int
    confirmed_bytes: int
    confirmed_ranges: list[FileRange]
    gaps: list[ContentGap]

    @property
    def complete(self) -> bool:
        return self.total_bytes == self.confirmed_bytes and not self.gaps

    @property
    def ratio(self) -> float:
        if self.total_bytes == 0:
            return 1.0
        return self.confirmed_bytes / self.total_bytes

    @property
    def unconfirmed_bytes(self) -> int:
        return max(0, self.total_bytes - self.confirmed_bytes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_bytes": self.total_bytes,
            "mapped_bytes": self.mapped_bytes,
            "confirmed_bytes": self.confirmed_bytes,
            "unconfirmed_bytes": self.unconfirmed_bytes,
            "coverage": self.ratio,
            "complete": self.complete,
            "confirmed_ranges": [item.to_dict() for item in self.confirmed_ranges],
            "gaps": [gap.to_dict() for gap in self.gaps],
        }


@dataclass(slots=True)
class FileEvidence:
    """Evidence assessment for one candidate file."""

    path: str
    size: int
    cluster: int | None
    dataruns: list[tuple[int, int]]
    directory: DirectoryEvidence
    content: ContentCoverage

    @property
    def directory_complete(self) -> bool:
        return self.directory.complete

    @property
    def confirmed_bytes(self) -> int:
        return self.content.confirmed_bytes

    @property
    def unconfirmed_bytes(self) -> int:
        return self.content.unconfirmed_bytes

    @property
    def gaps(self) -> list[ContentGap | DirectoryGap]:
        return [*self.directory.gaps, *self.content.gaps]

    @property
    def status(self) -> str:
        if not self.directory.complete:
            return "directory_incomplete"
        if self.size == 0:
            return "empty"
        if self.content.complete:
            return "complete"
        if self.content.confirmed_bytes:
            return "content_partial"
        return "metadata_only"

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "size": self.size,
            "cluster": self.cluster,
            "dataruns": self.dataruns,
            "status": self.status,
            "directory_complete": self.directory_complete,
            "directory": self.directory.to_dict(),
            "content": self.content.to_dict(),
            "confirmed_bytes": self.confirmed_bytes,
            "unconfirmed_bytes": self.unconfirmed_bytes,
            "gaps": [gap.to_dict() for gap in self.gaps],
        }


@dataclass(slots=True)
class EvidenceReport:
    """Read-only evidence report for all candidate files in a filesystem."""

    files: list[FileEvidence]
    requested_ranges: list[CollectionRange]
    effective_ranges: list[CollectionRange]
    image_size: int
    warnings: list[str]

    def __iter__(self):
        return iter(self.files)

    def __len__(self) -> int:
        return len(self.files)

    def __getitem__(self, path: str) -> FileEvidence:
        return self.get(path)

    def get(self, path: str) -> FileEvidence:
        normalised = path.replace("\\", "/").lstrip("/")
        for item in self.files:
            if item.path == normalised:
                return item
        raise KeyError(path)

    @property
    def complete_files(self) -> list[FileEvidence]:
        return [item for item in self.files if item.status == "complete"]

    @property
    def partial_files(self) -> list[FileEvidence]:
        return [item for item in self.files if item.status == "content_partial"]

    @property
    def metadata_only_files(self) -> list[FileEvidence]:
        return [item for item in self.files if item.status == "metadata_only"]

    def to_dict(self) -> dict[str, Any]:
        return {
            "image_size": self.image_size,
            "requested_ranges": [item.to_dict() for item in self.requested_ranges],
            "effective_ranges": [item.to_dict() for item in self.effective_ranges],
            "warnings": self.warnings,
            "summary": {
                "candidate_files": len(self.files),
                "complete": len(self.complete_files),
                "content_partial": len(self.partial_files),
                "metadata_only": len(self.metadata_only_files),
                "confirmed_bytes": sum(item.confirmed_bytes for item in self.files),
                "total_bytes": sum(item.size for item in self.files),
            },
            "files": [item.to_dict() for item in self.files],
        }

    def to_json(self, **kwargs: Any) -> str:
        return json.dumps(self.to_dict(), indent=2, **kwargs)

    def report(self) -> str:
        """Render a compact human-readable table."""
        lines = [
            f"image={self.image_size} ranges={len(self.effective_ranges)} candidates={len(self.files)}",
            f"{'PATH':40} {'DIR':5} {'CONFIRMED':>13} {'STATUS':20} GAPS",
        ]
        for item in self.files:
            gaps = ", ".join(_gap_label(gap) for gap in item.gaps) or "-"
            confirmed = f"{item.confirmed_bytes}/{item.size}"
            lines.append(
                f"{_trim(item.path, 40):40} {'yes' if item.directory_complete else 'no':5} "
                f"{confirmed:>13} {item.status:20} {gaps}"
            )
        return "\n".join(lines)


@dataclass(frozen=True, slots=True)
class _Interval:
    start: int
    end: int
    sources: tuple[str, ...]


@dataclass(slots=True)
class _DirectoryState:
    complete: bool
    extents: list[tuple[int, int]]
    gaps: list[DirectoryGap]


@dataclass(slots=True)
class _DirectoryInfo:
    resolve_complete: bool
    state: _DirectoryState
    ancestor_gaps: list[DirectoryGap]


def analyze_evidence(
    fs: FATFS | ExFAT,
    ranges: RangeLike | Iterable[RangeLike] | None,
    *,
    include_directories: bool = False,
    image_size: int | None = None,
) -> EvidenceReport:
    """Build a read-only evidence report for a FAT or exFAT filesystem.

    Each returned candidate states whether its directory records are complete,
    how many content bytes are confirmed by the supplied collection ranges, and
    which image/file gaps limit that conclusion.

    Args:
        fs: A parsed :class:`~dissect.fat.fat.FATFS` or
            :class:`~dissect.fat.exfat.ExFAT` instance.
        ranges: One or more collected image ranges.  Items can be
            :class:`CollectionRange` objects, ``(start, end)`` tuples, Python
            ``range`` objects, or mappings with ``start``/``end`` or
            ``offset``/``length`` keys.  ``None`` means nothing was collected.
        include_directories: Also report directory candidates.  Regular files
            are always reported.
        image_size: Optional logical image size.  Defaults to the size of the
            underlying filesystem stream.

    Returns:
        An :class:`EvidenceReport` sorted by path.
    """
    if image_size is None:
        image_size = _stream_size(fs)

    requested = _coerce_ranges(ranges)
    warnings: list[str] = []
    intervals = _effective_intervals(requested, image_size, warnings)

    if isinstance(fs, FATFS):
        files = _analyze_fat(fs, intervals, image_size, include_directories, warnings)
    elif isinstance(fs, ExFAT):
        files = _analyze_exfat(fs, intervals, image_size, include_directories, warnings)
    else:
        raise TypeError(f"Unsupported filesystem type: {type(fs).__name__}")

    effective = [CollectionRange(item.start, item.end, ",".join(item.sources)) for item in intervals]
    files.sort(key=lambda item: item.path.lower())
    return EvidenceReport(files, requested, effective, image_size, warnings)


def _coerce_ranges(ranges: RangeLike | Iterable[RangeLike] | None) -> list[CollectionRange]:
    if ranges is None:
        return []
    if isinstance(ranges, (CollectionRange, range, Mapping)):
        return [CollectionRange.from_value(ranges)]
    if isinstance(ranges, (tuple, list)) and len(ranges) == 2 and all(isinstance(value, int) for value in ranges):
        return [CollectionRange(int(ranges[0]), int(ranges[1]))]
    return [CollectionRange.from_value(value) for value in ranges]


def _effective_intervals(ranges: list[CollectionRange], image_size: int, warnings: list[str]) -> list[_Interval]:
    clipped: list[_Interval] = []
    for item in ranges:
        start = min(max(item.start, 0), image_size)
        end = min(max(item.end, 0), image_size)
        if start == end:
            warnings.append(f"collection range {item.start}:{item.end} is outside the image")
            continue
        if start != item.start or end != item.end:
            warnings.append(f"collection range {item.start}:{item.end} clipped to {start}:{end}")
        sources = (item.source,) if item.source else (f"{item.start}:{item.end}",)
        clipped.append(_Interval(start, end, sources))
    return _merge_intervals(clipped)


def _merge_intervals(intervals: list[_Interval]) -> list[_Interval]:
    merged: list[_Interval] = []
    for item in sorted(intervals, key=lambda value: (value.start, value.end)):
        if merged and item.start <= merged[-1].end:
            previous = merged[-1]
            sources = tuple(dict.fromkeys([*previous.sources, *item.sources]))
            merged[-1] = _Interval(previous.start, max(previous.end, item.end), sources)
        else:
            merged.append(item)
    return merged


def _intersect(intervals: list[_Interval], start: int, end: int) -> list[_Interval]:
    result: list[_Interval] = []
    for item in intervals:
        if item.end <= start:
            continue
        if item.start >= end:
            break
        result.append(_Interval(max(item.start, start), min(item.end, end), item.sources))
    return result


def _subtract(intervals: list[_Interval], start: int, end: int) -> list[tuple[int, int]]:
    result: list[tuple[int, int]] = []
    cursor = start
    for item in _intersect(intervals, start, end):
        if item.start > cursor:
            result.append((cursor, item.start))
        cursor = max(cursor, item.end)
    if cursor < end:
        result.append((cursor, end))
    return result


def _stream_size(fs: FATFS | ExFAT) -> int:
    fh = fs.fh if isinstance(fs, FATFS) else fs.filesystem
    size = getattr(fh, "size", None)
    if isinstance(size, int):
        return size
    position = fh.tell()
    try:
        fh.seek(0, 2)
        return fh.tell()
    finally:
        fh.seek(position)


def _run_extents(
    runs: list[tuple[int, int]], base: int, block_size: int, size: int
) -> tuple[list[tuple[int, int]], int]:
    extents: list[tuple[int, int]] = []
    remaining = size
    for run_start, run_count in runs:
        if remaining <= 0:
            break
        length = min(run_count * block_size, remaining)
        extents.append((base + run_start * block_size, length))
        remaining -= length
    return extents, remaining


def _fat_listing_extents(
    fs: FATFS, directory: DirectoryEntry | RootDirectory
) -> tuple[list[tuple[int, int]], str | None]:
    try:
        if isinstance(directory, RootDirectory) and fs.type in (Fattype.FAT12, Fattype.FAT16):
            root_sector = fs.bpb.BPB_RsvdSecCnt + (fs.fat_size * fs.bpb.BPB_NumFATs)
            return [(root_sector * fs.sector_size, fs.bpb.BPB_RootEntCnt * 32)], None

        runs = directory.dataruns()
    except Exception as exc:
        return [], f"{type(exc).__name__}: {exc}"

    extents, remaining = _run_extents(runs, fs.first_data_sector * fs.sector_size, fs.cluster_size, directory.size)
    if remaining:
        return extents, f"directory chain maps {directory.size - remaining} of {directory.size} bytes"
    return extents, None


def _fat_directory_state(
    fs: FATFS, directory: DirectoryEntry | RootDirectory, intervals: list[_Interval], image_size: int
) -> _DirectoryState:
    extents, error = _fat_listing_extents(fs, directory)
    gaps: list[DirectoryGap] = []
    if error:
        try:
            directory_size = max(0, int(directory.size))
        except Exception:
            directory_size = 0
        gaps.append(DirectoryGap(0, directory_size, "unmapped_chain", _path_of(directory), detail=error))
    if extents:
        gaps.extend(_directory_image_gaps(extents, intervals, image_size, _path_of(directory)))
    return _DirectoryState(complete=not gaps, extents=extents, gaps=gaps)


def _directory_image_gaps(
    extents: list[tuple[int, int]], intervals: list[_Interval], image_size: int, path: str
) -> list[DirectoryGap]:
    gaps: list[DirectoryGap] = []
    for image_offset, length in extents:
        if length <= 0:
            continue
        valid = max(0, min(length, image_size - image_offset))
        if valid:
            for start, end in _subtract(intervals, image_offset, image_offset + valid):
                gaps.append(DirectoryGap(start, end - start, "not_collected", path))
        if valid < length:
            gaps.append(
                DirectoryGap(
                    image_offset + valid,
                    length - valid,
                    "outside_image",
                    path,
                    detail="extent extends beyond the logical image size",
                )
            )
    return gaps


def _logical_to_image(
    extents: list[tuple[int, int]], logical_offset: int, length: int
) -> tuple[list[tuple[int, int]], list[int]]:
    pieces: list[tuple[int, int]] = []
    unmapped: list[int] = []
    cursor = 0
    requested_end = logical_offset + length
    for image_offset, extent_length in extents:
        extent_start = cursor
        extent_end = cursor + extent_length
        overlap_start = max(logical_offset, extent_start)
        overlap_end = min(requested_end, extent_end)
        if overlap_start < overlap_end:
            pieces.append((image_offset + (overlap_start - extent_start), overlap_end - overlap_start))
        cursor = extent_end
        if cursor >= requested_end:
            break
    if cursor < requested_end:
        unmapped.append(cursor)
    return pieces, unmapped


def _entry_evidence(
    parent_state: _DirectoryState,
    logical_offset: int | None,
    length: int,
    intervals: list[_Interval],
    image_size: int,
    path: str,
) -> tuple[bool, list[int], list[DirectoryGap]]:
    if logical_offset is None or length == 0:
        return True, [], []

    pieces, unmapped = _logical_to_image(parent_state.extents, logical_offset, length)
    gaps: list[DirectoryGap] = []
    offsets: list[int] = []
    for image_offset, piece_length in pieces:
        offsets.append(image_offset)
        for start, end in _subtract(intervals, image_offset, image_offset + piece_length):
            gaps.append(DirectoryGap(start, end - start, "entry_not_collected", path))
    gaps.extend(
        DirectoryGap(
            0,
            max(0, logical_offset + length - logical),
            "unmapped_chain",
            path,
            logical_offset=logical,
            detail="directory stream does not map all entry bytes",
        )
        for logical in unmapped
    )
    return not gaps, offsets, gaps


def _analyse_fat_directory(
    fs: FATFS,
    directory: DirectoryEntry | RootDirectory,
    path: str,
    info: _DirectoryInfo,
    intervals: list[_Interval],
    image_size: int,
    include_directories: bool,
    candidates: list[FileEvidence],
    visited: set[tuple[int | None, str]],
) -> None:
    try:
        entries = list(directory.iterdir())
    except Exception as exc:
        info.ancestor_gaps.append(
            DirectoryGap(
                0,
                0,
                "unmapped_chain",
                path,
                detail=f"cannot enumerate directory: {type(exc).__name__}: {exc}",
            )
        )
        return

    for entry in entries:
        if entry.name in (".", "..") or entry.is_volume_id():
            continue

        child_path = f"{path}/{entry.name}" if path else entry.name
        entry_complete, entry_offsets, entry_gaps = _entry_evidence(
            info.state, entry.offset, entry.record_size, intervals, image_size, child_path
        )
        listing_gaps = [_retag(gap, "listing_not_collected") for gap in info.state.gaps]
        child_path_complete = info.resolve_complete and info.state.complete and entry_complete
        all_gaps = [*info.ancestor_gaps, *listing_gaps, *entry_gaps]

        if entry.is_directory():
            child_state = _fat_directory_state(fs, entry, intervals, image_size)
            child_info = _DirectoryInfo(child_path_complete, child_state, all_gaps)
            if include_directories:
                candidates.append(
                    _fat_candidate(
                        entry, child_path, info, entry_complete, entry_offsets, entry_gaps, intervals, image_size
                    )
                )

            key = (entry.cluster, child_path.lower())
            if key not in visited:
                visited.add(key)
                _analyse_fat_directory(
                    fs,
                    entry,
                    child_path,
                    child_info,
                    intervals,
                    image_size,
                    include_directories,
                    candidates,
                    visited,
                )
        else:
            candidates.append(
                _fat_candidate(
                    entry, child_path, info, entry_complete, entry_offsets, entry_gaps, intervals, image_size
                )
            )


def _fat_candidate(
    entry: DirectoryEntry,
    path: str,
    parent_info: _DirectoryInfo,
    entry_complete: bool,
    entry_offsets: list[int],
    entry_gaps: list[DirectoryGap],
    intervals: list[_Interval],
    image_size: int,
) -> FileEvidence:
    listing_gaps = [_retag(gap, "listing_not_collected") for gap in parent_info.state.gaps]
    gaps = [*parent_info.ancestor_gaps, *listing_gaps, *entry_gaps]
    path_complete = parent_info.resolve_complete and parent_info.state.complete and entry_complete
    directory = DirectoryEvidence(
        entry_complete=entry_complete,
        listing_complete=parent_info.state.complete,
        path_complete=path_complete,
        entry_offsets=entry_offsets,
        gaps=gaps,
    )

    try:
        size = int(entry.size)
    except Exception:
        size = 0
    extents, error = _fat_content_extents(entry)
    content = _content_coverage(
        size,
        extents,
        intervals,
        image_size,
        unmapped_reason=error,
    )
    try:
        dataruns = entry.dataruns()
    except Exception:
        dataruns = []
    return FileEvidence(path, size, entry.cluster, dataruns, directory, content)


def _fat_content_extents(entry: DirectoryEntry) -> tuple[list[tuple[int, int]], str | None]:
    try:
        size = int(entry.size)
    except Exception as exc:
        return [], f"{type(exc).__name__}: {exc}"
    if size <= 0:
        return [], None
    try:
        runs = entry.dataruns()
    except Exception as exc:
        return [], f"{type(exc).__name__}: {exc}"
    extents, remaining = _run_extents(
        runs, entry.fs.first_data_sector * entry.fs.sector_size, entry.fs.cluster_size, size
    )
    if remaining:
        return extents, f"FAT chain maps {size - remaining} of {size} bytes"
    return extents, None


def _content_coverage(
    size: int,
    extents: list[tuple[int, int]],
    intervals: list[_Interval],
    image_size: int,
    unmapped_reason: str | None = None,
) -> ContentCoverage:
    confirmed: list[FileRange] = []
    gaps: list[ContentGap] = []
    cursor = 0
    mapped = 0

    for image_offset, length in extents:
        if length <= 0 or cursor >= size:
            continue
        length = min(length, size - cursor)
        mapped += length
        valid = max(0, min(length, image_size - image_offset))
        if valid:
            confirmed.extend(
                FileRange(cursor + (item.start - image_offset), item.end - item.start, item.sources)
                for item in _intersect(intervals, image_offset, image_offset + valid)
            )
            for start, end in _subtract(intervals, image_offset, image_offset + valid):
                gaps.append(ContentGap(cursor + (start - image_offset), end - start, start, "not_collected"))
        if valid < length:
            gaps.append(
                ContentGap(
                    cursor + valid,
                    length - valid,
                    image_offset + valid,
                    "outside_image",
                    "file extent extends beyond the logical image size",
                )
            )
        cursor += length

    if cursor < size:
        gaps.append(
            ContentGap(
                cursor,
                size - cursor,
                None,
                "unmapped_chain",
                unmapped_reason or "file size exceeds the clusters mapped by the FAT chain",
            )
        )

    merged_confirmed = _merge_file_ranges(confirmed)
    return ContentCoverage(
        total_bytes=size,
        mapped_bytes=mapped,
        confirmed_bytes=sum(item.length for item in merged_confirmed),
        confirmed_ranges=merged_confirmed,
        gaps=_merge_content_gaps(gaps),
    )


def _merge_file_ranges(ranges: list[FileRange]) -> list[FileRange]:
    merged: list[FileRange] = []
    for item in sorted(ranges, key=lambda value: value.offset):
        if merged and item.offset <= merged[-1].end:
            previous = merged[-1]
            sources = tuple(dict.fromkeys([*previous.sources, *item.sources]))
            merged[-1] = FileRange(previous.offset, max(previous.end, item.end) - previous.offset, sources)
        else:
            merged.append(item)
    return merged


def _merge_content_gaps(gaps: list[ContentGap]) -> list[ContentGap]:
    merged: list[ContentGap] = []
    for item in sorted(gaps, key=lambda value: (value.offset, value.reason)):
        if merged:
            previous = merged[-1]
            adjacent = previous.offset + previous.length == item.offset
            same_image = (previous.image_offset is None and item.image_offset is None) or (
                previous.image_offset is not None and item.image_offset == previous.image_offset + previous.length
            )
            if previous.reason == item.reason and adjacent and same_image:
                merged[-1] = ContentGap(
                    previous.offset, previous.length + item.length, previous.image_offset, previous.reason
                )
                continue
        merged.append(item)
    return merged


def _analyse_exfat_directory(
    fs: ExFAT,
    children: Mapping[str, tuple[Any, Any]],
    path: str,
    info: _DirectoryInfo,
    intervals: list[_Interval],
    image_size: int,
    include_directories: bool,
    candidates: list[FileEvidence],
    visited: set[tuple[int, str]],
) -> None:
    for name, (file_, subdir) in children.items():
        child_path = f"{path}/{name}" if path else name
        logical_offset = getattr(file_, "_dirent_offset", None)
        dirent_size = int(getattr(file_, "_dirent_size", 0))
        dirent_extents = getattr(file_, "_dirent_extents", info.state.extents)
        entry_state = _DirectoryState(
            complete=True,
            extents=list(dirent_extents),
            gaps=[],
        )
        entry_complete, entry_offsets, entry_gaps = _entry_evidence(
            entry_state, logical_offset, dirent_size, intervals, image_size, child_path
        )
        path_complete = info.resolve_complete and info.state.complete and entry_complete

        is_directory = bool(file_.metadata.attributes.directory)
        if is_directory and include_directories:
            candidates.append(
                _exfat_candidate(
                    fs,
                    file_,
                    child_path,
                    info,
                    entry_complete,
                    entry_offsets,
                    entry_gaps,
                    intervals,
                    image_size,
                )
            )

        if is_directory and subdir:
            listing_state = _exfat_listing_state(fs, file_, intervals, image_size, child_path)
            listing_gaps = [_retag(gap, "listing_not_collected") for gap in info.state.gaps]
            child_info = _DirectoryInfo(
                path_complete,
                listing_state,
                [*info.ancestor_gaps, *listing_gaps, *entry_gaps],
            )
            key = (int(file_.stream.location), child_path.lower())
            if key not in visited:
                visited.add(key)
                _analyse_exfat_directory(
                    fs,
                    subdir,
                    child_path,
                    child_info,
                    intervals,
                    image_size,
                    include_directories,
                    candidates,
                    visited,
                )
        elif not is_directory:
            candidates.append(
                _exfat_candidate(
                    fs,
                    file_,
                    child_path,
                    info,
                    entry_complete,
                    entry_offsets,
                    entry_gaps,
                    intervals,
                    image_size,
                )
            )


def _exfat_listing_state(
    fs: ExFAT, file_: Any, intervals: list[_Interval], image_size: int, path: str
) -> _DirectoryState:
    extents, error = _exfat_file_extents(fs, file_)
    gaps: list[DirectoryGap] = []
    if error:
        gaps.append(DirectoryGap(0, int(file_.stream.data_length), "unmapped_chain", path, detail=error))
    gaps.extend(_directory_image_gaps(extents, intervals, image_size, path))
    return _DirectoryState(complete=not gaps, extents=extents, gaps=gaps)


def _exfat_candidate(
    fs: ExFAT,
    file_: Any,
    path: str,
    parent_info: _DirectoryInfo,
    entry_complete: bool,
    entry_offsets: list[int],
    entry_gaps: list[DirectoryGap],
    intervals: list[_Interval],
    image_size: int,
) -> FileEvidence:
    listing_gaps = [_retag(gap, "listing_not_collected") for gap in parent_info.state.gaps]
    gaps = [*parent_info.ancestor_gaps, *listing_gaps, *entry_gaps]
    path_complete = parent_info.resolve_complete and parent_info.state.complete and entry_complete
    directory = DirectoryEvidence(entry_complete, parent_info.state.complete, path_complete, entry_offsets, gaps)

    size = int(file_.stream.data_length)
    extents, error = _exfat_file_extents(fs, file_)
    content = _content_coverage(size, extents, intervals, image_size, unmapped_reason=error)
    return FileEvidence(path, size, int(file_.stream.location), _exfat_dataruns(fs, file_), directory, content)


def _exfat_file_extents(fs: ExFAT, file_: Any) -> tuple[list[tuple[int, int]], str | None]:
    size = int(file_.stream.data_length)
    if size <= 0:
        return [], None
    try:
        location = int(file_.stream.location)
        if file_.stream.flags.not_fragmented:
            runs = fs.runlist(location, not_fragmented=True, size=size)
        else:
            runs = fs.runlist(location, not_fragmented=False)
    except Exception as exc:
        return [], f"{type(exc).__name__}: {exc}"
    extents: list[tuple[int, int]] = []
    remaining = size
    for sector, count in runs:
        if remaining <= 0:
            break
        length = min(count * fs.sector_size, remaining)
        extents.append((sector * fs.sector_size, length))
        remaining -= length
    if remaining:
        return extents, f"exFAT runlist maps {size - remaining} of {size} bytes"
    return extents, None


def _exfat_dataruns(fs: ExFAT, file_: Any) -> list[tuple[int, int]]:
    try:
        if file_.stream.flags.not_fragmented:
            return fs.runlist(
                int(file_.stream.location),
                not_fragmented=True,
                size=int(file_.stream.data_length),
            )
        return fs.runlist(int(file_.stream.location), not_fragmented=False)
    except Exception:
        return []


def _analyze_fat(
    fs: FATFS,
    intervals: list[_Interval],
    image_size: int,
    include_directories: bool,
    warnings: list[str],
) -> list[FileEvidence]:
    root_state = _fat_directory_state(fs, fs.root, intervals, image_size)
    root_info = _DirectoryInfo(resolve_complete=True, state=root_state, ancestor_gaps=[])
    candidates: list[FileEvidence] = []
    _analyse_fat_directory(
        fs,
        fs.root,
        "",
        root_info,
        intervals,
        image_size,
        include_directories,
        candidates,
        set(),
    )
    if root_state.gaps:
        warnings.append("root directory listing is not fully collected")
    return candidates


def _analyze_exfat(
    fs: ExFAT,
    intervals: list[_Interval],
    image_size: int,
    include_directories: bool,
    warnings: list[str],
) -> list[FileEvidence]:
    root_entry = fs.files["/"][0]
    root_extents, error = _exfat_file_extents(fs, root_entry)
    gaps: list[DirectoryGap] = []
    if error:
        gaps.append(DirectoryGap(0, int(root_entry.stream.data_length), "unmapped_chain", detail=error))
    gaps.extend(_directory_image_gaps(root_extents, intervals, image_size, "/"))
    root_state = _DirectoryState(complete=not gaps, extents=root_extents, gaps=gaps)
    root_info = _DirectoryInfo(resolve_complete=True, state=root_state, ancestor_gaps=[])

    candidates: list[FileEvidence] = []
    _analyse_exfat_directory(
        fs,
        fs.files["/"][1],
        "",
        root_info,
        intervals,
        image_size,
        include_directories,
        candidates,
        set(),
    )
    if root_state.gaps:
        warnings.append("root directory listing is not fully collected")
    return candidates


def _path_of(directory: DirectoryEntry | RootDirectory) -> str:
    return directory.path.replace("\\", "/") if directory.path else ""


def _retag(gap: DirectoryGap, reason: str) -> DirectoryGap:
    if gap.reason != "not_collected":
        return gap
    return DirectoryGap(gap.offset, gap.length, reason, gap.path, gap.logical_offset, gap.detail)


def _gap_label(gap: ContentGap | DirectoryGap) -> str:
    if isinstance(gap, ContentGap):
        return f"{gap.reason}@file:{gap.offset}+{gap.length}"
    return f"{gap.reason}@image:{gap.offset}+{gap.length}"


def _trim(value: str, length: int) -> str:
    return value if len(value) <= length else value[: length - 1] + "~"


__all__ = [
    "CollectionRange",
    "ContentCoverage",
    "ContentGap",
    "DirectoryEvidence",
    "DirectoryGap",
    "EvidenceReport",
    "FileEvidence",
    "FileRange",
    "ImageSegment",
    "SegmentedImage",
    "analyze_evidence",
]
