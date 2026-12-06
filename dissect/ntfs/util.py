from __future__ import annotations

import struct
from collections import UserDict
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.cstruct import Enum
from dissect.util.stream import RunlistStream

from dissect.ntfs.c_ntfs import (
    ATTRIBUTE_FLAG_COMPRESSION_MASK,
    ATTRIBUTE_TYPE_CODE,
    DEFAULT_CLUSTER_SIZE,
    FILE_NUMBER_ROOT,
    SECTOR_SHIFT,
    SECTOR_SIZE,
)
from dissect.ntfs.exceptions import FilenameNotAvailableError, FileNotFoundError, VolumeNotAvailableError
from dissect.ntfs.stream import CompressedRunlistStream

if TYPE_CHECKING:
    from dissect.ntfs.attr import Attribute, AttributeListIssue
    from dissect.ntfs.c_ntfs import (
        c_ntfs,
    )
    from dissect.ntfs.mft import Mft
    from dissect.ntfs.ntfs import NTFS


@dataclass(frozen=True)
class StreamExtent:
    """One contiguous logical range of a stream and the physical evidence behind it.

    ``state`` is one of ``resident``, ``allocated``, ``sparse``, ``missing``, ``overlap`` or
    ``out-of-image``. A ``missing`` extent has no physical address: it represents a hole in the
    attribute-list evidence that must stay a hole instead of being filled with another attribute's
    data. An ``out-of-image`` extent is backed by a run that extends past the local image boundary.
    """

    logical_start: int
    logical_end: int | None
    state: str
    source_segment: int | None = None
    source_sequence: int | None = None
    source_lsn: int | None = None
    lcn: int | None = None
    physical_offset: int | None = None
    source_offset: int | None = None
    cluster_count: int = 0
    run_index: int | None = None
    uncertain: bool = False
    superseded: bool = False
    overlap: bool = False
    reason: str | None = None
    attribute: Attribute | None = None

    @property
    def start(self) -> int:
        """Alias for :attr:`logical_start`."""
        return self.logical_start

    @property
    def logical_offset(self) -> int:
        """Alias for :attr:`logical_start`."""
        return self.logical_start

    @property
    def end(self) -> int | None:
        """Alias for :attr:`logical_end`."""
        return self.logical_end

    @property
    def physical_source(self) -> int | None:
        """Return the physical byte offset that backs this extent, if any."""
        if self.physical_offset is not None:
            return self.physical_offset
        return self.source_offset

    @property
    def length(self) -> int | None:
        """Return the length of this extent, if its end is known."""
        if self.logical_end is None:
            return None
        return self.logical_end - self.logical_start

    @property
    def record_reference(self) -> tuple[int, int] | None:
        """Return the ``(segment, sequence)`` record reference that attests this extent."""
        if self.source_segment is None or self.source_sequence is None:
            return None
        return (self.source_segment, self.source_sequence)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation of this extent."""
        return {
            "logical_start": self.logical_start,
            "logical_end": self.logical_end,
            "length": self.length,
            "state": self.state,
            "source_segment": self.source_segment,
            "source_sequence": self.source_sequence,
            "source_lsn": self.source_lsn,
            "record_reference": self.record_reference,
            "lcn": self.lcn,
            "physical_offset": self.physical_offset,
            "source_offset": self.source_offset,
            "cluster_count": self.cluster_count,
            "run_index": self.run_index,
            "uncertain": self.uncertain,
            "superseded": self.superseded,
            "overlap": self.overlap,
            "reason": self.reason,
        }


class AttributeMap(UserDict):
    """Utility dictionary-like object for interacting with a collection of attributes.

    Allows convenient accessing of attributes added to this collection. For example:
    - Get attributes by name, e.g. ``attributes.DATA`` to get all ``$DATA`` attributes.
    - Get attributes by type code enum or integer, e.g. ``attributes[0x80]`` or ``attributes[ATTRIBUTE_TYPE_CODE.DATA]``.
    - Check attribute membership by enum or integer, e.g. ``0x80 in attributes`` or ``ATTRIBUTE_TYPE_CODE.DATA in attributes``.
    - Find all attributes with a given name and type, e.g. ``attributes.find("$I30", ATTRIBUTE_TYPE_CODE.INDEX_ROOT)``.

    Note that any data retrieval from an ``AttributeMap`` will always succeed and return an
    :class:`~dissect.ntfs.util.AttributeCollection`, either empty or containing one or more attributes.
    """  # noqa: E501

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.issues: list[AttributeListIssue] = []

    def __getattr__(self, attr: str) -> AttributeCollection:
        if attr in ATTRIBUTE_TYPE_CODE.__members__:
            return self[ATTRIBUTE_TYPE_CODE[attr]]

        return super().__getattribute__(attr)

    def __getitem__(self, item: ATTRIBUTE_TYPE_CODE | int) -> AttributeCollection:
        if isinstance(item, Enum):
            item = item.value
        collection = self.data.get(item, AttributeCollection())
        collection.issues = getattr(self, "issues", [])
        return collection

    def __contains__(self, key: ATTRIBUTE_TYPE_CODE | int) -> bool:
        if isinstance(key, Enum):
            key = key.value
        return super().__contains__(key)

    def add(self, attr: Attribute) -> None:
        """Add an attribute to the collection.

        Note that this is the only intended way to modify the :class:`AttributeMap`!

        Args:
            attr: The attribute to add.
        """
        key = attr.header.type.value
        if key not in self:
            self[key] = AttributeCollection()

        self[key].append(attr)

    def find(self, name: str, attr_type: ATTRIBUTE_TYPE_CODE) -> AttributeCollection:
        """Find attributes by name and attribute type.

        Args:
            name: The name of the attribute to find, usually ``""``.
            attr_type: The attribute type to find.
        """
        name = name.lower()
        result = AttributeCollection(
            [attr for attr in self.get(attr_type, AttributeCollection()) if attr.header.name.lower() == name]
        )
        result.issues = getattr(self, "issues", [])
        return result


class AttributeCollection(list):
    """Utility list-like object for interacting with a list of attributes.

    Allows convenient access to attribute properties for a list of one or more attributes.

    For example, if we have only one attribute we want to access the ``size``, we want to be able
    to do ``attribute_list.size`` instead of ``attribute_list[0].size``.

    Additionally, we can also provide functionality here that we want to perform on a group of
    attributes, like ``open()`` and ``size()``.
    """

    def __init__(self, *args: Any):
        super().__init__(*args)
        self.issues: list[AttributeListIssue] = []

    def __getattr__(self, attr: str) -> Any:
        if len(self) == 0:
            raise AttributeError("Attribute not found")

        if hasattr(self[0], attr):
            return getattr(self[0], attr)

        return super().__getattribute__(attr)

    def open(self, allocated: bool = False) -> BinaryIO:
        """Open the data streams on a list of attributes, resident or non-resident.

        Args:
            allocated: Use the actual stream size or the allocated stream size (i.e. include slack space or not).

        Returns:
            A file-like object for the data of this list of attributes.
        """
        attrs = self._get_stream_attrs()
        if not attrs:
            resident = [attr for attr in self if attr.header.resident and not attr.superseded]
            if not resident:
                raise FileNotFoundError("No readable $DATA attributes")
            return resident[0].header.open()

        ntfs = attrs[0].record.ntfs

        ensure_volume(ntfs)

        runs = self._get_dataruns(attrs)
        size = attrs[0].header.allocated_size if allocated else attrs[0].header.size

        # An incomplete set of extents must not shorten the logical stream. Keep the tail as a
        # sparse hole so reads stay at the correct logical offsets.
        covered = sum(count for _, count in runs)
        needed = -(-size // ntfs.cluster_size)
        if covered < needed and not (attrs[0].header.flags & ATTRIBUTE_FLAG_COMPRESSION_MASK):
            runs.append((None, needed - covered))

        if attrs[0].header.flags & ATTRIBUTE_FLAG_COMPRESSION_MASK:
            return CompressedRunlistStream(
                ntfs.fh,
                runs,
                size,
                ntfs.cluster_size,
                attrs[0].header.compression_unit,
            )

        return RunlistStream(
            ntfs.fh,
            runs,
            size,
            ntfs.cluster_size,
        )

    def size(self, allocated: bool = False) -> int:
        """Retrieve the data stream size for this list of attributes.

        Args:
            allocated: Return the actual stream size or the allocated stream size (i.e. include slack space or not).

        Returns:
            The requested stream size.
        """
        attrs = self._get_stream_attrs()
        if attrs:
            return attrs[0].header.allocated_size if allocated else attrs[0].header.size

        resident = [attr for attr in self if attr.header.resident and not attr.superseded]
        if not resident:
            raise FileNotFoundError("No readable $DATA attributes")
        return resident[0].header.size

    def dataruns(self) -> list[tuple[int, int]]:
        """Get the dataruns for this list of attributes.

        Raises:
            TypeError: If attribute is resident.
        """
        return self._get_dataruns()

    def _get_stream_attrs(self) -> list[Attribute]:
        return sorted(
            (attr for attr in self if not attr.header.resident and not attr.superseded),
            key=lambda attr: attr.header.lowest_vcn or 0,
        )

    def _get_dataruns(self, attrs: list[Attribute] | None = None) -> list[tuple[int, int]]:
        attrs = attrs or self._get_stream_attrs()

        runs = []
        vcn = 0

        for attr in attrs:
            lowest_vcn = attr.header.lowest_vcn or 0

            if lowest_vcn > vcn:
                # Preserve the logical hole. Without this, RunlistStream would serve the next
                # extent's physical data at the missing extent's logical offset.
                runs.append((None, lowest_vcn - vcn))
                vcn = lowest_vcn

            skip = max(0, vcn - lowest_vcn)
            for lcn, count in attr.header.dataruns():
                if skip:
                    used = min(skip, count)
                    skip -= used
                    count -= used
                    if lcn is not None:
                        lcn += used
                    if count == 0:
                        continue

                runs.append((lcn, count))
                vcn += count

        if not attrs and any(attr.header.resident for attr in self):
            raise TypeError("Attribute is resident and has no dataruns")

        return runs

    def provenance(self, cluster_size: int | None = None) -> list[StreamExtent]:
        """Return the physical provenance of every logical range in this stream.

        Physical sources are reported per data run, while resident data is attributed to the MFT
        record that stores it. Gaps in the attribute-list evidence become ``missing`` extents with
        no physical address, so a later extent is never silently moved to an earlier offset.
        """
        extents: list[StreamExtent] = []
        nonresident = sorted(self, key=lambda attr: attr.header.lowest_vcn or 0)
        stream_attrs = [attr for attr in nonresident if not attr.header.resident]
        cluster_size = cluster_size or DEFAULT_CLUSTER_SIZE
        size = None
        volume_size = None

        for attr in stream_attrs:
            if attr.record and attr.record.ntfs:
                cluster_size = attr.record.ntfs.cluster_size
                if attr.record.ntfs.fh:
                    fh = attr.record.ntfs.fh
                    try:
                        current = fh.tell()
                        fh.seek(0, 2)
                        volume_size = fh.tell()
                        fh.seek(current)
                    except (AttributeError, OSError, ValueError):
                        volume_size = None
                break

        readable = [attr for attr in stream_attrs if not attr.superseded]
        if readable:
            size = readable[0].header.size

        for attr in self:
            if not attr.header.resident:
                continue

            source_segment = attr.record.segment if attr.record else None
            source_sequence = attr.record.header.SequenceNumber if attr.record and attr.record.header else None
            source_lsn = attr.record.header.Lsn if attr.record and attr.record.header else None
            source_offset = None
            if attr.record and attr.record.offset is not None:
                source_offset = attr.record.offset + attr.header.offset + attr.header.header.Form.Resident.ValueOffset

            extents.append(
                StreamExtent(
                    logical_start=0,
                    logical_end=attr.header.size,
                    state="resident",
                    source_segment=source_segment,
                    source_sequence=source_sequence,
                    source_lsn=source_lsn,
                    source_offset=source_offset,
                    uncertain=attr.superseded,
                    superseded=attr.superseded,
                    attribute=attr,
                )
            )

        position = 0
        for attr in stream_attrs:
            lowest_vcn = attr.header.lowest_vcn or 0
            start = lowest_vcn * cluster_size
            previous_position = position

            if start > position:
                extents.append(
                    StreamExtent(
                        logical_start=position,
                        logical_end=start,
                        state="missing",
                        uncertain=True,
                        reason="vcn-gap",
                        attribute=None,
                    )
                )
                position = start
            elif start < position:
                extents.append(
                    StreamExtent(
                        logical_start=max(start, position),
                        logical_end=None,
                        state="overlap",
                        source_segment=attr.record.segment if attr.record else None,
                        source_sequence=attr.record.header.SequenceNumber
                        if attr.record and attr.record.header
                        else None,
                        source_lsn=attr.record.header.Lsn if attr.record and attr.record.header else None,
                        uncertain=True,
                        overlap=True,
                        superseded=attr.superseded,
                        reason="vcn-overlap",
                        attribute=attr,
                    )
                )
                position = start

            run_position = start
            for run_index, (lcn, count) in enumerate(attr.header.dataruns()):
                run_start = run_position
                run_end = run_start + count * cluster_size
                physical_offset = None if lcn is None else lcn * cluster_size

                if physical_offset is not None and volume_size is not None:
                    physically_present = max(0, min(run_end - run_start, volume_size - physical_offset))
                    if physically_present < run_end - run_start:
                        cut = run_start + physically_present
                        if physically_present:
                            extents.append(
                                StreamExtent(
                                    logical_start=run_start,
                                    logical_end=cut,
                                    state="allocated",
                                    source_segment=attr.record.segment if attr.record else None,
                                    source_sequence=attr.record.header.SequenceNumber
                                    if attr.record and attr.record.header
                                    else None,
                                    source_lsn=attr.record.header.Lsn if attr.record and attr.record.header else None,
                                    lcn=lcn,
                                    physical_offset=physical_offset,
                                    cluster_count=count,
                                    run_index=run_index,
                                    uncertain=attr.superseded,
                                    superseded=attr.superseded,
                                    attribute=attr,
                                )
                            )

                        extents.append(
                            StreamExtent(
                                logical_start=cut,
                                logical_end=run_end,
                                state="out-of-image",
                                source_segment=attr.record.segment if attr.record else None,
                                source_sequence=attr.record.header.SequenceNumber
                                if attr.record and attr.record.header
                                else None,
                                source_lsn=attr.record.header.Lsn if attr.record and attr.record.header else None,
                                lcn=lcn,
                                physical_offset=volume_size,
                                cluster_count=count,
                                run_index=run_index,
                                uncertain=True,
                                superseded=attr.superseded,
                                reason="image-truncated",
                                attribute=attr,
                            )
                        )
                        run_position = run_end
                        continue

                extents.append(
                    StreamExtent(
                        logical_start=run_start,
                        logical_end=run_end,
                        state="sparse" if lcn is None else "allocated",
                        source_segment=attr.record.segment if attr.record else None,
                        source_sequence=attr.record.header.SequenceNumber
                        if attr.record and attr.record.header
                        else None,
                        source_lsn=attr.record.header.Lsn if attr.record and attr.record.header else None,
                        lcn=lcn,
                        physical_offset=physical_offset,
                        cluster_count=count,
                        run_index=run_index,
                        uncertain=attr.superseded,
                        superseded=attr.superseded,
                        attribute=attr,
                    )
                )
                run_position = run_end

            position = max(previous_position, run_position)

        if size is not None and position < size:
            extents.append(
                StreamExtent(
                    logical_start=position,
                    logical_end=size,
                    state="missing",
                    uncertain=True,
                    reason="runs-exhausted",
                )
            )

        for issue in self.issues:
            start = issue.entry.LowestVcn * cluster_size
            for i, extent in enumerate(extents):
                if extent.logical_start != start or extent.state != "missing":
                    continue

                extents[i] = replace(
                    extent,
                    source_segment=issue.segment,
                    source_sequence=issue.sequence,
                    reason=issue.reason,
                )
                break
            else:
                next_starts = [extent.logical_start for extent in extents if extent.logical_start > start]
                end = min(next_starts) if next_starts else size
                extents.append(
                    StreamExtent(
                        logical_start=start,
                        logical_end=end,
                        state="missing",
                        source_segment=issue.segment,
                        source_sequence=issue.sequence,
                        uncertain=True,
                        reason=issue.reason,
                    )
                )

        return sorted(extents, key=lambda extent: (extent.logical_start, extent.state, extent.physical_offset or -1))

    def boundaries(self, cluster_size: int | None = None) -> list[int]:
        """Return all logical offsets where the physical source or evidence state changes."""
        result = set()
        for extent in self.provenance(cluster_size):
            result.add(extent.logical_start)
            if extent.logical_end is not None:
                result.add(extent.logical_end)
        return sorted(result)

    def extents(self, cluster_size: int | None = None) -> list[StreamExtent]:
        """Alias for :meth:`provenance`."""
        return self.provenance(cluster_size)

    def segments(self, cluster_size: int | None = None) -> list[StreamExtent]:
        """Alias for :meth:`provenance`."""
        return self.provenance(cluster_size)


def apply_fixup(data: bytes) -> bytes:
    """Parse and apply fixup data from ``MULTI_SECTOR_HEADER`` to the given bytes.

    Args:
        data: The bytes to fixup

    Returns:
        The fixed up bytes.
    """
    data = bytearray(data)
    view = memoryview(data)

    fixup_offset = struct.unpack("<H", view[4:6])[0]
    fixup_count = len(data) >> SECTOR_SHIFT

    if (
        # The fixup offset must be even
        fixup_offset & 1
        # The end of the fixup array should not exceed SECTOR_SIZE
        or fixup_offset + (fixup_count + 1) * 2 > SECTOR_SIZE
        # Must have at least one fixup
        or fixup_count == 0
        # And the amount of fixups must match the amount of sectors we have data of
        or fixup_count * SECTOR_SIZE > len(data)
    ):
        raise ValueError(f"Fixup offset out of range: {fixup_offset}")

    fixup = view[fixup_offset:]
    sample = fixup[:2]
    fixup = fixup[2:]

    ptr = view[SECTOR_SIZE - 2 :]
    for _ in range(fixup_count):
        if ptr[:2] != sample:
            raise ValueError("Fixup mismatch")

        ptr[:2] = fixup[:2]
        fixup = fixup[2:]
        ptr = ptr[SECTOR_SIZE:]

    return bytes(data)


def ensure_volume(ntfs: NTFS) -> None:
    """Check if a volume is available for reading.

    A volume in this context refers to a disk or other file that contains the raw NTFS data, not contained
    in system files like the ``$MFT``.

    Raises:
        VolumeNotAvailableError: If a volume is not available.
    """
    if not ntfs or not ntfs.fh:
        raise VolumeNotAvailableError


def get_full_path(mft: Mft, name: str, parent: c_ntfs._MFT_SEGMENT_REFERENCE, seen: set[str] | None = None) -> str:
    """Walk up parent file references to construct a full path.

    Args:
        mft: The MFT object to use for looking up file references.
        name: The file name to use.
        parent: The parent reference to start backtracking from.

    Raises:
        FilenameNotAvailableError: If an MFT record has no filename.
    """
    seen = seen or set()

    path = [name]

    while True:
        parent_ref = segment_reference(parent)
        if parent_ref == FILE_NUMBER_ROOT:
            break

        if parent_ref in seen:
            path.append("<recursion>")
            break

        seen.add(parent_ref)

        try:
            record = mft.get(parent_ref)
            if not record.filename:
                raise FilenameNotAvailableError("No filename")  # noqa: TRY301

            if record.header.SequenceNumber != parent.SequenceNumber:
                path.append(f"<broken_reference_0x{parent_ref:x}#{parent.SequenceNumber}>")
                break

            path.append(record.filename)

            parent = record.attributes.FILE_NAME.attr.ParentDirectory
        except Exception:
            path.append(f"<unknown_segment_0x{parent_ref:x}>")
            break

    return "\\".join(path[::-1])


def ts_to_ns(ts: int) -> int:
    """Convert Windows timestamps to nanosecond timestamps."""
    return (ts * 100) - 11644473600000000000


def segment_reference(reference: c_ntfs._MFT_SEGMENT_REFERENCE) -> int:
    """Helper to calculate the complete segment number from a cstruct MFT segment reference.

    Args:
        reference: A cstruct _MFT_SEGMENT_REFERENCE instance to return the complete segment number of.
    """
    return reference.SegmentNumberLowPart | (reference.SegmentNumberHighPart << 32)


def varint(buf: bytes) -> int:
    """Parse variable integers.

    Dataruns in NTFS are stored as a tuple of variable sized integers. The size of each integer is
    stored in the first byte, 4 bits for each integer. This logic can be seen in
    :func:`AttributeHeader.dataruns <dissect.ntfs.attr.AttributeHeader.dataruns>`.

    This function only parses those variable amount of bytes into actual integers. To do that, we
    simply pad the bytes to 8 bytes long and parse it as a signed 64 bit integer. We pad with 0xff
    if the number is negative and 0x00 otherwise.

    Args:
        buf: The byte buffer to parse a varint from.
    """
    if len(buf) < 8:
        buf += (b"\xff" if buf[-1] & 0x80 else b"\x00") * (8 - len(buf))

    return struct.unpack("<q", buf)[0]


def bsf(value: int) -> int:
    """Count the number of trailing zero bits in an integer of a given size.

    Args:
        value: The integer to count trailing zero bits in.
    """
    return (value & -value).bit_length() - 1 if value else 0
