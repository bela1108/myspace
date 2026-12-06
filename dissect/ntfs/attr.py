from __future__ import annotations

import io
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.util.stream import RangeStream, RunlistStream
from dissect.util.ts import wintimestamp

from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE, IO_REPARSE_TAG, c_ntfs
from dissect.ntfs.exceptions import Error, MftNotAvailableError, VolumeNotAvailableError
from dissect.ntfs.util import ensure_volume, get_full_path, segment_reference, ts_to_ns, varint

if TYPE_CHECKING:
    from collections.abc import Iterator
    from datetime import datetime

    from dissect.ntfs.mft import MftRecord


class Attribute:
    """Parse and interact with MFT attributes.

    Wrapper for an :class:`AttributeHeader` and :class:`AttributeRecord` combination.

    Args:
        record: The MFT record this attribute belongs to.
        header: The AttributeHeader for this Attribute.
    """

    __slots__ = ("attribute", "header", "record", "superseded")

    def __init__(self, header: AttributeHeader, record: MftRecord | None = None):
        self.header = header
        self.record = record
        self.attribute = None
        # Set when an $ATTRIBUTE_LIST entry proves that a newer extent supersedes this one.
        # Superseded attributes are kept in the attribute map as evidence, but must not be used
        # as a fallback when reading stream data.
        self.superseded = False

        if header.type in ATTRIBUTE_CLASS_MAP:
            # The attribute may be non-resident when we have no volume
            try:
                self.attribute = AttributeRecord.from_fh(header.open(), header.type, record)
            except VolumeNotAvailableError:
                pass

    def __getattr__(self, attr: str) -> Any:
        return getattr(self.attribute, attr)

    def __repr__(self) -> str:
        return f"<${self.header.type.name} name={self.header.name}>"

    @classmethod
    def from_fh(cls, fh: BinaryIO, record: MftRecord | None = None) -> Attribute:
        """Parse an attribute from a file-like object.

        Args:
            fh: The file-like object to parse an attribute from.
            record: The MFT record this attribute belongs to.
        """
        return cls(AttributeHeader(fh, 0, record), record)

    @classmethod
    def from_bytes(cls, data: bytes, record: MftRecord | None = None) -> Attribute:
        """Parse an attribute from bytes.

        Args:
            data: The bytes to parse.
            record: The MFT record this attribute belongs to.
        """
        return Attribute.from_fh(io.BytesIO(data), record)

    @property
    def type(self) -> ATTRIBUTE_TYPE_CODE:
        """Return the attribute type."""
        return self.header.type

    @property
    def resident(self) -> bool:
        """Return whether this attribute is resident or not."""
        return self.header.resident

    @property
    def name(self) -> str:
        """Return the name of this attribute."""
        return self.header.name

    @property
    def record_reference(self) -> tuple[int, int] | None:
        """Return the ``(segment, sequence)`` reference of the record that stores this attribute."""
        if not self.record or self.record.segment is None or not self.record.header:
            return None
        return (self.record.segment, self.record.header.SequenceNumber)

    def dataruns(self) -> list[tuple[int, int]]:
        """Return the dataruns of this attribute, if non-resident.

        Raises:
            TypeError: If attribute is resident.
        """
        return self.header.dataruns()

    def open(self) -> BinaryIO:
        """Open a file-like object for this attribute's data.

        Raises:
            VolumeNotAvailableError: If no volume is available.
        """
        return self.header.open()

    def data(self) -> bytes:
        """Read and return all the data of this attribute.

        Raises:
            VolumeNotAvailableError: If no volume is available.
        """
        return self.header.data()


class AttributeHeader:
    """Parse attribute headers.

    Args:
        record: The MFT record this attribute belongs to.
        fh: The file-like object to parse an attribute header from.
        offset: The offset in the file-like object to parse an attribute header from.
    """

    __slots__ = ("fh", "header", "offset", "record")

    def __init__(self, fh: BinaryIO, offset: int, record: MftRecord | None = None):
        self.fh = fh
        self.offset = offset
        self.record = record

        fh.seek(offset)
        self.header = c_ntfs._ATTRIBUTE_RECORD_HEADER(fh)

    def __repr__(self) -> str:
        return f"<${self.type.name} size={self.size}>"

    @classmethod
    def from_bytes(cls, data: bytes, record: MftRecord | None = None) -> AttributeHeader:
        """Parse an attribute header from bytes.

        Args:
            data: The bytes to parse.
            record: The MFT record this attribute belongs to.
        """
        return cls(io.BytesIO(data), 0, record)

    @property
    def type(self) -> ATTRIBUTE_TYPE_CODE:
        """Return the attribute type."""
        return self.header.TypeCode

    @property
    def resident(self) -> bool:
        """Return whether this attribute is resident or not."""
        return self.header.FormCode == 0

    @property
    def record_length(self) -> int:
        """Return the record length of this attribute."""
        return self.header.RecordLength

    @property
    def name(self) -> str:
        """Return the name of this attribute."""
        self.fh.seek(self.offset + self.header.NameOffset)
        return self.fh.read(self.header.NameLength * 2).decode("utf-16-le")

    @property
    def flags(self) -> int:
        """Return the attribute flags."""
        return self.header.Flags

    @property
    def instance(self) -> int:
        """Return the attribute instance number."""
        return self.header.Instance

    @property
    def size(self) -> int:
        """Return the data size of this attribute."""
        return self.header.Form.Resident.ValueLength if self.resident else self.header.Form.Nonresident.FileSize

    @property
    def allocated_size(self) -> int | None:
        """Return the allocated size if non-resident, else None."""
        return self.header.Form.Nonresident.AllocatedLength if not self.resident else None

    @property
    def lowest_vcn(self) -> int | None:
        """Return the lowest VCN if non-resident, else None."""
        return self.header.Form.Nonresident.LowestVcn if not self.resident else None

    @property
    def highest_vcn(self) -> int | None:
        """Return the highest VCN if non-resident, else None."""
        return self.header.Form.Nonresident.HighestVcn if not self.resident else None

    @property
    def compression_unit(self) -> int | None:
        """Return the compression unit if non-resident, else None."""
        return self.header.Form.Nonresident.CompressionUnit if not self.resident else None

    def dataruns(self) -> list[tuple[int, int]]:
        """Return the dataruns of this attribute, if non-resident.

        Raises:
            TypeError: If attribute is resident.
        """
        if self.resident:
            raise TypeError("Resident attributes don't have dataruns")

        fh = self.fh

        fh.seek(self.offset + self.header.Form.Nonresident.MappingPairsOffset)

        runs = []
        run_offset = None
        run_size = None
        offset = 0

        while True:
            value = fh.read(1)[0]  # Get the integer value
            if value == 0:
                break

            size_len = value & 0xF
            offset_len = (value >> 4) & 0xF

            run_size = varint(fh.read(size_len))
            if offset_len == 0:  # Sparse run
                run_offset = None
            else:
                run_offset = offset = offset + varint(fh.read(offset_len))

            runs.append((run_offset, run_size))

        return runs

    def open(self) -> BinaryIO:
        """Open a file-like object for this attribute's data.

        Raises:
            VolumeNotAvailableError: If no volume is available.
        """
        if self.resident:
            return RangeStream(
                self.fh,
                self.offset + self.header.Form.Resident.ValueOffset,
                self.size,
            )

        ntfs = self.record.ntfs if self.record else None
        ensure_volume(ntfs)

        return RunlistStream(
            ntfs.fh,
            self.dataruns(),
            self.size,
            ntfs.cluster_size,
        )

    def data(self) -> bytes:
        """Read and return all the data of this attribute.

        Raises:
            VolumeNotAvailableError: If no volume is available.
        """
        return self.open().read()


class AttributeRecord:
    """Parse attribute records.

    Args:
        record: The MFT record this attribute belongs to.
        fh: The file-like object to parse an attribute record from.
    """

    __slots__ = ("record",)

    def __init__(self, fh: BinaryIO, record: MftRecord | None = None):
        self.record = record

    @classmethod
    def from_fh(cls, fh: BinaryIO, attr_type: ATTRIBUTE_TYPE_CODE, record: MftRecord | None = None) -> AttributeRecord:
        """Parse an attribute from a file-like object.

        Selects a more specific :class:`AttributeRecord` class if one is available for the given attribute type.

        Args:
            fh: The file-like object to parse an attribute from.
            attr_type: The attribute type to parse.
            record: The MFT record this attribute belongs to.
        """
        return ATTRIBUTE_CLASS_MAP.get(attr_type, cls)(fh, record)


@dataclass(frozen=True)
class AttributeListIssue:
    """An ``$ATTRIBUTE_LIST`` entry that could not be resolved to its original attribute.

    Attributes:
        entry: The raw ``$ATTRIBUTE_LIST`` entry.
        segment: The segment number the entry refers to.
        sequence: The record sequence number the entry expects.
        reason: A short machine readable reason (``missing``, ``stale`` or ``no-match``).
    """

    entry: Any
    segment: int
    sequence: int
    reason: str


class AttributeList(AttributeRecord):
    """Specific :class:`AttributeRecord` parser for ``$ATTRIBUTE_LIST``."""

    __slots__ = ("entries", "issues")

    def __init__(self, fh: BinaryIO, record: MftRecord | None = None):
        super().__init__(fh, record)

        offset = 0
        self.entries = []
        self.issues: list[AttributeListIssue] = []

        while True:
            fh.seek(offset)

            try:
                entry = c_ntfs._ATTRIBUTE_LIST_ENTRY(fh)
            except EOFError:
                break

            if entry.RecordLength == 0:
                break

            self.entries.append(entry)
            offset += entry.RecordLength

    def __repr__(self) -> str:
        return "<$ATTRIBUTE_LIST>"

    def attributes(self) -> Iterator[Attribute]:
        """Resolve all entries in this ``$ATTRIBUTE_LIST`` to the attributes they attest.

        An entry describes one specific attribute by its type, name and lowest VCN. Extension
        records are only used when both their record sequence and (when present) their base record
        reference still match the entry. A missing or recycled record produces an issue instead of
        silently substituting an attribute from another record.
        """
        if not self.record:
            raise MftNotAvailableError("Can't iterate $ATTRIBUTE_LIST attributes without a bounded MFT record")

        self.issues = []
        base_record = self.record
        seen = set()

        for entry in self.entries:
            segment = segment_reference(entry.SegmentReference)
            if segment == 0:
                continue

            # The base record itself is already parsed and added by MftRecord.attributes().
            # Entries pointing at it only attest those existing attributes.
            if segment == base_record.segment:
                if self._sequence_mismatch(entry, base_record):
                    self.issues.append(
                        AttributeListIssue(entry, segment, entry.SegmentReference.SequenceNumber, "stale")
                    )
                continue

            try:
                record = base_record.ntfs.mft(segment)
            except (Error, EOFError, IndexError, ValueError):
                self.issues.append(AttributeListIssue(entry, segment, entry.SegmentReference.SequenceNumber, "missing"))
                continue

            if self._sequence_mismatch(entry, record):
                self.issues.append(AttributeListIssue(entry, segment, entry.SegmentReference.SequenceNumber, "stale"))
                continue

            # An extension record must point back to the record that owns the attribute list.
            # Some writers leave the back reference empty, so only reject a non-empty mismatch.
            base_reference = record.header.BaseFileRecordSegment
            referenced_base = segment_reference(base_reference)
            if referenced_base and (
                referenced_base != base_record.segment
                or (
                    base_reference.SequenceNumber and base_reference.SequenceNumber != base_record.header.SequenceNumber
                )
            ):
                self.issues.append(AttributeListIssue(entry, segment, entry.SegmentReference.SequenceNumber, "stale"))
                continue

            matched = False
            entry_name = entry.AttributeName or ""

            for attr_list in record.attributes.values():
                for attr in attr_list:
                    if attr.type != entry.AttributeTypeCode or attr.name != entry_name:
                        continue

                    lowest_vcn = attr.header.lowest_vcn or 0
                    if lowest_vcn != entry.LowestVcn:
                        continue

                    key = (
                        segment,
                        record.header.SequenceNumber,
                        attr.type,
                        attr.name,
                        lowest_vcn,
                        attr.header.instance,
                    )
                    if key in seen:
                        continue

                    seen.add(key)
                    matched = True
                    yield attr

            if not matched:
                self.issues.append(
                    AttributeListIssue(entry, segment, entry.SegmentReference.SequenceNumber, "no-match")
                )

    @staticmethod
    def _sequence_mismatch(entry: Any, record: MftRecord) -> bool:
        """Return whether a record no longer matches the generation referenced by an entry."""
        expected = entry.SegmentReference.SequenceNumber
        return bool(expected) and expected != record.header.SequenceNumber


class StandardInformation(AttributeRecord):
    """Specific :class:`AttributeRecord` parser for ``$STANDARD_INFORMATION``."""

    __slots__ = ("attr",)

    def __init__(self, fh: BinaryIO, record: MftRecord | None = None):
        super().__init__(fh, record)
        # Data can be less than the _STANDARD_INFORMATION structure size, so pad remaining fields with null bytes
        data = fh.read().ljust(len(c_ntfs._STANDARD_INFORMATION), b"\x00")
        self.attr = c_ntfs._STANDARD_INFORMATION(data)

    def __repr__(self) -> str:
        return "<$STANDARD_INFORMATION>"

    @property
    def creation_time(self) -> datetime:
        """Return the ``$STANDARD_INFORMATION`` ``CreationTime``."""
        return wintimestamp(self.attr.CreationTime)

    @property
    def creation_time_ns(self) -> int:
        """Return the ``$STANDARD_INFORMATION`` ``CreationTime`` in nanoseconds."""
        return ts_to_ns(self.attr.CreationTime)

    @property
    def last_modification_time(self) -> datetime:
        """Return the ``$STANDARD_INFORMATION`` ``LastModificationTime``."""
        return wintimestamp(self.attr.LastModificationTime)

    @property
    def last_modification_time_ns(self) -> int:
        """Return the ``$STANDARD_INFORMATION`` ``LastModificationTime`` in nanoseconds."""
        return ts_to_ns(self.attr.LastModificationTime)

    @property
    def last_change_time(self) -> datetime:
        """Return the ``$STANDARD_INFORMATION`` ``LastChangeTime``."""
        return wintimestamp(self.attr.LastChangeTime)

    @property
    def last_change_time_ns(self) -> int:
        """Return the ``$STANDARD_INFORMATION`` ``LastChangeTime`` in nanoseconds."""
        return ts_to_ns(self.attr.LastChangeTime)

    @property
    def last_access_time(self) -> datetime:
        """Return the ``$STANDARD_INFORMATION`` ``LastAccessTime``."""
        return wintimestamp(self.attr.LastAccessTime)

    @property
    def last_access_time_ns(self) -> int:
        """Return the ``$STANDARD_INFORMATION`` ``LastAccessTime`` in nanoseconds."""
        return ts_to_ns(self.attr.LastAccessTime)

    @property
    def file_attributes(self) -> int:
        """Return the ``$STANDARD_INFORMATION`` ``FileAttributes``."""
        return self.attr.FileAttributes

    @property
    def owner_id(self) -> int:
        """Return the ``$STANDARD_INFORMATION`` ``OwnerId``."""
        return self.attr.OwnerId

    @property
    def security_id(self) -> int:
        """Return the ``$STANDARD_INFORMATION`` ``SecurityId``."""
        return self.attr.SecurityId


class FileName(AttributeRecord):
    """Specific :class:`AttributeRecord` parser for ``$FILE_NAME``."""

    __slots__ = ("attr",)

    def __init__(self, fh: BinaryIO, record: MftRecord | None = None):
        super().__init__(fh, record)
        data = fh.read().ljust(len(c_ntfs.STANDARD_INFORMATION_EX), b"\x00")
        self.attr = c_ntfs._FILE_NAME(data)

    def __repr__(self) -> str:
        return f"<$FILE_NAME {self.file_name}>"

    @property
    def creation_time(self) -> datetime:
        """Return the ``$FILE_NAME``file ``CreationTime``."""
        return wintimestamp(self.attr.CreationTime)

    @property
    def creation_time_ns(self) -> int:
        """Return the ``$FILE_NAME`` file ``CreationTime`` in nanoseconds."""
        return ts_to_ns(self.attr.CreationTime)

    @property
    def last_modification_time(self) -> datetime:
        """Return the ``$FILE_NAME`` file ``LastModificationTime``."""
        return wintimestamp(self.attr.LastModificationTime)

    @property
    def last_modification_time_ns(self) -> int:
        """Return the ``$FILE_NAME`` file ``LastModificationTime`` in nanoseconds."""
        return ts_to_ns(self.attr.LastModificationTime)

    @property
    def last_change_time(self) -> datetime:
        """Return the ``$FILE_NAME`` file ``LastChangeTime``."""
        return wintimestamp(self.attr.LastChangeTime)

    @property
    def last_change_time_ns(self) -> int:
        """Return the ``$FILE_NAME`` file ``LastChangeTime`` in nanoseconds."""
        return ts_to_ns(self.attr.LastChangeTime)

    @property
    def last_access_time(self) -> datetime:
        """Return the ``$FILE_NAME`` file ``LastAccessTime``."""
        return wintimestamp(self.attr.LastAccessTime)

    @property
    def last_access_time_ns(self) -> int:
        """Return the ``$FILE_NAME`` file ``LastAccessTime`` in nanoseconds."""
        return ts_to_ns(self.attr.LastAccessTime)

    @property
    def allocated_size(self) -> int:
        """Return the ``$FILE_NAME`` file ``AllocatedLength``."""
        return self.attr.AllocatedLength

    @property
    def file_size(self) -> int:
        """Return the ``$FILE_NAME`` file ``FileSize``."""
        return self.attr.FileSize

    @property
    def file_attributes(self) -> int:
        """Return the ``$FILE_NAME`` file ``FileAttributes``."""
        attributes = self.attr.FileAttributes

        if attributes & c_ntfs.FILE_NAME_INDEX_PRESENT:
            attributes &= ~c_ntfs.FILE_NAME_INDEX_PRESENT
            attributes |= c_ntfs.FILE_ATTRIBUTE.DIRECTORY.value

        if attributes == 0:
            attributes |= c_ntfs.FILE_ATTRIBUTE.NORMAL.value

        return c_ntfs.FILE_ATTRIBUTE(attributes)

    @property
    def flags(self) -> int:
        """Return the ``$FILE_NAME`` flags, which can be either ``FILE_NAME_NTFS`` or ``FILE_NAME_DOS``."""
        return self.attr.Flags

    @property
    def file_name(self) -> str:
        """Return the file name string stored in this ``$FILE_NAME`` attribute."""
        return self.attr.FileName

    def full_path(self) -> str:
        """Use the parent directory reference to try to generate a full path from this file name."""
        return get_full_path(self.record.ntfs.mft, self.file_name, self.attr.ParentDirectory)

    def is_dir(self) -> bool:
        """Return whether this ``$FILE_NAME`` attribute represents a directory."""
        return bool(self.attr.FileAttributes & c_ntfs.FILE_NAME_INDEX_PRESENT)

    def is_file(self) -> bool:
        """Return whether this ``$FILE_NAME`` attribute represents a file."""
        return not self.is_dir()

    def is_reparse_point(self) -> bool:
        """Return whether this ``$FILE_NAME`` attribute represents a reparse point."""
        return bool(self.attr.FileAttributes & c_ntfs.FILE_ATTRIBUTE.REPARSE_POINT)

    def is_symlink(self) -> bool:
        """Return whether this ``$FILE_NAME`` attribute represents a symlink reparse point."""
        return self.is_reparse_point() and self.attr.ReparsePointTag == IO_REPARSE_TAG.SYMLINK

    def is_mount_point(self) -> bool:
        """Return whether this ``$FILE_NAME`` attribute represents a mount point reparse point."""
        return self.is_reparse_point() and self.attr.ReparsePointTag == IO_REPARSE_TAG.MOUNT_POINT

    def is_cloud_file(self) -> bool:
        """Return whether this ``$FILE_NAME`` attribute represents a cloud file."""
        return self.is_reparse_point() and self.attr.ReparsePointTag in (
            IO_REPARSE_TAG.CLOUD,
            IO_REPARSE_TAG.CLOUD_1,
            IO_REPARSE_TAG.CLOUD_2,
            IO_REPARSE_TAG.CLOUD_3,
            IO_REPARSE_TAG.CLOUD_4,
            IO_REPARSE_TAG.CLOUD_5,
            IO_REPARSE_TAG.CLOUD_6,
            IO_REPARSE_TAG.CLOUD_7,
            IO_REPARSE_TAG.CLOUD_8,
            IO_REPARSE_TAG.CLOUD_9,
            IO_REPARSE_TAG.CLOUD_A,
            IO_REPARSE_TAG.CLOUD_B,
            IO_REPARSE_TAG.CLOUD_C,
            IO_REPARSE_TAG.CLOUD_D,
            IO_REPARSE_TAG.CLOUD_E,
            IO_REPARSE_TAG.CLOUD_F,
        )


class ReparsePoint(AttributeRecord):
    """Specific :class:`AttributeRecord` parser for ``$REPARSE_POINT``."""

    __slots__ = ("attr", "buffer", "tag_header")

    def __init__(self, fh: BinaryIO, record: MftRecord | None = None):
        super().__init__(fh, record)
        self.attr = c_ntfs._REPARSE_DATA_BUFFER(fh)
        data = io.BytesIO(fh.read(self.attr.ReparseDataLength))

        self.tag_header = None
        if self.tag == IO_REPARSE_TAG.SYMLINK:
            self.tag_header = c_ntfs._SYMBOLIC_LINK_REPARSE_BUFFER(data)
        elif self.tag == IO_REPARSE_TAG.MOUNT_POINT:
            self.tag_header = c_ntfs._MOUNT_POINT_REPARSE_BUFFER(data)

        self.buffer = data.read()

    def __repr__(self) -> str:
        return f"<$FILE_NAME {self.print_name}>"

    @property
    def tag(self) -> IO_REPARSE_TAG:
        return self.attr.ReparseTag

    @property
    def substitute_name(self) -> str | None:
        if not self.tag_header:
            return None

        offset = self.tag_header.SubstituteNameOffset
        length = self.tag_header.SubstituteNameLength
        return self.buffer[offset : offset + length].decode("utf-16-le")

    @property
    def print_name(self) -> str | None:
        if not self.tag_header:
            return None

        offset = self.tag_header.PrintNameOffset
        length = self.tag_header.PrintNameLength
        return self.buffer[offset : offset + length].decode("utf-16-le")

    @property
    def absolute(self) -> bool:
        if self.tag != IO_REPARSE_TAG.SYMLINK:
            return True

        return self.tag_header.Flags == c_ntfs.SYMLINK_FLAG.ABSOLUTE

    @property
    def relative(self) -> bool:
        if self.tag != IO_REPARSE_TAG.SYMLINK:
            return False

        return self.tag_header.Flags == c_ntfs.SYMLINK_FLAG.RELATIVE


ATTRIBUTE_CLASS_MAP = {
    ATTRIBUTE_TYPE_CODE.STANDARD_INFORMATION: StandardInformation,
    ATTRIBUTE_TYPE_CODE.ATTRIBUTE_LIST: AttributeList,
    ATTRIBUTE_TYPE_CODE.FILE_NAME: FileName,
    ATTRIBUTE_TYPE_CODE.REPARSE_POINT: ReparsePoint,
}
