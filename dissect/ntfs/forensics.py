from __future__ import annotations

import io
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE
from dissect.ntfs.exceptions import Error
from dissect.ntfs.util import segment_reference

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence

    from dissect.ntfs.attr import Attribute
    from dissect.ntfs.mft import MftRecord
    from dissect.ntfs.ntfs import NTFS
    from dissect.ntfs.usnjrnl import UsnRecord

# USN reasons that describe a change to the default (unnamed) $DATA stream.
DEFAULT_DATA_REASONS = frozenset(("DATA_OVERWRITE", "DATA_EXTEND", "DATA_TRUNCATION"))
# USN reasons that describe a change to a named $DATA stream (alternate data stream).
NAMED_DATA_REASONS = frozenset(("NAMED_DATA_OVERWRITE", "NAMED_DATA_EXTEND", "NAMED_DATA_TRUNCATION"))


class RecordGeneration(str, Enum):
    """Relationship of the MFT record currently on disk to the generation referenced by a USN record."""

    CURRENT = "current"
    """The on-disk MFT record carries the same sequence number as the USN reference."""

    SUPERSEDED = "superseded"
    """The MFT segment was reused and now carries a newer sequence number."""

    UNAVAILABLE = "unavailable"
    """The referenced MFT segment cannot be read from the image."""


class StreamAvailability(str, Enum):
    """How much of a stream's logical content can actually be extracted from the image."""

    RESIDENT = "resident"
    """The stream content is stored inside the MFT record itself and is fully available."""

    COMPLETE = "complete"
    """Every non-sparse run of the non-resident stream resolves to an acquired volume region."""

    PARTIAL = "partial"
    """Only part of the non-sparse runs resolve to an acquired volume region."""

    MISSING = "missing"
    """None of the non-sparse runs resolve to an acquired volume region."""

    SPARSE = "sparse"
    """The stream has no allocated runs; all logical content reads as zeroes."""

    UNKNOWN = "unknown"
    """Acquisition coverage cannot be determined because no volume image is available."""


@dataclass
class StreamEvidence:
    """Forensic evidence for a single named or default ``$DATA`` stream of an MFT record."""

    name: str
    """The stream name; an empty string denotes the default data stream."""

    size: int
    """The logical stream size according to the attribute header."""

    allocated_size: int | None
    """The allocated stream size for non-resident streams, ``None`` for resident streams."""

    resident: bool
    """Whether the stream content lives inside the MFT record rather than in volume clusters."""

    runs: list[tuple[int | None, int]]
    """The dataruns as ``(lcn, cluster_count)`` tuples; a ``None`` lcn is a sparse run."""

    availability: StreamAvailability
    """How much of the stream content can be extracted from the image."""

    acquired_clusters: int
    """Number of allocated clusters whose physical volume region is present in the image."""

    missing_clusters: int
    """Number of allocated clusters whose physical volume region is absent from the image."""

    acquired_addresses: list[tuple[int, int]] = field(default_factory=list)
    """Acquired physical byte ranges ``(volume_offset, length)`` backing this stream."""

    missing_addresses: list[tuple[int, int]] = field(default_factory=list)
    """Physical byte ranges ``(volume_offset, length)`` referenced by the stream but absent from the image."""

    readable: bool = False
    """Whether the complete logical stream content can be extracted, rather than merely its metadata."""


@dataclass
class UsnVerification:
    """Result of cross-checking a single USN record against the MFT and the acquired volume image."""

    record: UsnRecord
    """The USN record that was verified."""

    segment: int
    """The MFT segment number referenced by the USN record."""

    expected_sequence: int
    """The MFT sequence number (file generation) encoded in the USN reference."""

    actual_sequence: int | None
    """The sequence number of the MFT record currently on disk, or ``None`` if unavailable."""

    generation: RecordGeneration
    """Whether the referenced file generation is current, superseded, or unavailable."""

    data_event: bool
    """Whether the USN reason proves a data modification (default or named stream) event."""

    named_data_event: bool
    """Whether the USN reason specifically proves a named data stream modification event."""

    event_reasons: list[str]
    """The data-related USN reason flag names carried by the record."""

    streams: list[StreamEvidence] = field(default_factory=list)
    """Evidence for every ``$DATA`` stream present on the current MFT record."""

    note: str | None = None
    """A human-readable explanation when the referenced generation cannot be inspected."""

    @property
    def readable_streams(self) -> list[StreamEvidence]:
        """Return the streams whose complete logical content can be extracted from the image."""
        return [stream for stream in self.streams if stream.readable]

    @property
    def missing_streams(self) -> list[StreamEvidence]:
        """Return the streams whose referenced content is partly or fully absent from the image."""
        incomplete = (StreamAvailability.PARTIAL, StreamAvailability.MISSING)
        return [stream for stream in self.streams if stream.availability in incomplete]


def data_reason_names(record: UsnRecord) -> list[str]:
    """Return the data-modification USN reason flag names carried by a record.

    Only reasons that describe writes to a default or named ``$DATA`` stream are returned; reasons such as
    ``FILE_CREATE`` or ``CLOSE`` are metadata events and do not by themselves prove a content modification.
    """
    return [
        flag.name
        for flag in record.record.Reason
        if flag.name in DEFAULT_DATA_REASONS or flag.name in NAMED_DATA_REASONS
    ]


def is_named_data_event(record: UsnRecord) -> bool:
    """Return whether a USN record proves a modification of a named data stream (alternate data stream)."""
    return any(name in NAMED_DATA_REASONS for name in data_reason_names(record))


def is_data_event(record: UsnRecord) -> bool:
    """Return whether a USN record proves any default or named data stream modification event."""
    return bool(data_reason_names(record))


class UsnForensics:
    """Cross-check USN journal records against the MFT and the acquired regions of a volume image.

    The USN journal only records that a modification event happened and which file generation (MFT segment and
    sequence number) it happened to. It never records the affected alternate data stream name nor the written
    content. This class resolves what can actually be proven from the image:

    - The stream names as they exist on the current MFT record generation.
    - The file generation (sequence number) referenced by the USN record and whether it is still current.
    - The physical cluster addresses backing each stream and which of those addresses were acquired.
    - Whether stream content can be fully extracted, or only the modification event can be attested.

    Args:
        ntfs: A parsed NTFS volume. Its MFT is used for stream and generation lookups.
        is_acquired: Optional predicate receiving a physical volume byte offset and length, returning whether
            that region is present in the image. When omitted, a volume file on the NTFS object is assumed to
            contain every address it can seek across.
    """

    def __init__(
        self,
        ntfs: NTFS,
        is_acquired: Callable[[int, int], bool] | None = None,
    ) -> None:
        self.ntfs = ntfs
        self._is_acquired = is_acquired
        self._volume_size = self._detect_volume_size()

    def _detect_volume_size(self) -> int | None:
        volume = self.ntfs.fh
        if not volume:
            return None

        try:
            current = volume.tell()
            volume.seek(0, io.SEEK_END)
            size = volume.tell()
            volume.seek(current)
        except (OSError, AttributeError):
            return None
        return size

    def verify(self, record: UsnRecord) -> UsnVerification:
        """Verify a single USN record against the current MFT generation and acquired volume regions."""
        reference = record.record.FileReferenceNumber
        if record.header.MajorVersion != 2:
            raise Error(
                "Only version 2 USN records reference MFT segments; "
                f"version {record.header.MajorVersion} records use 128-bit file identifiers"
            )
        segment = segment_reference(reference)
        expected_sequence = reference.SequenceNumber

        result = UsnVerification(
            record=record,
            segment=segment,
            expected_sequence=expected_sequence,
            actual_sequence=None,
            generation=RecordGeneration.UNAVAILABLE,
            data_event=is_data_event(record),
            named_data_event=is_named_data_event(record),
            event_reasons=data_reason_names(record),
        )

        mft_record = self._resolve_record(segment, result)
        if mft_record is None:
            return result

        result.actual_sequence = mft_record.header.SequenceNumber
        if result.actual_sequence == expected_sequence:
            result.generation = RecordGeneration.CURRENT
        else:
            result.generation = RecordGeneration.SUPERSEDED
            result.note = (
                f"USN references generation #{expected_sequence} but segment {segment} now holds "
                f"generation #{result.actual_sequence}; stream evidence belongs to the newer generation"
            )

        result.streams = list(self.iter_stream_evidence(mft_record))
        return result

    def verify_all(self, records: Sequence[UsnRecord] | None = None) -> Iterator[UsnVerification]:
        """Yield verifications for the given records, or every record of the NTFS USN journal."""
        if records is None:
            if not self.ntfs.usnjrnl:
                raise Error("No USN journal available on the NTFS object")
            records = self.ntfs.usnjrnl.records()

        for record in records:
            yield self.verify(record)

    def iter_stream_evidence(self, mft_record: MftRecord) -> Iterator[StreamEvidence]:
        """Yield forensic evidence for every ``$DATA`` stream on an MFT record."""
        data_attributes = mft_record.attributes[ATTRIBUTE_TYPE_CODE.DATA]
        for attribute in data_attributes:
            yield self.stream_evidence(attribute)

    def stream_evidence(self, attribute: Attribute) -> StreamEvidence:
        """Build :class:`StreamEvidence` for a single ``$DATA`` attribute, resolving acquired cluster addresses."""
        header = attribute.header
        cluster_size = self.ntfs.cluster_size

        if header.resident:
            return StreamEvidence(
                name=header.name,
                size=header.size,
                allocated_size=None,
                resident=True,
                runs=[],
                availability=StreamAvailability.RESIDENT,
                acquired_clusters=0,
                missing_clusters=0,
                readable=True,
            )

        runs = header.dataruns()
        acquired_addresses: list[tuple[int, int]] = []
        missing_addresses: list[tuple[int, int]] = []
        acquired_clusters = 0
        missing_clusters = 0
        coverage_known = self._is_acquired is not None or self.ntfs.fh is not None

        for lcn, count in runs:
            if lcn is None:
                # Sparse runs synthesize zeroes without referencing physical clusters.
                continue

            # Evaluate cluster by cluster so partially acquired runs surface as PARTIAL evidence with
            # separate acquired and missing physical address ranges.
            run_acquired: list[tuple[int, int]] = []
            run_missing: list[tuple[int, int]] = []
            for cluster_offset in range(count):
                cluster_lcn = lcn + cluster_offset
                address = cluster_lcn * cluster_size
                if not coverage_known:
                    continue

                target = run_acquired if self._region_acquired(address, cluster_size) else run_missing
                if target and target[-1][0] + target[-1][1] == address:
                    previous_address, previous_length = target[-1]
                    target[-1] = (previous_address, previous_length + cluster_size)
                else:
                    target.append((address, cluster_size))

            acquired_addresses.extend(run_acquired)
            missing_addresses.extend(run_missing)
            acquired_clusters += sum(length // cluster_size for _, length in run_acquired)
            missing_clusters += sum(length // cluster_size for _, length in run_missing)

        allocated_clusters = acquired_clusters + missing_clusters
        if not coverage_known:
            # Without a volume image, non-resident content extraction cannot be assessed at all.
            availability = StreamAvailability.UNKNOWN
            readable = False
        elif allocated_clusters == 0:
            availability = StreamAvailability.SPARSE
            readable = True
        elif missing_clusters == 0:
            availability = StreamAvailability.COMPLETE
            readable = True
        elif acquired_clusters == 0:
            availability = StreamAvailability.MISSING
            readable = False
        else:
            availability = StreamAvailability.PARTIAL
            readable = False

        return StreamEvidence(
            name=header.name,
            size=header.size,
            allocated_size=header.allocated_size,
            resident=False,
            runs=runs,
            availability=availability,
            acquired_clusters=acquired_clusters,
            missing_clusters=missing_clusters,
            acquired_addresses=acquired_addresses,
            missing_addresses=missing_addresses,
            readable=readable,
        )

    def _region_acquired(self, address: int, length: int) -> bool:
        if self._is_acquired is not None:
            return self._is_acquired(address, length)

        return self._volume_size is not None and address + length <= self._volume_size

    def _resolve_record(self, segment: int, result: UsnVerification) -> MftRecord | None:
        if not self.ntfs.mft:
            result.note = "No MFT available on the NTFS object"
            return None

        try:
            return self.ntfs.mft.get(segment)
        except Error as e:
            result.note = f"Referenced MFT segment {segment} cannot be read from the image: {e}"
            return None
