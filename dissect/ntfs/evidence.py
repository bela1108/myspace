from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

from dissect.ntfs.c_ntfs import (
    ATTRIBUTE_TYPE_CODE,
    FILE_RECORD_SEGMENT_IN_USE,
    c_ntfs,
)
from dissect.ntfs.exceptions import Error
from dissect.ntfs.util import segment_reference

if TYPE_CHECKING:
    from collections.abc import Iterable
    from datetime import datetime

    from dissect.ntfs.mft import MftRecord
    from dissect.ntfs.ntfs import NTFS
    from dissect.ntfs.usnjrnl import UsnRecord


CAVEAT_CURRENT_EQUALS_DELETED = "current_equals_deleted_generation"
CAVEAT_CURRENT_RECORD_MISSING = "same_segment_record_missing"
CAVEAT_CURRENT_RECORD_UNREADABLE = "same_segment_record_unreadable"
CAVEAT_DELETE_AFTER_SNAPSHOT = "delete_after_snapshot"
CAVEAT_DIFFERENT_SEGMENT_NO_CREATION_TIME = "different_segment_without_creation_time"
CAVEAT_GENERATION_NOT_ESTABLISHED = "generation_not_established"
CAVEAT_INSIDE_CALLER_GAP = "inside_caller_attested_gap"
CAVEAT_ORDER_UNPROVEN = "order_unproven"
CAVEAT_OLD_GENERATION_PRESENT = "old_generation_still_present"
CAVEAT_REPLAYED_USN = "replayed_usn"
CAVEAT_SAME_SEGMENT_MULTIPLE_RECORDS = "multiple_readable_records_same_segment"
CAVEAT_USN_CONFLICT = "usn_conflict"


class EvidenceClaim(str, Enum):
    """The three observations a restored-file report must keep separate."""

    DELETE_OBSERVED = "delete_observed"
    OLD_GENERATION_ABSENT = "old_generation_absent"
    CURRENT_SAME_NAME = "current_same_name"


class RestoreConclusion(str, Enum):
    """Conservative conclusions that can be drawn from an evidence table."""

    RESTORE_PROVEN = "restore_proven"
    CURRENT_SAME_NAME_ONLY = "current_same_name_only"
    DELETE_OBSERVED_WITHOUT_CURRENT = "delete_observed_without_current"
    NO_EVIDENCE = "no_evidence"


@dataclass(frozen=True)
class Generation:
    """A generation-aware NTFS file identity.

    The segment number alone is not an object identity: NTFS reuses MFT slots and increments the
    sequence number for every new generation. A missing or zero sequence number is preserved in
    the table but is never used to prove that an older generation disappeared.

    Args:
        segment: The MFT segment (record) number.
        sequence: The MFT sequence number, if it was readable.
    """

    segment: int
    sequence: int | None = None

    def __post_init__(self) -> None:
        if self.segment < 0:
            raise ValueError("segment must be non-negative")
        if self.sequence is not None and not 0 <= self.sequence <= 0xFFFF:
            raise ValueError("sequence must fit in 16 bits")

    @classmethod
    def from_reference(cls, reference: object) -> Generation:
        """Create a generation from an MFT_SEGMENT_REFERENCE."""
        return cls(segment_reference(reference), reference.SequenceNumber)

    @property
    def generation_known(self) -> bool:
        """Return whether this identity has an explicit, usable generation."""
        return self.sequence is not None and self.sequence != 0

    @property
    def label(self) -> str:
        """Return a compact, readable identity label."""
        sequence = str(self.sequence) if self.sequence is not None else "?"
        return f"{self.segment}#{sequence}"


@dataclass(frozen=True)
class DeleteEvent:
    """A delete action observed in the USN journal.

    The event keeps the generation from the USN file reference. It does not assert that the
    referenced generation is absent from a later MFT snapshot.
    """

    identity: Generation
    name: str
    timestamp: datetime | None = None
    usn: int | None = None
    source: str = ""
    path: str | None = None

    @classmethod
    def from_usn_record(cls, record: UsnRecord) -> DeleteEvent | None:
        """Return a delete event for a USN record, or None if it has no delete reason."""
        if not record.Reason & c_ntfs.USN_REASON.FILE_DELETE:
            return None

        path = None
        try:
            path = record.full_path
        except (Error, AttributeError):
            pass

        return cls(
            identity=Generation.from_reference(record.FileReferenceNumber),
            name=record.filename,
            timestamp=record.timestamp,
            usn=record.record.Usn,
            source=f"usn@{record.offset}",
            path=path,
        )


@dataclass(frozen=True)
class CurrentRecord:
    """A readable record in the current MFT snapshot.

    Only records with attributes_readable and in_use may be reported as a current object.
    A readable but unallocated record can still prove that an old generation remains in the image.
    """

    identity: Generation
    name: str | None
    in_use: bool
    attributes_readable: bool
    source: str = ""
    path: str | None = None
    created_at: datetime | None = None

    @classmethod
    def from_mft_record(cls, record: MftRecord) -> CurrentRecord:
        """Create a current record from a parsed MFT record."""
        if record.segment is None:
            raise ValueError("MFT record has no segment number")

        identity = Generation(record.segment, record.header.SequenceNumber)
        in_use = bool(record.header.Flags & FILE_RECORD_SEGMENT_IN_USE)
        source = f"mft:{record.segment}"

        try:
            attributes = record.attributes
        except (Error, EOFError):
            return cls(identity=identity, name=None, in_use=in_use, attributes_readable=False, source=source)

        try:
            name = record.filename
        except (Error, EOFError):
            return cls(identity=identity, name=None, in_use=in_use, attributes_readable=False, source=source)
        path = None
        try:
            paths = record.full_paths()
            path = paths[0] if paths else None
        except (Error, EOFError, KeyError):
            pass

        created_at = None
        standard_information = attributes[ATTRIBUTE_TYPE_CODE.STANDARD_INFORMATION]
        if standard_information:
            try:
                created_at = standard_information.creation_time
            except (Error, AttributeError):
                pass

        return cls(
            identity=identity,
            name=name,
            in_use=in_use,
            attributes_readable=True,
            source=source,
            path=path,
            created_at=created_at,
        )


@dataclass(frozen=True)
class CollectionGap:
    """A collection gap that the caller explicitly attests.

    The evidence table never infers a gap from sparse USN offsets or from missing MFT records.
    A gap is only present here because the caller supplied it, together with its source.
    """

    start: datetime | None = None
    end: datetime | None = None
    reason: str = ""
    source: str = "caller"

    def __post_init__(self) -> None:
        if not self.source:
            raise ValueError("a collection gap must identify the caller or source that attests it")
        if self.start is not None and self.end is not None and not _lte(self.start, self.end):
            raise ValueError("gap start must not be after gap end")

    def covers(self, moment: datetime | None) -> bool:
        """Return whether a timestamp falls inside this caller-attested gap."""
        if moment is None:
            return False
        if self.start is not None and not _lte(self.start, moment):
            return False
        return self.end is None or _lte(moment, self.end)


@dataclass(frozen=True)
class EvidenceRow:
    """One read-only evidence claim."""

    claim: EvidenceClaim
    identity: Generation
    name: str | None
    detail: str
    source: str
    caveats: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, object]:
        """Return a serialisable copy of this row."""
        return {
            "claim": self.claim.value,
            "segment": self.identity.segment,
            "sequence": self.identity.sequence,
            "name": self.name,
            "detail": self.detail,
            "source": self.source,
            "caveats": self.caveats,
        }


@dataclass(frozen=True)
class EvidenceTable:
    """An immutable, read-only evidence table for one target name or path."""

    target: str
    conclusion: RestoreConclusion
    rows: tuple[EvidenceRow, ...]
    gaps: tuple[CollectionGap, ...] = ()
    notes: tuple[str, ...] = ()

    def rows_for(self, claim: EvidenceClaim) -> tuple[EvidenceRow, ...]:
        """Return the rows for one evidence claim."""
        return tuple(row for row in self.rows if row.claim is claim)

    def as_dicts(self) -> list[dict[str, object]]:
        """Return a serialisable copy of all rows."""
        return [row.as_dict() for row in self.rows]

    def render_markdown(self) -> str:
        """Render the table as a Markdown report with the claims kept separate."""
        lines = [
            f"# Read-only evidence table: {self.target}",
            "",
            f"**Conclusion:** **{self.conclusion.value}**",
            "",
            _CONCLUSION_TEXT[self.conclusion],
            "",
        ]

        sections = (
            (EvidenceClaim.DELETE_OBSERVED, "1. Delete action observed"),
            (EvidenceClaim.OLD_GENERATION_ABSENT, "2. Old generation absence proven"),
            (EvidenceClaim.CURRENT_SAME_NAME, "3. Current same-name object observed"),
        )
        for claim, title in sections:
            lines.extend([f"## {title}", ""])
            rows = self.rows_for(claim)
            if not rows:
                lines.extend(["_not observed_", ""])
                continue
            lines.append("| File ID | Name | Detail | Source | Caveats |")
            lines.append("| --- | --- | --- | --- | --- |")
            for row in rows:
                caveats = ", ".join(row.caveats) if row.caveats else "-"
                lines.append(
                    "| {identity} | {name} | {detail} | {source} | {caveats} |".format(
                        identity=_md_cell(row.identity.label),
                        name=_md_cell(row.name or "-"),
                        detail=_md_cell(row.detail),
                        source=_md_cell(row.source or "-"),
                        caveats=_md_cell(caveats),
                    )
                )
            lines.append("")

        lines.extend(["## Caller-attested collection gaps", ""])
        if self.gaps:
            lines.append("| Start | End | Reason | Attested by |")
            lines.append("| --- | --- | --- | --- |")
            lines.extend(
                (
                    "| {start} | {end} | {reason} | {source} |".format(
                        start=_md_cell(_format_time(gap.start)),
                        end=_md_cell(_format_time(gap.end)),
                        reason=_md_cell(gap.reason or "-"),
                        source=_md_cell(gap.source),
                    )
                )
                for gap in self.gaps
            )
        else:
            lines.append("_none supplied by the caller_")
        lines.append("")

        if self.notes:
            lines.extend(["## Notes", ""])
            lines.extend(f"- {note}" for note in self.notes)
            lines.append("")

        return "\n".join(lines).rstrip() + "\n"


def build_evidence_table(
    target: str,
    *,
    deletes: Iterable[DeleteEvent],
    current: Iterable[CurrentRecord],
    gaps: Iterable[CollectionGap] = (),
    snapshot_time: datetime | None = None,
) -> EvidenceTable:
    """Build a read-only evidence table for a target name or path.

    The three claims are deliberately independent:

    * DELETE_OBSERVED only says the journal contains a delete action.
    * OLD_GENERATION_ABSENT only says the exact generation is absent from a readable current
      MFT snapshot (usually because the slot carries a different generation).
    * CURRENT_SAME_NAME only says a readable, in-use object with the target name exists now.

    RESTORE_PROVEN is returned only when all three are present and a delete-to-snapshot ordering
    is established from explicit timestamps. Replayed USN records are coalesced; a same USN with
    conflicting contents is never ordered. Same-segment records with different generations are
    reported as cross-generation, but their order is taken from timestamps, never from the
    segment number or a guess.

    Args:
        target: File name (case-insensitive) or full path to analyse.
        deletes: Delete observations from the USN journal.
        current: Records read from the current MFT snapshot.
        gaps: Collection gaps explicitly attested by the caller.
        snapshot_time: Explicit time at which the MFT snapshot was taken, if attested.
    """
    target = target.strip()
    if not target:
        raise ValueError("target must not be empty")

    gap_list = tuple(gaps)
    current_list = tuple(current)

    rows: list[EvidenceRow] = []
    notes: list[str] = []
    delete_states: list[tuple[DeleteEvent, bool, bool]] = []

    for event, replay_count, conflict in _group_deletes(deletes):
        if not _matches(target, event.name, event.path):
            continue

        caveats: list[str] = []
        if not event.identity.generation_known:
            caveats.append(CAVEAT_GENERATION_NOT_ESTABLISHED)
        if replay_count:
            caveats.append(f"{CAVEAT_REPLAYED_USN}={replay_count}")
        if conflict:
            caveats.extend([CAVEAT_USN_CONFLICT, CAVEAT_ORDER_UNPROVEN])
        if any(gap.covers(event.timestamp) for gap in gap_list):
            caveats.append(CAVEAT_INSIDE_CALLER_GAP)

        detail = (
            f"Reason includes FILE_DELETE; usn={event.usn if event.usn is not None else '?'}; "
            f"time={_format_time(event.timestamp)}"
        )
        rows.append(
            EvidenceRow(
                claim=EvidenceClaim.DELETE_OBSERVED,
                identity=event.identity,
                name=event.name,
                detail=detail,
                source=event.source,
                caveats=tuple(caveats),
            )
        )

        old_absent, absence_detail, absence_caveats = _old_generation_absent(event.identity, current_list)
        delete_states.append((event, old_absent, conflict))

        if old_absent:
            rows.append(
                EvidenceRow(
                    claim=EvidenceClaim.OLD_GENERATION_ABSENT,
                    identity=event.identity,
                    name=event.name,
                    detail=absence_detail or "",
                    source=f"mft:{event.identity.segment}",
                    caveats=tuple(absence_caveats),
                )
            )
        else:
            _append_unique(notes, _absence_note(event.identity, absence_caveats))

    current_matches: list[CurrentRecord] = []
    seen_current: set[tuple[Generation, str | None, str | None]] = set()
    for record in current_list:
        if not (record.attributes_readable and record.in_use):
            continue
        if not _matches(target, record.name, record.path):
            continue

        key = (record.identity, record.name, record.path)
        if key in seen_current:
            continue
        seen_current.add(key)
        current_matches.append(record)

        caveats = []
        if not record.identity.generation_known:
            caveats.append(CAVEAT_GENERATION_NOT_ESTABLISHED)

        if any(record.identity == event.identity for event, _, _ in delete_states):
            caveats.append(CAVEAT_CURRENT_EQUALS_DELETED)
        elif any(record.identity.segment == event.identity.segment for event, _, _ in delete_states):
            caveats.append("cross_generation_same_segment")

        detail = f"in_use=true; attributes=readable; created_at={_format_time(record.created_at)}"
        rows.append(
            EvidenceRow(
                claim=EvidenceClaim.CURRENT_SAME_NAME,
                identity=record.identity,
                name=record.name,
                detail=detail,
                source=record.source,
                caveats=tuple(caveats),
            )
        )

    restore_proven = False
    for event, old_absent, conflict in delete_states:
        if not (old_absent and not conflict):
            continue
        for record in current_matches:
            if record.identity == event.identity:
                continue
            if not _is_later_generation(event, record):
                continue
            if _delete_precedes_snapshot(event, record, snapshot_time):
                restore_proven = True

    if restore_proven:
        conclusion = RestoreConclusion.RESTORE_PROVEN
        if any(gap.covers(event.timestamp) for event, _, _ in delete_states for gap in gap_list):
            notes.append(
                "The delete observation falls inside a caller-attested gap; "
                "the caller should confirm the gap boundaries."
            )
        if snapshot_time is not None:
            for event, _, _ in delete_states:
                if event.timestamp is None:
                    continue
                for gap in gap_list:
                    if _interval_overlaps_gap(event.timestamp, snapshot_time, gap):
                        _append_unique(
                            notes,
                            "A caller-attested collection gap overlaps the delete-to-snapshot interval; "
                            "no create event is required for this conclusion.",
                        )
                        break
    elif current_matches:
        conclusion = RestoreConclusion.CURRENT_SAME_NAME_ONLY
        if any(old_absent for _, old_absent, _ in delete_states):
            notes.append(
                "A same-name object exists after the deleted generation disappeared, but the delete-to-snapshot "
                "order is not established from explicit timestamps; the order was not guessed."
            )
        else:
            notes.append(
                "A readable, in-use same-name object exists, but the table cannot prove that the deleted "
                "generation disappeared."
            )
        for record in current_matches:
            for event, _, _ in delete_states:
                if (
                    record.identity.segment != event.identity.segment
                    and record.created_at is not None
                    and event.timestamp is not None
                    and _lte(record.created_at, event.timestamp)
                ):
                    _append_unique(
                        notes,
                        f"Current same-name record {record.identity.label} has a readable creation time no later "
                        f"than the delete ({_format_time(record.created_at)} vs {_format_time(event.timestamp)}); "
                        "it is a current same-name object, not proof of a restore.",
                    )
    elif delete_states:
        conclusion = RestoreConclusion.DELETE_OBSERVED_WITHOUT_CURRENT
    else:
        conclusion = RestoreConclusion.NO_EVIDENCE

    if current_matches and not restore_proven:
        for record in current_matches:
            if record.created_at is None and any(
                record.identity.segment != event.identity.segment for event, _, _ in delete_states
            ):
                _append_unique(notes, CAVEAT_DIFFERENT_SEGMENT_NO_CREATION_TIME)
                break

    return EvidenceTable(
        target=target,
        conclusion=conclusion,
        rows=tuple(rows),
        gaps=gap_list,
        notes=tuple(notes),
    )


def collect_from_ntfs(ntfs: NTFS) -> tuple[list[DeleteEvent], list[CurrentRecord]]:
    """Read delete events and current MFT records from an NTFS object.

    This function only reads from the journal and MFT streams. It does not modify the image or
    the supplied object. Records whose attributes cannot be parsed are retained as unreadable
    current records so they can block an unjustified absence claim.

    Args:
        ntfs: The NTFS object to read from.
    """
    deletes: list[DeleteEvent] = []
    if ntfs.usnjrnl is not None:
        for record in ntfs.usnjrnl.records():
            event = DeleteEvent.from_usn_record(record)
            if event is not None:
                deletes.append(event)

    current: list[CurrentRecord] = []
    if ntfs.mft is not None:
        for record in ntfs.mft.segments():
            try:
                current.append(CurrentRecord.from_mft_record(record))
            except (Error, EOFError):  # noqa: PERF203
                continue

    return deletes, current


def build_evidence_table_from_ntfs(
    ntfs: NTFS,
    target: str,
    *,
    gaps: Iterable[CollectionGap] = (),
    snapshot_time: datetime | None = None,
) -> EvidenceTable:
    """Build an evidence table directly from an NTFS object.

    Args:
        ntfs: The NTFS object to read from.
        target: File name (case-insensitive) or full path to analyse.
        gaps: Collection gaps explicitly attested by the caller.
        snapshot_time: Explicit time at which the MFT snapshot was taken, if attested.
    """
    deletes, current = collect_from_ntfs(ntfs)
    return build_evidence_table(
        target,
        deletes=deletes,
        current=current,
        gaps=gaps,
        snapshot_time=snapshot_time,
    )


def _group_deletes(deletes: Iterable[DeleteEvent]) -> list[tuple[DeleteEvent, int, bool]]:
    grouped: dict[object, list[DeleteEvent]] = {}
    for event in deletes:
        if event.usn is not None:
            key: object = ("usn", event.usn)
        else:
            key = ("source", event.source, event.identity, event.name.casefold(), event.timestamp)
        grouped.setdefault(key, []).append(event)

    result: list[tuple[DeleteEvent, int, bool]] = []
    for group in grouped.values():
        content_keys = {(event.identity, event.name.casefold(), event.timestamp, event.path) for event in group}
        conflict = len(content_keys) > 1
        counts: dict[tuple[Generation, str, datetime | None, str | None], int] = {}
        for event in group:
            content = (event.identity, event.name.casefold(), event.timestamp, event.path)
            counts[content] = counts.get(content, 0) + 1

        seen: set[tuple[Generation, str, datetime | None, str | None]] = set()
        for event in group:
            content = (event.identity, event.name.casefold(), event.timestamp, event.path)
            if content in seen:
                continue
            seen.add(content)
            result.append((event, counts[content] - 1, conflict))

    return result


def _old_generation_absent(
    identity: Generation, current: tuple[CurrentRecord, ...]
) -> tuple[bool, str | None, list[str]]:
    if not identity.generation_known:
        return False, None, [CAVEAT_GENERATION_NOT_ESTABLISHED]

    same_segment = [record for record in current if record.identity.segment == identity.segment]
    if not same_segment:
        return False, None, [CAVEAT_CURRENT_RECORD_MISSING]
    if any(not record.attributes_readable for record in same_segment):
        return False, None, [CAVEAT_CURRENT_RECORD_UNREADABLE]

    readable = [record for record in same_segment if record.identity.generation_known]
    if not readable:
        return False, None, [CAVEAT_GENERATION_NOT_ESTABLISHED]

    for record in readable:
        if record.identity.sequence == identity.sequence:
            caveats = [CAVEAT_OLD_GENERATION_PRESENT]
            if record.in_use:
                caveats.append(CAVEAT_CURRENT_EQUALS_DELETED)
            return False, None, caveats

    current_record = readable[0]
    detail = (
        f"readable MFT slot {identity.segment} now carries generation {current_record.identity.sequence}; "
        f"the delete event referenced generation {identity.sequence}"
    )
    caveats = [CAVEAT_SAME_SEGMENT_MULTIPLE_RECORDS] if len(readable) > 1 else ["cross_generation_same_segment"]
    return True, detail, caveats


def _is_later_generation(delete: DeleteEvent, current: CurrentRecord) -> bool:
    if not (delete.identity.generation_known and current.identity.generation_known):
        return False
    if current.identity.segment == delete.identity.segment:
        return current.identity.sequence != delete.identity.sequence
    return current.created_at is not None


def _delete_precedes_snapshot(delete: DeleteEvent, current: CurrentRecord, snapshot_time: datetime | None) -> bool:
    if snapshot_time is None or delete.timestamp is None:
        return False
    if not _lte(delete.timestamp, snapshot_time):
        return False
    if current.identity.segment == delete.identity.segment:
        return True
    if current.created_at is None:
        return False
    return _lte(delete.timestamp, current.created_at) and _lte(current.created_at, snapshot_time)


def _absence_note(identity: Generation, caveats: list[str]) -> str:
    if CAVEAT_OLD_GENERATION_PRESENT in caveats:
        if CAVEAT_CURRENT_EQUALS_DELETED in caveats:
            return (
                f"Readable MFT slot {identity.label} is still in use with the same generation; "
                "neither disappearance nor an ordering can be established."
            )
        return (
            f"Readable MFT slot {identity.label} still contains the exact deleted generation; "
            "allocation state is separate, and the delete action alone does not prove reuse."
        )
    if CAVEAT_CURRENT_RECORD_UNREADABLE in caveats:
        return (
            f"MFT slot {identity.segment} has an unreadable record; "
            f"absence of generation {identity.sequence} is not proven."
        )
    if CAVEAT_CURRENT_RECORD_MISSING in caveats:
        return (
            f"The current snapshot has no readable MFT record for slot {identity.segment}; "
            f"absence of generation {identity.sequence} is not proven."
        )
    return f"Generation {identity.sequence} cannot be shown absent from slot {identity.segment}."


def _matches(target: str, name: str | None, path: str | None) -> bool:
    normalised_target = _normalise_path(target)
    if "\\" in normalised_target:
        return path is not None and _normalise_path(path) == normalised_target
    return name is not None and name.strip().casefold() == normalised_target


def _normalise_path(value: str) -> str:
    return value.replace("/", "\\").strip("\\").casefold()


def _lte(left: datetime, right: datetime) -> bool:
    try:
        return left <= right
    except TypeError:
        return False


def _format_time(value: datetime | None) -> str:
    return value.isoformat() if value is not None else "unknown"


def _append_unique(items: list[str], value: str) -> None:
    if value not in items:
        items.append(value)


def _interval_overlaps_gap(start: datetime, end: datetime, gap: CollectionGap) -> bool:
    gap_start = gap.start
    gap_end = gap.end
    if gap_start is None and gap_end is None:
        return True
    if gap_start is not None and not _lte(gap_start, end):
        return False
    return gap_end is None or _lte(start, gap_end)


def _md_cell(value: str) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


_CONCLUSION_TEXT = {
    RestoreConclusion.RESTORE_PROVEN: (
        "All three claims are present and an explicit timestamp order connects them. The table proves a "
        "delete followed by a later readable same-name object at the same MFT slot, but says nothing about "
        "the actor or intent."
    ),
    RestoreConclusion.CURRENT_SAME_NAME_ONLY: (
        "Only the current same-name object is established. The delete action, if any, is not tied to a "
        "provable disappearance of its generation; do not report this as a restore."
    ),
    RestoreConclusion.DELETE_OBSERVED_WITHOUT_CURRENT: (
        "A delete action is present, but no readable in-use object with the target name exists in the current snapshot."
    ),
    RestoreConclusion.NO_EVIDENCE: (
        "Neither a delete observation nor a readable current same-name object was supplied."
    ),
}
