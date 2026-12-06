from __future__ import annotations

import hashlib
import os
import struct
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.util.stream import RunlistStream

from dissect.fat.c_exfat import DIR_ENTRY_SIZE
from dissect.fat.exceptions import Error

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

    from dissect.fat.exfat import ExFAT
    from dissect.fat.fat import FATFS


EXFAT_PRIMARY_TYPES = frozenset({0x85, 0x05})
EXFAT_STREAM_TYPES = frozenset({0xC0, 0x40})
EXFAT_NAME_TYPES = frozenset({0xC1, 0x41})
FAT_LONG_NAME_ATTRIBUTE = 0x0F
FAT_LONG_NAME_MASK = 0x3F
FAT_LAST_LONG_ENTRY = 0x40


class IdentityManifestError(Error):
    """A registered filename manifest is missing or malformed."""


class EvidenceKind(str, Enum):
    EXFAT_SET = "exfat_directory_entry_set"
    FAT_ENTRY = "fat_directory_entry"


class Confidence(str, Enum):
    VERIFIED = "verified"
    SUPPORTED = "supported"
    CANDIDATE = "candidate"


@dataclass(frozen=True, slots=True)
class RegisteredName:
    """One externally registered filename and optional expected read evidence."""

    name: str
    expected_sha256: str | None = None
    expected_size: int | None = None


@dataclass(frozen=True, slots=True)
class EntryPosition:
    """Byte position of one 32-byte directory entry."""

    source: str
    offset: int
    index: int
    image_offset: int | None = None

    def reference(self) -> str:
        return f"{self.source}#0x{self.offset:x}"


@dataclass(frozen=True, slots=True)
class NameFragment:
    """An independently visible exFAT 0xC1/0x41 name slot."""

    position: EntryPosition
    entry_type: int
    active: bool
    units: tuple[int, ...]
    text: str
    content_units: tuple[int, ...]
    raw_hex: str


@dataclass(frozen=True, slots=True)
class StreamRecord:
    """The identity and addressing fields from an exFAT stream extension."""

    position: EntryPosition
    entry_type: int
    active: bool
    flags: int
    not_fragmented: bool
    filename_length: int
    filename_hash: int
    valid_data_length: int
    location: int
    data_length: int
    raw_hex: str


@dataclass(frozen=True, slots=True)
class PrimaryRecord:
    """The primary exFAT file directory entry and its set-level checksum."""

    position: EntryPosition
    entry_type: int
    active: bool
    subentry_count: int
    checksum: int
    attributes: int
    directory: bool
    raw_hex: str


@dataclass(frozen=True, slots=True)
class EntrySetWitness:
    """A candidate or verified association of primary, stream and name entries."""

    set_id: str
    source: str
    assembly: str
    confidence: str
    name: str | None
    name_units: tuple[int, ...]
    primary: PrimaryRecord
    stream: StreamRecord | None
    name_fragments: tuple[NameFragment, ...]
    checksum_stored: int | None
    checksum_actual: int | None
    checksum_valid: bool | None
    name_hash_stored: int | None
    name_hash_actual: int | None
    name_hash_valid: bool | None
    structural_valid: bool
    reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class VisibleName:
    """A filename or name fragment visible without a fully bound entry set."""

    visible_id: str
    text: str
    units: tuple[int, ...]
    positions: tuple[EntryPosition, ...]
    complete: bool
    assembly: str


@dataclass(frozen=True, slots=True)
class StreamVerification:
    """Result of actually reading the bytes addressed by a stream extension."""

    stream_id: str
    source: str
    position: EntryPosition
    location: int
    data_length: int
    bytes_read: int
    sha256: str | None
    read_ok: bool
    truncated: bool
    runs: tuple[tuple[int, int], ...]
    error: str | None = None
    expected_sha256: str | None = None
    digest_matches: bool | None = None


@dataclass(frozen=True, slots=True)
class DataReceipt:
    """An independent item-by-item sign-off for one registered file."""

    receipt_id: str
    registered_name: str
    matched_name: str
    match_rule: str
    evidence_kind: str
    set_id: str
    source: str
    positions: tuple[EntryPosition, ...]
    data_length: int
    bytes_read: int
    sha256: str


@dataclass(frozen=True, slots=True)
class CandidateItem:
    """A registered or recovered name that cannot receive a data receipt."""

    candidate_id: str
    category: str
    reason: str
    registered_name: str | None = None
    recovered_name: str | None = None
    confidence: str = Confidence.CANDIDATE.value
    set_ids: tuple[str, ...] = ()
    visible_name_ids: tuple[str, ...] = ()
    stream_ids: tuple[str, ...] = ()
    positions: tuple[EntryPosition, ...] = ()
    details: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class MissingRegistration:
    """A registered filename with no usable directory witness."""

    registered_name: str
    reason: str


@dataclass(frozen=True, slots=True)
class FatLongNameFragment:
    """One ordinary FAT long-name slot."""

    position: EntryPosition
    ordinal: int
    last: bool
    checksum: int
    name_bytes: bytes


@dataclass(frozen=True, slots=True)
class FatEntryWitness:
    """An ordinary FAT short directory entry with its optional LFN chain."""

    witness_id: str
    source: str
    group_offset: int
    short_position: EntryPosition
    long_positions: tuple[EntryPosition, ...]
    offsets: tuple[int, ...]
    name: str
    short_name: str
    long_name: str | None
    long_fragments: tuple[FatLongNameFragment, ...]
    lfn_checksum_valid: bool | None
    sequence_valid: bool
    deleted: bool
    attributes: int
    directory: bool
    cluster: int
    size: int
    reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ReconciliationReport:
    """Read-only reconciliation result with separate evidence tiers."""

    evidence_kind: str
    source: str
    registered_names: tuple[str, ...]
    exfat_sets: tuple[EntrySetWitness, ...] = ()
    visible_names: tuple[VisibleName, ...] = ()
    name_fragments: tuple[NameFragment, ...] = ()
    fat_entries: tuple[FatEntryWitness, ...] = ()
    stream_reads: tuple[StreamVerification, ...] = ()
    receipts: tuple[DataReceipt, ...] = ()
    candidates: tuple[CandidateItem, ...] = ()
    missing: tuple[MissingRegistration, ...] = ()
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return jsonable(self)

    def to_json(self, *, indent: int | None = 2, ensure_ascii: bool = False) -> str:
        import json

        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=ensure_ascii, default=str)

    @property
    def receipt_names(self) -> frozenset[str]:
        return frozenset(receipt.registered_name for receipt in self.receipts)


def jsonable(value: Any) -> Any:
    import dataclasses

    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {field.name: jsonable(getattr(value, field.name)) for field in dataclasses.fields(value)}
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (tuple, list)):
        return [jsonable(item) for item in value]
    if isinstance(value, Mapping):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, bytes):
        return value.hex()
    return value


def normalize_registered(names: Iterable[str | Mapping[str, Any] | RegisteredName]) -> tuple[RegisteredName, ...]:
    """Normalize a string list or mapping manifest into RegisteredName."""
    normalized: list[RegisteredName] = []
    for item in names:
        if isinstance(item, RegisteredName):
            normalized.append(item)
        elif isinstance(item, str):
            if not item:
                raise IdentityManifestError("Registered filename must not be empty")
            normalized.append(RegisteredName(item))
        elif isinstance(item, Mapping):
            name = item.get("name") or item.get("filename") or item.get("registered_name")
            if not isinstance(name, str) or not name:
                raise IdentityManifestError("Manifest entry requires a non-empty name")
            expected_sha = item.get("sha256") or item.get("expected_sha256")
            expected_size = item.get("size") or item.get("expected_size")
            normalized.append(
                RegisteredName(
                    name=name,
                    expected_sha256=str(expected_sha) if expected_sha is not None else None,
                    expected_size=int(expected_size) if expected_size is not None else None,
                )
            )
        else:
            raise IdentityManifestError(f"Unsupported registered filename entry: {type(item).__name__}")
    return tuple(normalized)


def name_variants(name: str) -> tuple[str, ...]:
    normalized = unicodedata.normalize("NFC", name)
    folded = normalized.casefold()
    return tuple(dict.fromkeys((name, normalized, folded)))


def names_match(registered: str, observed: str | None) -> bool:
    if observed is None:
        return False
    registered_variants = set(name_variants(registered))
    observed_variants = set(name_variants(observed))
    return bool(registered_variants & observed_variants)


def match_rule(registered: str, observed: str | None) -> str:
    if observed is None:
        return "none"
    if registered == observed:
        return "exact_utf16_name"
    if unicodedata.normalize("NFC", registered) == unicodedata.normalize("NFC", observed):
        return "nfc_exact"
    if registered.casefold() == observed.casefold():
        return "exfat_case_fold"
    return "variant"


def exfat_set_checksum(entries: Sequence[bytes]) -> int:
    """Calculate the exFAT directory-set checksum.

    The two checksum bytes in the primary entry are skipped. The rotation uses the
    16-bit rotate-right operation from the exFAT directory-set algorithm.
    """
    data = b"".join(entries)
    checksum = 0
    for offset, byte in enumerate(data):
        if offset in (2, 3):
            continue
        checksum = ((checksum >> 1) | ((checksum & 1) << 15)) & 0xFFFF
        checksum = (checksum + byte) & 0xFFFF
    return checksum


def exfat_name_hash(units: Sequence[int], upcase: Mapping[int, int] | None = None) -> int:
    """Calculate the exFAT filename lookup hash over UTF-16 code units."""
    digest = 0
    for unit in units:
        effective = upcase.get(unit, unit) if upcase is not None else unit
        digest = ((digest >> 1) | ((digest & 1) << 15)) & 0xFFFF
        digest = (digest + effective) & 0xFFFF
    return digest


def read_exfat_upcase_table(exfat: ExFAT) -> dict[int, int] | None:
    """Read the volume up-case table when its special directory entry is present."""
    entry = getattr(exfat, "upcase_table", None)
    if entry is None:
        return None
    length = int(entry.upcase_length)
    cluster = int(entry.upcase_start_cluster)
    if length <= 0 or cluster < 2 or length % 2:
        return None

    runs = exfat.runlist(cluster, not_fragmented=True, size=length)
    stream = RunlistStream(exfat.filesystem, runs, length, exfat.sector_size)
    data = stream.read(length)
    if len(data) != length:
        return None
    return dict(enumerate(struct.unpack(f"<{length // 2}H", data)))


@dataclass(frozen=True, slots=True)
class _Slot:
    index: int
    offset: int
    raw: bytes


def _slot_stream(fh: BinaryIO, size: int | None = None) -> list[_Slot]:
    slots: list[_Slot] = []
    if size is None:
        stream_size = getattr(fh, "size", None)
        if stream_size is None:
            current = fh.tell()
            fh.seek(0, os.SEEK_END)
            stream_size = fh.tell()
            fh.seek(current)
    else:
        stream_size = size
    offset = 0
    while offset < stream_size:
        fh.seek(offset)
        raw = fh.read(DIR_ENTRY_SIZE)
        if len(raw) < DIR_ENTRY_SIZE:
            break
        slots.append(_Slot(index=offset // DIR_ENTRY_SIZE, offset=offset, raw=raw))
        offset += DIR_ENTRY_SIZE
    return slots


def _position(source: str, slot: _Slot, base_image_offset: int | None) -> EntryPosition:
    image_offset = None if base_image_offset is None else base_image_offset + slot.offset
    return EntryPosition(source=source, offset=slot.offset, index=slot.index, image_offset=image_offset)


def _parse_primary(source: str, slot: _Slot, base_image_offset: int | None) -> PrimaryRecord | None:
    if slot.raw[0] not in EXFAT_PRIMARY_TYPES:
        return None
    return PrimaryRecord(
        position=_position(source, slot, base_image_offset),
        entry_type=slot.raw[0],
        active=bool(slot.raw[0] & 0x80),
        subentry_count=slot.raw[1],
        checksum=struct.unpack_from("<H", slot.raw, 2)[0],
        attributes=struct.unpack_from("<H", slot.raw, 4)[0],
        directory=bool(slot.raw[4] & 0x10),
        raw_hex=slot.raw.hex(),
    )


def _parse_stream(source: str, slot: _Slot, base_image_offset: int | None) -> StreamRecord | None:
    if slot.raw[0] not in EXFAT_STREAM_TYPES:
        return None
    flags = slot.raw[1]
    return StreamRecord(
        position=_position(source, slot, base_image_offset),
        entry_type=slot.raw[0],
        active=bool(slot.raw[0] & 0x80),
        flags=flags,
        not_fragmented=bool(flags & 0x02),
        filename_length=slot.raw[3],
        filename_hash=struct.unpack_from("<H", slot.raw, 4)[0],
        valid_data_length=struct.unpack_from("<Q", slot.raw, 8)[0],
        location=struct.unpack_from("<I", slot.raw, 20)[0],
        data_length=struct.unpack_from("<Q", slot.raw, 24)[0],
        raw_hex=slot.raw.hex(),
    )


def _parse_name(source: str, slot: _Slot, base_image_offset: int | None) -> NameFragment | None:
    if slot.raw[0] not in EXFAT_NAME_TYPES:
        return None
    units = tuple(struct.unpack_from("<15H", slot.raw, 2))
    text = "".join(chr(unit) for unit in units).rstrip("\x00")
    content_units = tuple(unit for unit in units if unit != 0)
    return NameFragment(
        position=_position(source, slot, base_image_offset),
        entry_type=slot.raw[0],
        active=bool(slot.raw[0] & 0x80),
        units=units,
        text=text,
        content_units=content_units,
        raw_hex=slot.raw.hex(),
    )


def _assembled_name_units(fragments: Sequence[NameFragment], filename_length: int | None) -> tuple[int, ...]:
    units = tuple(unit for fragment in fragments for unit in fragment.units)
    if filename_length is not None and 0 < filename_length <= len(units):
        return units[:filename_length]
    return tuple(unit for fragment in fragments for unit in fragment.content_units)


def _hash_evaluation(
    name_units: Sequence[int], stream: StreamRecord | None, upcase: Mapping[int, int] | None
) -> tuple[int | None, int | None, bool | None]:
    if stream is None or not name_units:
        return None, None, None
    actual = exfat_name_hash(name_units, upcase)
    if upcase is not None:
        return stream.filename_hash, actual, actual == stream.filename_hash
    if any(unit > 127 or chr(unit).islower() for unit in name_units):
        return stream.filename_hash, actual, None
    return stream.filename_hash, actual, actual == stream.filename_hash


def _make_set_id(
    source: str, primary: PrimaryRecord, stream: StreamRecord | None, names: Sequence[NameFragment]
) -> str:
    material = "|".join(
        [
            source,
            str(primary.position.offset),
            str(stream.position.offset if stream is not None else -1),
            ",".join(str(name.position.offset) for name in names),
        ]
    )
    return "EXF-SET-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:16].upper()


def _build_set_witness(
    source: str,
    assembly: str,
    primary: PrimaryRecord,
    stream: StreamRecord | None,
    names: Sequence[NameFragment],
    ordered_raw: Sequence[bytes],
    *,
    upcase: Mapping[int, int] | None,
    extra_reasons: Sequence[str] = (),
) -> EntrySetWitness:
    name_units = _assembled_name_units(names, stream.filename_length if stream is not None else None)
    name = "".join(chr(unit) for unit in name_units) if name_units else None
    checksum_actual = exfat_set_checksum(ordered_raw) if ordered_raw else None
    checksum_valid = checksum_actual == primary.checksum if checksum_actual is not None else None
    stored_hash, actual_hash, hash_valid = _hash_evaluation(name_units, stream, upcase)

    reasons = list(extra_reasons)
    structural_valid = stream is not None and bool(names)
    if stream is not None:
        expected_name_slots = (stream.filename_length + 14) // 15
        if primary.subentry_count != 1 + len(names):
            structural_valid = False
            reasons.append(
                f"subentry_count {primary.subentry_count} does not match {1 + len(names)} associated records"
            )
        if stream.filename_length != len(name_units):
            structural_valid = False
            reasons.append(
                f"filename_length {stream.filename_length} does not match recovered {len(name_units)} UTF-16 units"
            )
        if expected_name_slots != len(names):
            structural_valid = False
            reasons.append(f"filename length requires {expected_name_slots} name slots, got {len(names)}")
    else:
        reasons.append("stream extension is not associated")

    if checksum_valid is False:
        reasons.append(f"set checksum stored=0x{primary.checksum:04x} recomputed=0x{checksum_actual:04x}")
    if hash_valid is False:
        reasons.append(f"filename hash stored=0x{stored_hash:04x} recomputed=0x{actual_hash:04x}")

    if structural_valid and checksum_valid and hash_valid is not False:
        confidence = Confidence.VERIFIED.value
    elif structural_valid and checksum_valid:
        confidence = Confidence.SUPPORTED.value
    else:
        confidence = Confidence.CANDIDATE.value

    return EntrySetWitness(
        set_id=_make_set_id(source, primary, stream, names),
        source=source,
        assembly=assembly,
        confidence=confidence,
        name=name,
        name_units=tuple(name_units),
        primary=primary,
        stream=stream,
        name_fragments=tuple(names),
        checksum_stored=primary.checksum,
        checksum_actual=checksum_actual,
        checksum_valid=checksum_valid,
        name_hash_stored=stored_hash,
        name_hash_actual=actual_hash,
        name_hash_valid=hash_valid,
        structural_valid=structural_valid,
        reasons=tuple(reasons),
    )


def _combinations(items: Sequence[Any], count: int) -> Iterable[tuple[Any, ...]]:
    from itertools import combinations

    return combinations(items, count)


def _name_groups_for_length(
    names: Sequence[NameFragment], length: int, slot_count: int
) -> list[tuple[NameFragment, ...]]:
    """Return structurally plausible ordered name-slot groups for a declared length."""
    if slot_count == 1:
        return [(name,) for name in names if len(name.content_units) == length]

    remainder = length - 15 * (slot_count - 1)
    if remainder <= 0 or remainder > 15:
        return []
    full_slots = [name for name in names if len(name.content_units) == 15]
    tail_slots = [name for name in names if len(name.content_units) == remainder]
    groups: list[tuple[NameFragment, ...]] = []

    if remainder == 15:
        for combination in _combinations(full_slots, slot_count):
            ordered = tuple(sorted(combination, key=lambda item: item.position.offset))
            groups.append(ordered)
            if slot_count == 2:
                groups.append(tuple(reversed(ordered)))
        return groups

    for tail in tail_slots:
        for prefixes in _combinations(full_slots, slot_count - 1):
            ordered_prefix = tuple(sorted(prefixes, key=lambda item: item.position.offset))
            groups.append((*ordered_prefix, tail))
    return groups


def scan_exfat_directory(
    fh: BinaryIO,
    source: str,
    *,
    size: int | None = None,
    base_image_offset: int | None = None,
    upcase: Mapping[int, int] | None = None,
) -> tuple[list[EntrySetWitness], list[VisibleName], list[NameFragment], tuple[str, ...]]:
    """Scan one exFAT directory stream and build entry-set witnesses.

    The scanner does not treat physical contiguity as the only association rule. Standard
    sequences are recorded first; reordered records are reassembled using subentry count,
    filename length/padding and the set checksum.
    """
    slots = _slot_stream(fh, size)
    primaries = [record for slot in slots if (record := _parse_primary(source, slot, base_image_offset)) is not None]
    streams = [record for slot in slots if (record := _parse_stream(source, slot, base_image_offset)) is not None]
    names = [record for slot in slots if (record := _parse_name(source, slot, base_image_offset)) is not None]
    name_by_offset = {name.position.offset: name for name in names}
    warnings: list[str] = []
    sets: list[EntrySetWitness] = []
    verified_primary_offsets: set[int] = set()
    used_verified_name_offsets: set[int] = set()

    for primary in primaries:
        slot_index = primary.position.index
        count = primary.subentry_count
        if count < 2 or slot_index + count > len(slots):
            continue
        stream_slot = slots[slot_index + 1]
        if stream_slot.raw[0] not in EXFAT_STREAM_TYPES:
            continue
        name_slots = slots[slot_index + 2 : slot_index + 1 + count]
        if any(slot.raw[0] not in EXFAT_NAME_TYPES for slot in name_slots):
            continue
        stream = _parse_stream(source, stream_slot, base_image_offset)
        fragment_tuple = tuple(name_by_offset[slot.offset] for slot in name_slots if slot.offset in name_by_offset)
        if stream is None or len(fragment_tuple) != len(name_slots):
            continue
        raw_entries = [bytes.fromhex(primary.raw_hex), stream_slot.raw, *(slot.raw for slot in name_slots)]
        witness = _build_set_witness(
            source,
            "standard_contiguous_sequence",
            primary,
            stream,
            fragment_tuple,
            raw_entries,
            upcase=upcase,
        )
        sets.append(witness)
        if witness.confidence == Confidence.VERIFIED.value:
            verified_primary_offsets.add(primary.position.offset)
            used_verified_name_offsets.update(fragment.position.offset for fragment in fragment_tuple)

    for primary in primaries:
        if primary.position.offset in verified_primary_offsets:
            continue
        slot_count = primary.subentry_count - 1
        if slot_count < 1:
            continue
        for stream in streams:
            required_slots = (stream.filename_length + 14) // 15 if stream.filename_length else 0
            if stream.filename_length == 0 or required_slots != slot_count:
                continue
            groups = _name_groups_for_length(names, stream.filename_length, slot_count)
            best_candidate: EntrySetWitness | None = None
            found_verified = False
            for group in groups:
                raw_entries = [
                    bytes.fromhex(primary.raw_hex),
                    bytes.fromhex(stream.raw_hex),
                    *(bytes.fromhex(name.raw_hex) for name in group),
                ]
                witness = _build_set_witness(
                    source,
                    "checksum_reassembled_after_reorganization",
                    primary,
                    stream,
                    group,
                    raw_entries,
                    upcase=upcase,
                    extra_reasons=("directory records are not in the standard on-disk sequence",),
                )
                if witness.confidence == Confidence.VERIFIED.value:
                    sets.append(witness)
                    found_verified = True
                    used_verified_name_offsets.update(name.position.offset for name in group)
                    break
                witness_score = (len(witness.reasons), witness.reasons)
                best_score = (
                    None
                    if best_candidate is None
                    else (
                        len(best_candidate.reasons),
                        best_candidate.reasons,
                    )
                )
                if best_score is None or witness_score < best_score:
                    best_candidate = witness
            if not found_verified and best_candidate is not None:
                sets.append(best_candidate)

    visible_names: list[VisibleName] = [
        VisibleName(
            visible_id=f"NAME-{fragment.position.offset:04x}",
            text=fragment.text,
            units=fragment.content_units,
            positions=(fragment.position,),
            complete=len(fragment.content_units) < 15,
            assembly="single_name_entry_slot",
        )
        for fragment in names
    ]

    for stream in streams:
        if stream.filename_length == 0:
            continue
        slot_count = (stream.filename_length + 14) // 15
        for group in _name_groups_for_length(names, stream.filename_length, slot_count):
            if any(name.position.offset in used_verified_name_offsets for name in group):
                continue
            units = _assembled_name_units(group, stream.filename_length)
            text = "".join(chr(unit) for unit in units)
            group_key = "|".join(str(name.position.offset) for name in group)
            visible_names.append(
                VisibleName(
                    visible_id="NAME-GROUP-" + hashlib.sha256(group_key.encode()).hexdigest()[:12].upper(),
                    text=text,
                    units=tuple(units),
                    positions=tuple(name.position for name in group),
                    complete=len(units) == stream.filename_length,
                    assembly="name_length_and_padding_reassembly",
                )
            )

    if not slots:
        warnings.append(f"directory source {source!r} contained no 32-byte entries")
    return tuple(sets), tuple(visible_names), tuple(names), tuple(warnings)


def _read_all_hashed(handle: BinaryIO, length: int, chunk_size: int = 1024 * 1024) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = handle.read(min(chunk_size, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def verify_exfat_stream(exfat: ExFAT, stream: StreamRecord, expected_sha256: str | None = None) -> StreamVerification:
    """Read declared stream bytes through exFAT allocation rules and hash them."""
    try:
        runs: tuple[tuple[int, int], ...]
        if stream.data_length == 0:
            runs = ()
            data = b""
        elif stream.not_fragmented:
            sectors_per_cluster = 2**exfat.vbr.sectors_per_cluster_exp
            run_length = -(-stream.data_length // exfat.cluster_size) * sectors_per_cluster
            start_sector = exfat.cluster_to_sector(stream.location)
            if start_sector is None:
                return StreamVerification(
                    stream_id=f"STREAM-{stream.position.offset:04x}",
                    source=stream.position.source,
                    position=stream.position,
                    location=stream.location,
                    data_length=stream.data_length,
                    bytes_read=0,
                    sha256=None,
                    read_ok=False,
                    truncated=True,
                    runs=(),
                    error=f"IdentityManifestError: cluster {stream.location} is outside the cluster heap",
                )
            runs = ((start_sector, run_length),)
            handle = RunlistStream(exfat.filesystem, list(runs), stream.data_length, exfat.sector_size)
            data = _read_all_hashed(handle, stream.data_length)
        else:
            run_list = exfat.runlist(stream.location, not_fragmented=False)
            runs = tuple(run_list)
            handle = RunlistStream(exfat.filesystem, run_list, stream.data_length, exfat.sector_size)
            data = _read_all_hashed(handle, stream.data_length)
        digest = hashlib.sha256(data).hexdigest()
        truncated = len(data) < stream.data_length
        matches = None if expected_sha256 is None else digest.lower() == expected_sha256.lower()
        return StreamVerification(
            stream_id=f"STREAM-{stream.position.offset:04x}",
            source=stream.position.source,
            position=stream.position,
            location=stream.location,
            data_length=stream.data_length,
            bytes_read=len(data),
            sha256=digest,
            read_ok=not truncated,
            truncated=truncated,
            runs=runs,
            expected_sha256=expected_sha256,
            digest_matches=matches,
        )
    except Exception as exc:
        return StreamVerification(
            stream_id=f"STREAM-{stream.position.offset:04x}",
            source=stream.position.source,
            position=stream.position,
            location=stream.location,
            data_length=stream.data_length,
            bytes_read=0,
            sha256=None,
            read_ok=False,
            truncated=True,
            runs=(),
            error=f"{type(exc).__name__}: {exc}",
            expected_sha256=expected_sha256,
            digest_matches=None,
        )


def reconcile_exfat(
    exfat: ExFAT,
    registered_names: Iterable[str | Mapping[str, Any] | RegisteredName],
    *,
    source: str | None = None,
    upcase: Mapping[int, int] | None = None,
    verify_streams: bool = True,
) -> ReconciliationReport:
    """Reconcile registered names against an exFAT root directory evidence scan."""
    registered = normalize_registered(registered_names)
    source_name = source or f"exfat:root:cluster-{exfat.root_dir_cluster}"
    warnings: list[str] = []
    if upcase is None:
        try:
            upcase = read_exfat_upcase_table(exfat)
        except Exception as exc:
            warnings.append(f"up-case table could not be read: {type(exc).__name__}: {exc}")

    root_stream = exfat.root_directory.root_dir
    sets, visible_names, name_fragments, scan_warnings = scan_exfat_directory(
        root_stream, source_name, size=root_stream.size, upcase=upcase
    )
    warnings.extend(scan_warnings)

    verifications: dict[int, StreamVerification] = {}

    def verify(stream: StreamRecord | None, expected_sha: str | None = None) -> StreamVerification | None:
        if stream is None or not verify_streams:
            return None
        if stream.position.offset not in verifications:
            verifications[stream.position.offset] = verify_exfat_stream(exfat, stream, expected_sha)
        return verifications[stream.position.offset]

    receipts: list[DataReceipt] = []
    candidates: list[CandidateItem] = []
    missing: list[MissingRegistration] = []
    verified_sets = [item for item in sets if item.confidence == Confidence.VERIFIED.value]
    candidate_sets = [item for item in sets if item.confidence != Confidence.VERIFIED.value]

    for registered_item in registered:
        registered_name = registered_item.name
        exact_verified = [item for item in verified_sets if names_match(registered_name, item.name)]
        matching_candidates = [item for item in candidate_sets if names_match(registered_name, item.name)]
        matching_visible = [item for item in visible_names if names_match(registered_name, item.text)]

        if len(exact_verified) == 1:
            witness = exact_verified[0]
            verification = verify(witness.stream, registered_item.expected_sha256)
            read_good = (
                verification is not None
                and verification.read_ok
                and verification.bytes_read == witness.stream.data_length
                and (registered_item.expected_size is None or verification.bytes_read == registered_item.expected_size)
                and verification.digest_matches is not False
            )
            if read_good and verification is not None and verification.sha256 and witness.stream is not None:
                positions = (witness.primary.position, witness.stream.position)
                positions += tuple(fragment.position for fragment in witness.name_fragments)
                receipt_id = (
                    "RCPT-"
                    + hashlib.sha256((witness.set_id + registered_name).encode("utf-8")).hexdigest()[:16].upper()
                )
                receipts.append(
                    DataReceipt(
                        receipt_id=receipt_id,
                        registered_name=registered_name,
                        matched_name=witness.name or registered_name,
                        match_rule=match_rule(registered_name, witness.name),
                        evidence_kind=EvidenceKind.EXFAT_SET.value,
                        set_id=witness.set_id,
                        source=source_name,
                        positions=positions,
                        data_length=witness.stream.data_length,
                        bytes_read=verification.bytes_read,
                        sha256=verification.sha256,
                    )
                )
                continue
            reason = (
                verification.error
                if verification is not None and verification.error
                else "stream read or registered expectation failed"
            )
            candidates.append(
                CandidateItem(
                    candidate_id="CAND-"
                    + hashlib.sha256((registered_name + witness.set_id).encode()).hexdigest()[:16].upper(),
                    category="verified_set_read_not_signed",
                    reason=reason,
                    registered_name=registered_name,
                    recovered_name=witness.name,
                    set_ids=(witness.set_id,),
                    stream_ids=(verification.stream_id,) if verification else (),
                    positions=(witness.primary.position,),
                    details={"stream_error": verification.error if verification else None},
                )
            )
            continue

        if len(exact_verified) > 1:
            candidates.append(
                CandidateItem(
                    candidate_id="CAND-AMB-" + hashlib.sha256(registered_name.encode()).hexdigest()[:16].upper(),
                    category="multiple_verified_entry_sets",
                    reason="registered name matches more than one independently verified exFAT set",
                    registered_name=registered_name,
                    recovered_name=registered_name,
                    set_ids=tuple(item.set_id for item in exact_verified),
                    positions=tuple(item.primary.position for item in exact_verified),
                )
            )
            continue

        for witness in matching_candidates:
            verify(witness.stream)

        if matching_candidates or matching_visible:
            recovered = next(
                (item.name for item in matching_candidates if item.name),
                next((item.text for item in matching_visible if item.complete), registered_name),
            )
            reasons = tuple(reason for witness in matching_candidates for reason in witness.reasons)
            category = "entry_set_binding_unverified" if matching_candidates else "visible_name_without_stream_identity"
            candidate_key = "|".join((registered_name, *(item.set_id for item in matching_candidates)))
            candidates.append(
                CandidateItem(
                    candidate_id="CAND-NAME-" + hashlib.sha256(candidate_key.encode()).hexdigest()[:16].upper(),
                    category=category,
                    reason="; ".join(reasons[:4]) or "name is visible but stream identity cannot be uniquely accepted",
                    registered_name=registered_name,
                    recovered_name=recovered,
                    set_ids=tuple(item.set_id for item in matching_candidates),
                    visible_name_ids=tuple(item.visible_id for item in matching_visible),
                    stream_ids=tuple(
                        f"STREAM-{item.stream.position.offset:04x}"
                        for item in matching_candidates
                        if item.stream is not None
                    ),
                    positions=tuple(
                        position
                        for witness in matching_candidates
                        for position in (
                            witness.primary.position,
                            *(fragment.position for fragment in witness.name_fragments),
                        )
                    ),
                    details={"reasons": reasons},
                )
            )
        else:
            missing.append(MissingRegistration(registered_name, "no exFAT name or entry-set witness matched"))

    for witness in verified_sets:
        verify(witness.stream)

    return ReconciliationReport(
        evidence_kind=EvidenceKind.EXFAT_SET.value,
        source=source_name,
        registered_names=tuple(item.name for item in registered),
        exfat_sets=tuple(sets),
        visible_names=tuple(visible_names),
        name_fragments=name_fragments,
        stream_reads=tuple(sorted(verifications.values(), key=lambda item: item.position.offset)),
        receipts=tuple(receipts),
        candidates=tuple(candidates),
        missing=tuple(missing),
        warnings=tuple(warnings),
    )


def fat_short_name_checksum(short_name: bytes) -> int:
    """Checksum used by ordinary FAT long-name entries."""
    checksum = 0
    for value in short_name[:11]:
        checksum = ((checksum & 1) << 7) + (checksum >> 1) + value
    return checksum & 0xFF


def scan_fat_directory(fh: BinaryIO, source: str, *, size: int | None = None) -> tuple[FatEntryWitness, ...]:
    """Scan an ordinary FAT directory using short entries and LFN checksum rules."""
    slots = _slot_stream(fh, size)
    witnesses: list[FatEntryWitness] = []
    index = 0
    while index < len(slots):
        slot = slots[index]
        raw = slot.raw
        if raw[0] == 0x00:
            break

        is_lfn = (raw[11] & FAT_LONG_NAME_MASK) == FAT_LONG_NAME_ATTRIBUTE
        if is_lfn:
            lfn_slots: list[_Slot] = []
            while index < len(slots) and (slots[index].raw[11] & FAT_LONG_NAME_MASK) == FAT_LONG_NAME_ATTRIBUTE:
                lfn_slots.append(slots[index])
                index += 1
            if index >= len(slots):
                break
            short_slot = slots[index]
            index += 1
            witnesses.append(_build_fat_witness(source, lfn_slots, short_slot))
            continue

        witnesses.append(_build_fat_witness(source, [], slot))
        index += 1

    return tuple(witnesses)


def _build_fat_witness(source: str, lfn_slots: Sequence[_Slot], short_slot: _Slot) -> FatEntryWitness:
    short_raw = short_slot.raw
    short_bytes = short_raw[:11]
    short_name = _decode_fat_short_name(short_bytes)
    deleted = short_raw[0] == 0xE5
    attributes = short_raw[11]
    cluster = struct.unpack_from("<H", short_raw, 20)[0] << 16 | struct.unpack_from("<H", short_raw, 26)[0]
    size = struct.unpack_from("<I", short_raw, 28)[0]
    reasons: list[str] = []

    fragments: list[FatLongNameFragment] = []
    checksum_valid: bool | None = None
    sequence_valid = True
    long_name: str | None = None
    if lfn_slots:
        expected_checksum = fat_short_name_checksum(short_bytes)
        checksums: list[bool] = []
        name_bytes = bytearray()
        for lfn_slot in lfn_slots:
            raw = lfn_slot.raw
            ordinal_raw = raw[0]
            ordinal = ordinal_raw & 0x3F
            last = bool(ordinal_raw & FAT_LAST_LONG_ENTRY)
            checksum = raw[13]
            checksums.append(checksum == expected_checksum)
            fragments.append(
                FatLongNameFragment(
                    position=_position(source, lfn_slot, None),
                    ordinal=ordinal,
                    last=last,
                    checksum=checksum,
                    name_bytes=raw[1:11] + raw[14:26] + raw[28:32],
                )
            )
            name_bytes.extend(raw[1:11] + raw[14:26] + raw[28:32])
        checksum_valid = all(checksums)
        ordered = sorted(fragments, key=lambda fragment: fragment.ordinal)
        sequence_valid = [fragment.ordinal for fragment in ordered] == list(range(1, len(ordered) + 1))
        has_last = any(fragment.last for fragment in fragments)
        if not sequence_valid:
            reasons.append("FAT long-name ordinal sequence is not 1..N")
        if not has_last:
            reasons.append("FAT long-name chain lacks the last-entry marker")
        if checksum_valid is False:
            reasons.append(f"FAT LFN checksum mismatch: expected 0x{expected_checksum:02x}")
        try:
            long_name = name_bytes.decode("utf-16-le").rstrip("\x00") or None
        except UnicodeDecodeError as exc:
            sequence_valid = False
            reasons.append(f"FAT long name is not valid UTF-16LE: {exc}")

    name = long_name or short_name
    group_offset = lfn_slots[0].offset if lfn_slots else short_slot.offset
    return FatEntryWitness(
        witness_id="FAT-ENTRY-"
        + hashlib.sha256(source.encode() + str(short_slot.offset).encode() + b"".join(slot.raw for slot in lfn_slots))
        .hexdigest()[:16]
        .upper(),
        source=source,
        group_offset=group_offset,
        short_position=_position(source, short_slot, None),
        long_positions=tuple(_position(source, slot, None) for slot in lfn_slots),
        offsets=tuple([slot.offset for slot in lfn_slots] + [short_slot.offset]),
        name=name,
        short_name=short_name,
        long_name=long_name,
        long_fragments=tuple(fragments),
        lfn_checksum_valid=checksum_valid,
        sequence_valid=sequence_valid,
        deleted=deleted,
        attributes=attributes,
        directory=bool(attributes & 0x10),
        cluster=cluster,
        size=size,
        reasons=tuple(reasons),
    )


def _decode_fat_short_name(name_bytes: bytes, encoding: str = "ibm437") -> str:
    base = name_bytes[:8].decode(encoding, errors="replace").rstrip(" \x00")
    extension = name_bytes[8:11].decode(encoding, errors="replace").rstrip(" \x00")
    if extension:
        return f"{base}.{extension}"
    return base


def reconcile_fat(
    fs: FATFS,
    registered_names: Iterable[str | Mapping[str, Any] | RegisteredName],
    *,
    source: str | None = None,
    directory: BinaryIO | None = None,
    verify_streams: bool = True,
) -> ReconciliationReport:
    """Reconcile registered names with ordinary FAT12/16/32 directory entries."""
    registered = normalize_registered(registered_names)
    source_name = source or f"fat:{fs.type.name.lower()}:root"
    directory_stream = directory or fs.root.open()
    entries = scan_fat_directory(directory_stream, source_name, size=getattr(directory_stream, "size", None))
    verifications: dict[int, StreamVerification] = {}
    receipts: list[DataReceipt] = []
    candidates: list[CandidateItem] = []
    missing: list[MissingRegistration] = []
    empty_digest = hashlib.sha256(b"").hexdigest()

    for registered_item in registered:
        registered_name = registered_item.name
        matches = [
            entry
            for entry in entries
            if not entry.deleted
            and not entry.directory
            and not (entry.attributes & 0x08)
            and names_match(registered_name, entry.name)
        ]
        if len(matches) != 1:
            if len(matches) > 1:
                candidates.append(
                    CandidateItem(
                        candidate_id="CAND-FAT-AMB-"
                        + hashlib.sha256(registered_name.encode()).hexdigest()[:16].upper(),
                        category="multiple_fat_directory_entries",
                        reason="registered name matches more than one ordinary FAT directory entry",
                        registered_name=registered_name,
                        recovered_name=registered_name,
                        positions=tuple(entry.short_position for entry in matches),
                    )
                )
            else:
                missing.append(MissingRegistration(registered_name, "no active FAT short/LFN entry matched"))
            continue

        entry = matches[0]
        lfn_binding_ok = entry.lfn_checksum_valid is not False and entry.sequence_valid
        verification: StreamVerification | None = None
        if verify_streams and entry.cluster >= 2:
            key = entry.short_position.offset
            if key not in verifications:
                try:
                    runs = list(fs.fat.runlist(entry.cluster))
                    handle = RunlistStream(fs.data_stream, runs, entry.size, fs.cluster_size)
                    data = _read_all_hashed(handle, entry.size)
                    digest = hashlib.sha256(data).hexdigest()
                    verification = StreamVerification(
                        stream_id=f"FAT-STREAM-{key:04x}",
                        source=source_name,
                        position=entry.short_position,
                        location=entry.cluster,
                        data_length=entry.size,
                        bytes_read=len(data),
                        sha256=digest,
                        read_ok=len(data) == entry.size,
                        truncated=len(data) < entry.size,
                        runs=tuple(runs),
                        expected_sha256=registered_item.expected_sha256,
                        digest_matches=None
                        if registered_item.expected_sha256 is None
                        else digest.lower() == registered_item.expected_sha256.lower(),
                    )
                except Exception as exc:
                    verification = StreamVerification(
                        stream_id=f"FAT-STREAM-{key:04x}",
                        source=source_name,
                        position=entry.short_position,
                        location=entry.cluster,
                        data_length=entry.size,
                        bytes_read=0,
                        sha256=None,
                        read_ok=False,
                        truncated=True,
                        runs=(),
                        error=f"{type(exc).__name__}: {exc}",
                    )
                verifications[key] = verification
            verification = verifications[key]

        read_good = verification is None or (
            verification.read_ok
            and verification.bytes_read == entry.size
            and verification.digest_matches is not False
            and (registered_item.expected_size is None or verification.bytes_read == registered_item.expected_size)
        )
        receipt_sha = verification.sha256 if verification is not None and verification.sha256 else empty_digest
        if lfn_binding_ok and read_good:
            receipt_id = (
                "RCPT-FAT-" + hashlib.sha256((registered_name + entry.witness_id).encode()).hexdigest()[:16].upper()
            )
            receipts.append(
                DataReceipt(
                    receipt_id=receipt_id,
                    registered_name=registered_name,
                    matched_name=entry.name,
                    match_rule=match_rule(registered_name, entry.name),
                    evidence_kind=EvidenceKind.FAT_ENTRY.value,
                    set_id=entry.witness_id,
                    source=source_name,
                    positions=(entry.short_position, *entry.long_positions),
                    data_length=entry.size,
                    bytes_read=verification.bytes_read if verification else entry.size,
                    sha256=receipt_sha,
                )
            )
        else:
            candidates.append(
                CandidateItem(
                    candidate_id="CAND-FAT-"
                    + hashlib.sha256((registered_name + entry.witness_id).encode()).hexdigest()[:16].upper(),
                    category="fat_entry_binding_or_read_unverified",
                    reason="; ".join(entry.reasons)
                    or (verification.error if verification and verification.error else "FAT read verification failed"),
                    registered_name=registered_name,
                    recovered_name=entry.name,
                    set_ids=(entry.witness_id,),
                    stream_ids=(verification.stream_id,) if verification else (),
                    positions=(entry.short_position, *entry.long_positions),
                    details={"lfn_checksum_valid": entry.lfn_checksum_valid, "sequence_valid": entry.sequence_valid},
                )
            )

    return ReconciliationReport(
        evidence_kind=EvidenceKind.FAT_ENTRY.value,
        source=source_name,
        registered_names=tuple(item.name for item in registered),
        fat_entries=entries,
        stream_reads=tuple(verifications.values()),
        receipts=tuple(receipts),
        candidates=tuple(candidates),
        missing=tuple(missing),
        warnings=(),
    )


def reconcile_filesystem(
    filesystem: ExFAT | FATFS,
    registered_names: Iterable[str | Mapping[str, Any] | RegisteredName],
    *,
    source: str | None = None,
) -> ReconciliationReport:
    """Dispatch to the exFAT entry-set or ordinary FAT directory rule set."""
    fs_name = getattr(getattr(filesystem, "vbr", None), "fs_name", None)
    if fs_name == b"EXFAT   ":
        return reconcile_exfat(filesystem, registered_names, source=source)  # type: ignore[arg-type]
    if hasattr(filesystem, "bpb"):
        return reconcile_fat(filesystem, registered_names, source=source)  # type: ignore[arg-type]
    raise IdentityManifestError("Unsupported filesystem object for directory identity reconciliation")


__all__ = [
    "CandidateItem",
    "DataReceipt",
    "EntryPosition",
    "EntrySetWitness",
    "FatEntryWitness",
    "FatLongNameFragment",
    "IdentityManifestError",
    "MissingRegistration",
    "NameFragment",
    "PrimaryRecord",
    "ReconciliationReport",
    "RegisteredName",
    "StreamRecord",
    "StreamVerification",
    "VisibleName",
    "exfat_name_hash",
    "exfat_set_checksum",
    "fat_short_name_checksum",
    "jsonable",
    "names_match",
    "normalize_registered",
    "reconcile_exfat",
    "reconcile_fat",
    "reconcile_filesystem",
    "scan_exfat_directory",
    "scan_fat_directory",
    "verify_exfat_stream",
]
