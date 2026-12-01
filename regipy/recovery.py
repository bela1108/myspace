import logging
import os
import struct
from dataclasses import dataclass, field
from io import BytesIO
from typing import Any, Optional

from construct import ConstructError, Int32ul

from regipy import boomerang_stream
from regipy.exceptions import RegistryRecoveryException
from regipy.hive_types import DIRT_TRANSACTION_LOG_MAGIC, HVLE_TRANSACTION_LOG_MAGIC
from regipy.registry import RegistryHive
from regipy.structs import HVLE_BLOCK_HEADER_SIZE, REGF_HEADER_SIZE, TRANSACTION_LOG

logger = logging.getLogger(__name__)

# Marvin32 seed used by the Windows registry for the HvLE transaction-log
# entry hashes (Hash-1 / Hash-2), per the registry file format specification.
MARVIN32_SEED = 0x82EF4D887A4E55C5

# A hive can grow at most to its 32-bit addressable size.
MAX_HIVE_SIZE = 0x7FFFFFFF


@dataclass
class HvLEScannedEntry:
    """One validated HvLE entry as parsed from a transaction log."""

    sequence_number: int
    hive_bin_size: int
    offset: int
    pages: list[tuple[int, bytes]]


@dataclass
class HvLEScanResult:
    """Result of scanning one HvLE transaction log, including why scanning stopped."""

    path: str
    log_size: int
    entries: list[HvLEScannedEntry] = field(default_factory=list)
    stop_reason: str = "end_of_log"
    stop_detail: Optional[str] = None
    stopped_at_offset: Optional[int] = None
    rejected_sequence: Optional[int] = None


@dataclass
class LogRecoveryReport:
    """Per-log provenance and applied-scope details for one recovery run."""

    path: str
    size_bytes: int
    requested_index: int
    format: str = "unknown"
    chain_status: str = "pending"
    chain_detail: Optional[str] = None
    entries_scanned: int = 0
    entries_applied: int = 0
    pages_applied: int = 0
    page_bytes_applied: Optional[int] = None
    first_sequence: Optional[int] = None
    last_sequence: Optional[int] = None
    scan_stop_reason: Optional[str] = None
    scan_stop_detail: Optional[str] = None
    stopped_at_offset: Optional[int] = None
    rejected_sequence: Optional[int] = None
    applied_entries: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class RecoveryReport:
    """Structured outcome of a recovery run used to build view receipts."""

    hive_path: str
    restored_hive_path: str
    pages_applied: int = 0
    page_bytes_applied: int = 0
    legacy: bool = False
    original_primary_sequence: Optional[int] = None
    original_secondary_sequence: Optional[int] = None
    original_hbins_data_size: Optional[int] = None
    final_primary_sequence: Optional[int] = None
    final_secondary_sequence: Optional[int] = None
    final_hbins_data_size: Optional[int] = None
    first_applied_sequence: Optional[int] = None
    last_applied_sequence: Optional[int] = None
    apply_stop_reason: str = "completed"
    apply_stop_detail: Optional[str] = None
    apply_expected_sequence: Optional[int] = None
    apply_actual_sequence: Optional[int] = None
    chain_events: list[dict[str, Any]] = field(default_factory=list)
    logs: list[LogRecoveryReport] = field(default_factory=list)


def _marvin32(buffer):
    """Marvin32 hash of *buffer* (the 64-bit result as an int), seeded as the
    registry seeds its log entry hashes.

    Per the Windows registry file format specification (mrsuhanov/regf,
    "Windows registry file format specification", transaction log section,
    notes 1-3), the Hash-1 and Hash-2 fields of an HvLE log entry are
    Marvin32 hashes seeded with 82 EF 4D 88 7A 4E 55 C5; this is a port of the
    Marvin32 implementation in the specification author's yarp parser
    (yarp/RegistryFile.py).
    """
    lo = MARVIN32_SEED & 0xFFFFFFFF
    hi = (MARVIN32_SEED >> 32) & 0xFFFFFFFF

    def rotl(value, shift):
        return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF

    def mix(value):
        nonlocal lo, hi
        lo = (lo + value) & 0xFFFFFFFF
        hi ^= lo
        lo = (rotl(lo, 20) + hi) & 0xFFFFFFFF
        hi = (rotl(hi, 9) ^ lo) & 0xFFFFFFFF
        lo = (rotl(lo, 27) + hi) & 0xFFFFFFFF
        hi = rotl(hi, 19)

    position = 0
    remaining = len(buffer)
    while remaining >= 4:
        mix(struct.unpack_from("<I", buffer, position)[0])
        position += 4
        remaining -= 4

    # Hash the remaining 0-3 bytes, left-padded with 0x80
    final = 0x80
    if remaining == 3:
        final |= buffer[position + 2] << 8
    elif remaining == 2:
        final |= buffer[position + 1] << 8
    elif remaining == 1:
        final |= buffer[position]
    mix(final)
    mix(0)
    return (hi << 32) | lo


def scan_hvle_entries_detailed(log_path):
    """Parse and validate every HvLE entry of the transaction log at *log_path*.

    Returns an :class:`HvLEScanResult` with the validated entries (each a
    ``(sequence_number, hive_bin_size, offset, pages)`` record, pages being
    ``(offset, data)`` tuples relative to the REGF header) and a machine-readable
    ``stop_reason`` describing where scanning ended. The validation rules are
    identical to :func:`_scan_hvle_entries`; the extra diagnostics let callers
    record the remaining recovery gap instead of only logging it.
    """
    with open(log_path, "rb") as log_file:
        log_data = log_file.read()

    scanned: list[HvLEScannedEntry] = []
    stop_reason = "end_of_log"
    stop_detail: Optional[str] = None
    stopped_at_offset: Optional[int] = None
    rejected_sequence: Optional[int] = None
    offset = 512  # skip the REGF header

    while offset + HVLE_BLOCK_HEADER_SIZE <= len(log_data):
        if log_data[offset : offset + 4] != HVLE_TRANSACTION_LOG_MAGIC:
            logger.info("Reached a non HvLE object. stopping")
            stop_reason = "non_hvle_object"
            stop_detail = f"bytes at {hex(offset)} are not the HvLE block magic"
            stopped_at_offset = offset
            break

        (entry_log_size,) = struct.unpack_from("<I", log_data, offset + 4)

        # The only thing that advances this loop is the block's own log_size field.
        # A corrupt or crafted log with log_size < HVLE_BLOCK_HEADER_SIZE (the size of the
        # block header itself) would otherwise be re-parsed forever at the same offset.
        if entry_log_size < HVLE_BLOCK_HEADER_SIZE:
            raise RegistryRecoveryException(
                f"HvLE block at {hex(offset)} has an invalid log_size "
                f"({entry_log_size}) - smaller than the {HVLE_BLOCK_HEADER_SIZE}-byte block header. "
                f"The transaction log is corrupt or malformed, refusing to continue."
            )

        entry_end = offset + entry_log_size
        if entry_end > len(log_data):
            logger.warning(f"HvLE entry at {hex(offset)} extends beyond the end of the log. Stopping.")
            stop_reason = "entry_beyond_eof"
            stop_detail = f"HvLE entry at {hex(offset)} declares size {entry_log_size} extending past the log end"
            stopped_at_offset = offset
            break

        # The entry's fixed header and page references are the TRANSACTION_LOG
        # struct (regipy/structs.py); parsing it against the entry's own byte
        # range also validates that the references table fits inside it.
        try:
            parsed_entry = TRANSACTION_LOG.parse(log_data[offset:entry_end])
        except ConstructError:
            logger.warning(f"HvLE entry at {hex(offset)} could not be parsed. Stopping recovery.")
            stop_reason = "parse_error"
            stop_detail = f"TRANSACTION_LOG could not parse the entry at {hex(offset)}"
            stopped_at_offset = offset
            break

        sequence_number = parsed_entry.sequence_number
        hive_bin_size = parsed_entry.hive_bin_size

        # Hash-1 covers everything from the first page reference on (Size - 40 bytes);
        # Hash-2 covers the first 32 bytes of the entry (including the stored Hash-1).
        # An entry that fails either check is corrupt (or was truncated by a crash) and
        # everything after it is suspect: recovery stops here.
        if (
            _marvin32(log_data[offset + HVLE_BLOCK_HEADER_SIZE : entry_end]) != parsed_entry.hash_1
            or _marvin32(log_data[offset : offset + 32]) != parsed_entry.hash_2
        ):
            logger.warning(
                f"HvLE entry with sequence number {sequence_number} at {hex(offset)} failed hash verification. "
                "Stopping recovery; only the preceding entries are applied."
            )
            stop_reason = "hash_mismatch"
            stop_detail = f"entry sequence {sequence_number} at {hex(offset)} failed Marvin32 verification"
            stopped_at_offset = offset
            rejected_sequence = sequence_number
            break

        # Hive bins data size that is not a multiple of 4096 bytes marks the
        # entry as invalid; recovery stops and only preceding entries apply.
        if hive_bin_size % 4096 != 0:
            logger.warning(
                f"HvLE entry with sequence number {sequence_number} at {hex(offset)} declares a hive bins data "
                f"size of {hex(hive_bin_size)} that is not a multiple of 4096 bytes. Stopping recovery; "
                "only the preceding entries are applied."
            )
            stop_reason = "invalid_bin_size_alignment"
            stop_detail = (
                f"entry sequence {sequence_number} declares hive_bin_size {hex(hive_bin_size)} that is not a multiple of 4096"
            )
            stopped_at_offset = offset
            rejected_sequence = sequence_number
            break

        references = [(reference.offset, reference.size) for reference in parsed_entry.dirty_pages_references]
        page_start = offset + HVLE_BLOCK_HEADER_SIZE + 8 * len(references)

        # Validate the page data bounds before trusting the references: a
        # hash-valid entry could otherwise declare more page data than it holds.
        if page_start + sum(page_size for _, page_size in references) > entry_end:
            logger.warning(
                f"HvLE entry with sequence number {sequence_number} at {hex(offset)} declares more page "
                "data than the entry holds. Stopping recovery."
            )
            stop_reason = "page_data_out_of_bounds"
            stop_detail = f"entry sequence {sequence_number} declares page data beyond the entry bounds"
            stopped_at_offset = offset
            rejected_sequence = sequence_number
            break

        pages = []
        position = page_start
        for page_offset, page_size in references:
            pages.append((page_offset, log_data[position : position + page_size]))
            position += page_size

        logger.info(f"HvLE entry at {hex(offset)}: seq {sequence_number}, {len(references)} dirty pages")
        scanned.append(
            HvLEScannedEntry(
                sequence_number=sequence_number,
                hive_bin_size=hive_bin_size,
                offset=offset,
                pages=pages,
            )
        )
        offset = entry_end

    return HvLEScanResult(
        path=log_path,
        log_size=len(log_data),
        entries=scanned,
        stop_reason=stop_reason,
        stop_detail=stop_detail,
        stopped_at_offset=stopped_at_offset,
        rejected_sequence=rejected_sequence,
    )


def _scan_hvle_entries(log_path):
    """Backward-compatible wrapper returning ``(sequence, bin_size, pages)`` tuples."""
    scan_result = scan_hvle_entries_detailed(log_path)
    return [(entry.sequence_number, entry.hive_bin_size, entry.pages) for entry in scan_result.entries]


@dataclass
class ApplyOutcome:
    """Detailed result of applying an ordered entry list to a hive buffer."""

    pages_applied: int = 0
    page_bytes_applied: int = 0
    first_sequence: Optional[int] = None
    last_sequence: Optional[int] = None
    last_bin_size: Optional[int] = None
    applied_entries: list[dict[str, Any]] = field(default_factory=list)
    stop_reason: str = "completed"
    stop_detail: Optional[str] = None
    expected_sequence: Optional[int] = None
    actual_sequence: Optional[int] = None


def _apply_entries_to_buffer_detailed(entries, restored_hive_buffer, hive_file_size, hive_secondary_sequence_num):
    """Apply ordered HvLE entries and return an :class:`ApplyOutcome`.

    This is the instrumented core of :func:`_apply_entries_to_buffer`; the
    entry tuples are ``(log_index, sequence_number, hive_bin_size, pages,
    log_file_size)`` so per-log scope can be attributed.
    """
    outcome = ApplyOutcome()
    expected_sequence: Optional[int] = None

    for log_index, sequence_number, hive_bin_size, pages, log_file_size in entries:
        if expected_sequence is not None and sequence_number != expected_sequence:
            logger.warning(
                f"Log entry with sequence number {sequence_number} does not continue the recovered sequence "
                f"(expected {expected_sequence}). Stopping recovery; only the preceding entries are applied."
            )
            outcome.stop_reason = "sequence_discontinuity"
            outcome.stop_detail = f"entry sequence {sequence_number} does not follow expected {expected_sequence}"
            outcome.expected_sequence = expected_sequence
            outcome.actual_sequence = sequence_number
            break

        if outcome.last_sequence is None and sequence_number != hive_secondary_sequence_num:
            if sequence_number > hive_secondary_sequence_num:
                logger.warning(
                    f"The first applied log entry has sequence number {sequence_number} but the hive's secondary "
                    f"sequence number is {hive_secondary_sequence_num}; log entries {hive_secondary_sequence_num}-"
                    f"{sequence_number - 1} are missing from the log."
                )
            else:
                logger.warning(
                    f"The first applied log entry has sequence number {sequence_number}, which is below the hive's "
                    f"secondary sequence number {hive_secondary_sequence_num}; the log is stale relative to the hive."
                )

        entry_page_count = 0
        entry_page_bytes = 0
        for page_offset, page_data in pages:
            target_offset = REGF_HEADER_SIZE + page_offset

            # Dirty page offsets come from the log (u32) and may be corrupt.
            # Without this check a crafted log would make restored_hive_buffer balloon
            # up to 4 GiB (and be written to disk as such). The hive may grow to the
            # bin size the entry declares, bounded as documented above.
            if target_offset + len(page_data) > restored_hive_buffer.getbuffer().nbytes:
                if (
                    hive_bin_size % 4096 == 0
                    and target_offset + len(page_data) <= hive_bin_size
                    and hive_bin_size <= MAX_HIVE_SIZE
                    and hive_bin_size <= restored_hive_buffer.getbuffer().nbytes + log_file_size
                ):
                    logger.info(f"Hive grows from {hex(hive_file_size)} to {hex(hive_bin_size)} bytes")
                    restored_hive_buffer.write(b"\x00" * (hive_bin_size - restored_hive_buffer.getbuffer().nbytes))
                if target_offset + len(page_data) > restored_hive_buffer.getbuffer().nbytes:
                    raise RegistryRecoveryException(
                        f"Dirty page entry at offset {hex(page_offset)} points outside "
                        f"of the hive (size {hex(restored_hive_buffer.getbuffer().nbytes)}). The transaction log "
                        f"is corrupt or malformed, refusing to continue."
                    )

            restored_hive_buffer.seek(target_offset)
            restored_hive_buffer.write(page_data)
            logger.info(f"Restored {len(page_data)} bytes to offset {hex(target_offset)}")
            outcome.pages_applied += 1
            entry_page_count += 1
            entry_page_bytes += len(page_data)

        outcome.page_bytes_applied += entry_page_bytes
        outcome.applied_entries.append(
            {
                "log_index": log_index,
                "sequence_number": sequence_number,
                "hive_bin_size": hive_bin_size,
                "dirty_pages": entry_page_count,
                "page_bytes": entry_page_bytes,
            }
        )
        if outcome.first_sequence is None:
            outcome.first_sequence = sequence_number
        outcome.last_sequence = sequence_number
        outcome.last_bin_size = hive_bin_size
        expected_sequence = sequence_number + 1

    return outcome


def _apply_entries_to_buffer(entries, restored_hive_buffer, hive_file_size, hive_secondary_sequence_num):
    """Apply a validated, ordered list of HvLE entries (already ordered with the
    earlier sequence chain first) to the hive in *restored_hive_buffer*.

    Backward-compatible wrapper around :func:`_apply_entries_to_buffer_detailed`;
    *entries* is a list of ``(sequence_number, hive_bin_size, pages,
    log_file_size)`` tuples and the return value is
    ``(recovered_dirty_pages_count, last_applied_sequence, last_applied_bin_size)``.
    """
    normalized = [
        (-1, sequence_number, hive_bin_size, pages, log_file_size)
        for sequence_number, hive_bin_size, pages, log_file_size in entries
    ]
    outcome = _apply_entries_to_buffer_detailed(normalized, restored_hive_buffer, hive_file_size, hive_secondary_sequence_num)
    return outcome.pages_applied, outcome.last_sequence, outcome.last_bin_size


def _apply_header_state(restored_hive_buffer, last_applied_sequence, last_applied_bin_size):
    """Write the header state resulting from the applied log entries: the
    base block's primary sequence number becomes the last applied entry's
    sequence number (and the secondary one the preceding number), and the
    Hive bins data size becomes the last applied entry's declared size."""
    if last_applied_sequence is None:
        return

    # Sequence numbers are at offsets 4 & 8:
    restored_hive_buffer.seek(4)
    restored_hive_buffer.write(Int32ul.build(last_applied_sequence))
    restored_hive_buffer.write(Int32ul.build(last_applied_sequence - 1))

    # Update hbins size from hvle to original header at offset 40
    restored_hive_buffer.seek(40)
    restored_hive_buffer.write(Int32ul.build(last_applied_bin_size))


def _order_and_chain(entries_by_path, hive_secondary_sequence_num):
    """Order the parsed logs so the earlier sequence chain is applied first,
    and enforce that the second log continues exactly where the first ends
    (first entry of the next log == N + 1). Returns the ordered, flattened
    entry list; a second log that does not continue the sequence is dropped
    (recovery stops, only the first log applies)."""
    logs = [entry for entry in entries_by_path if entry]

    if not logs:
        return []

    if len(logs) == 1:
        return logs[0]

    first, second = sorted(logs, key=lambda entries: entries[0][0])
    if second[0][0] != first[-1][0] + 1:
        logger.warning(
            f"The first entry of the second log (sequence {second[0][0]}) does not continue the first log "
            f"(last sequence {first[-1][0]}). Stopping recovery after the first log."
        )
        return first
    return first + second


def _parse_dirt_block(hive_path, transaction_log, hbins_data_size):
    restored_hive_buffer = BytesIO(open(hive_path, "rb").read())
    recovered_dirty_pages_count = 0

    dirty_vector_length = hbins_data_size // 4096

    if transaction_log.read(4) != b"DIRT":
        raise RegistryRecoveryException("Expected DIRT signature!")

    log_file_base = 1024  # 512 + len(b'DIRT') + dirty_vector_length
    primary_file_base = 4096
    bitmap = transaction_log.read(dirty_vector_length)
    if len(bitmap) < dirty_vector_length:
        raise RegistryRecoveryException(
            f"Expected a dirty page vector of {dirty_vector_length} bytes (based on the hive's "
            f"hbins_data_size) but the transaction log only holds {len(bitmap)} bytes. "
            f"The transaction log is corrupt or does not match the hive, refusing to continue."
        )

    hive_file_size = restored_hive_buffer.getbuffer().nbytes

    bit_counter = 0
    bitmap_offset = 0

    # Tuples of offset in primary and offset in transaction log
    offsets = []
    while bit_counter < dirty_vector_length * 8:
        is_bit_set = ((bitmap[bit_counter // 8] >> (bit_counter % 8)) & 1) != 0
        if is_bit_set:
            # We skip the basic block for the offsets
            registry_offset = primary_file_base + (bit_counter * 512)

            # hbins_data_size comes from the hive header (u32) and may be corrupt -
            # without this check a crafted hive would make restored_hive_buffer balloon.
            if registry_offset >= hive_file_size:
                raise RegistryRecoveryException(
                    f"Dirty page at offset {hex(registry_offset)} points outside of the hive "
                    f"(size {hive_file_size}). The hive header or transaction log is corrupt, "
                    f"refusing to continue."
                )

            # And also the DIRT signature in the transaction log
            transaction_log_offset = log_file_base + (bitmap_offset * 512)

            offsets.append((registry_offset, transaction_log_offset))
            bitmap_offset += 1

        bit_counter += 1

    for registry_offset, transaction_log_offset in offsets:
        logger.debug(f"Reading 512 bytes from {transaction_log_offset} writing to {registry_offset}")

        restored_hive_buffer.seek(registry_offset)
        transaction_log.seek(transaction_log_offset)

        restored_hive_buffer.write(transaction_log.read(512))

        recovered_dirty_pages_count += 1
    return restored_hive_buffer, recovered_dirty_pages_count, recovered_dirty_pages_count * 512


def _detect_log_magic(transaction_log_path):
    with open(transaction_log_path, "rb") as transaction_log:
        transaction_log.seek(512, 0)
        return transaction_log.read(4)


def _parse_transaction_log_legacy(registry_hive, hive_path, transaction_log_path):
    """Apply a single transaction log to the hive at *hive_path* (the legacy
    per-file path, used when a DIRT-format log is involved).

    :return: ``(restored_hive_buffer, recovered_dirty_pages_count,
        recovered_page_bytes)``
    """
    log_size = os.path.getsize(transaction_log_path)
    logger.info(f"Log Size: {log_size}")

    with open(transaction_log_path, "rb") as transaction_log:
        # Skip the REGF header
        transaction_log.seek(512, 0)

        # Read the header of the transaction log vector and determine its type
        with boomerang_stream(transaction_log) as s:
            magic = s.read(4)

        if magic == DIRT_TRANSACTION_LOG_MAGIC:
            # This is an old transaction log - DIRT
            hbins_data_size = registry_hive.header.hive_bins_data_size
            (
                restored_hive_buffer,
                recovered_dirty_pages_count,
                recovered_page_bytes,
            ) = _parse_dirt_block(hive_path, transaction_log, hbins_data_size)
        else:
            if magic != HVLE_TRANSACTION_LOG_MAGIC:
                raise RegistryRecoveryException(f"The transaction log vector magic was not expected: {magic}")
            scan_result = scan_hvle_entries_detailed(transaction_log_path)
            restored_hive_buffer = BytesIO(open(hive_path, "rb").read())
            hive_file_size = restored_hive_buffer.getbuffer().nbytes
            apply_entries = [
                (-1, entry.sequence_number, entry.hive_bin_size, entry.pages, log_size) for entry in scan_result.entries
            ]
            outcome = _apply_entries_to_buffer_detailed(
                apply_entries,
                restored_hive_buffer,
                hive_file_size,
                registry_hive.header.secondary_sequence_num,
            )
            _apply_header_state(restored_hive_buffer, outcome.last_sequence, outcome.last_bin_size)
            recovered_dirty_pages_count = outcome.pages_applied
            recovered_page_bytes = outcome.page_bytes_applied
    return restored_hive_buffer, recovered_dirty_pages_count, recovered_page_bytes


def apply_transaction_logs(
    hive_path,
    primary_log_path,
    secondary_log_path=None,
    restored_hive_path=None,
    verbose=False,
):
    """Apply transaction logs, preserving the historical return value.

    :param hive_path: The path to the original hive
    :param primary_log_path: The path to the primary log path
    :param secondary_log_path: The path to the secondary log path (optional)
    :param restored_hive_path: Path to save the restored hive
    :param verbose: verbosity (logging is configured by the caller)
    :return: ``(restored_hive_path, recovered_dirty_pages_count)``
    """
    log_paths = [primary_log_path]
    if secondary_log_path:
        log_paths.append(secondary_log_path)
    report = recover_hive_with_report(
        hive_path,
        log_paths,
        restored_hive_path=restored_hive_path,
        verbose=verbose,
    )
    return report.restored_hive_path, report.pages_applied


def recover_hive_with_report(hive_path, log_paths, restored_hive_path=None, verbose=False):
    """Apply one or more transaction logs and return a :class:`RecoveryReport`.

    Recovery semantics are identical to :func:`apply_transaction_logs`
    (content-based ordering of HvLE sequence chains and the legacy DIRT
    per-file path), but every parsed log, applied entry, stop reason and
    sequence gap is recorded for replayable view receipts.

    :param hive_path: path to the original hive
    :param log_paths: ordered sequence of transaction log paths. For the
        historical two-log call pass ``[primary, secondary]``; HvLE logs are
        ordered by their sequence chain regardless of caller order.
    :param restored_hive_path: where to write the recovered hive; defaults to
        ``<hive_path>.restored`` like :func:`apply_transaction_logs`
    :param verbose: accepted for API parity
    :return: :class:`RecoveryReport`
    """
    log_paths = [str(log_path) for log_path in (log_paths or [])]

    if not restored_hive_path:
        restored_hive_path = f"{hive_path}.restored"
    restored_hive_path = str(restored_hive_path)

    registry_hive = RegistryHive(hive_path)
    header = registry_hive.header

    report = RecoveryReport(
        hive_path=str(hive_path),
        restored_hive_path=restored_hive_path,
        original_primary_sequence=header.primary_sequence_num,
        original_secondary_sequence=header.secondary_sequence_num,
        original_hbins_data_size=header.hive_bins_data_size,
    )
    report.logs = [
        LogRecoveryReport(path=log_path, size_bytes=os.path.getsize(log_path), requested_index=index)
        for index, log_path in enumerate(log_paths)
    ]

    log_magics = {log_path: _detect_log_magic(log_path) for log_path in log_paths}
    for log_report in report.logs:
        magic = log_magics[log_report.path]
        if magic == DIRT_TRANSACTION_LOG_MAGIC:
            log_report.format = "dirt"
        elif magic == HVLE_TRANSACTION_LOG_MAGIC:
            log_report.format = "hvle"
        else:
            log_report.format = "unknown"

    # Legacy path: a DIRT-format log (or a DIRT/HvLE mix) uses the historical
    # per-file semantics. For the two CLI logs the secondary file is applied
    # first onto the original hive and the primary file is applied last onto
    # that result; generalized, logs are replayed from last to first, each
    # step reading the previous step's output as its base.
    if any(magic != HVLE_TRANSACTION_LOG_MAGIC for magic in log_magics.values()):
        report.legacy = True
        target_hive = str(hive_path)
        for index in range(len(log_paths) - 1, -1, -1):
            log_path = log_paths[index]
            log_report = report.logs[index]
            restored_buffer, page_count, page_bytes = _parse_transaction_log_legacy(registry_hive, target_hive, log_path)
            with open(restored_hive_path, "wb") as output_file:
                restored_buffer.seek(0)
                output_file.write(restored_buffer.read())

            log_report.pages_applied = page_count
            log_report.page_bytes_applied = page_bytes
            log_report.entries_applied = page_count
            log_report.chain_status = "legacy_applied"
            log_report.scan_stop_reason = "dirt_vector_applied" if log_report.format == "dirt" else "hvle_legacy_applied"
            logger.info(f"Recovered {page_count} pages from transaction log {log_path}")

            report.pages_applied += page_count
            report.page_bytes_applied += page_bytes
            target_hive = restored_hive_path

        return report

    # Pure HvLE path: scan every log independently, then order the non-empty
    # logs by their sequence chain and enforce continuity across files.
    scan_results: list[HvLEScanResult] = []
    for index, log_path in enumerate(log_paths):
        log_size = os.path.getsize(log_path)
        logger.info(f"Log Size: {log_size}")
        scan_result = scan_hvle_entries_detailed(log_path)
        scan_results.append(scan_result)

        log_report = report.logs[index]
        log_report.size_bytes = log_size
        log_report.entries_scanned = len(scan_result.entries)
        log_report.scan_stop_reason = scan_result.stop_reason
        log_report.scan_stop_detail = scan_result.stop_detail
        log_report.stopped_at_offset = scan_result.stopped_at_offset
        log_report.rejected_sequence = scan_result.rejected_sequence
        if scan_result.entries:
            log_report.first_sequence = scan_result.entries[0].sequence_number
            log_report.last_sequence = scan_result.entries[-1].sequence_number
            log_report.chain_status = "ready"
        else:
            log_report.chain_status = "no_valid_entries"

    ordered_entries: list[tuple[int, HvLEScannedEntry]] = []
    non_empty_logs = [(index, scan_result) for index, scan_result in enumerate(scan_results) if scan_result.entries]

    if non_empty_logs:
        sorted_logs = sorted(non_empty_logs, key=lambda item: item[1].entries[0].sequence_number)
        anchor_index, anchor_scan = sorted_logs[0]
        for entry in anchor_scan.entries:
            ordered_entries.append((anchor_index, entry))

        previous_log_index = anchor_index
        previous_last_sequence = anchor_scan.entries[-1].sequence_number
        report.logs[anchor_index].chain_status = "applied"

        for position, (log_index, scan_result) in enumerate(sorted_logs[1:], start=1):
            first_sequence = scan_result.entries[0].sequence_number
            expected_sequence = previous_last_sequence + 1
            if first_sequence != expected_sequence:
                logger.warning(
                    f"The first entry of log {log_paths[log_index]} (sequence {first_sequence}) does not continue "
                    f"log {log_paths[previous_log_index]} (last sequence {previous_last_sequence}). "
                    "Stopping recovery after the preceding chain."
                )
                report.chain_events.append(
                    {
                        "kind": "cross_log_chain_break",
                        "dropped_log_index": log_index,
                        "dropped_log_path": log_paths[log_index],
                        "previous_log_index": previous_log_index,
                        "previous_log_path": log_paths[previous_log_index],
                        "previous_last_sequence": previous_last_sequence,
                        "next_first_sequence": first_sequence,
                        "expected_sequence": expected_sequence,
                        "missing_sequence_start": expected_sequence,
                        "missing_sequence_end": first_sequence - 1,
                    }
                )
                report.logs[log_index].chain_status = "dropped_chain_break"
                report.logs[
                    log_index
                ].chain_detail = f"first sequence {first_sequence} != expected {expected_sequence}; log not applied"
                for remaining_index, _ in sorted_logs[position + 1 :]:
                    report.logs[remaining_index].chain_status = "dropped_chain_break"
                    report.logs[remaining_index].chain_detail = "not considered after an earlier chain break"
                break

            for entry in scan_result.entries:
                ordered_entries.append((log_index, entry))
            report.logs[log_index].chain_status = "applied"
            previous_log_index = log_index
            previous_last_sequence = scan_result.entries[-1].sequence_number

    apply_entries = [
        (
            log_index,
            entry.sequence_number,
            entry.hive_bin_size,
            entry.pages,
            os.path.getsize(log_paths[log_index]),
        )
        for log_index, entry in ordered_entries
    ]

    restored_hive_buffer = BytesIO(open(hive_path, "rb").read())
    hive_file_size = restored_hive_buffer.getbuffer().nbytes
    outcome = _apply_entries_to_buffer_detailed(
        apply_entries,
        restored_hive_buffer,
        hive_file_size,
        header.secondary_sequence_num,
    )
    _apply_header_state(restored_hive_buffer, outcome.last_sequence, outcome.last_bin_size)
    logger.info(f"Recovered {outcome.pages_applied} pages from the transaction logs")

    with open(restored_hive_path, "wb") as output_file:
        restored_hive_buffer.seek(0)
        output_file.write(restored_hive_buffer.read())

    for applied in outcome.applied_entries:
        log_report = report.logs[applied["log_index"]]
        log_report.entries_applied += 1
        log_report.pages_applied += applied["dirty_pages"]
        log_report.page_bytes_applied = (log_report.page_bytes_applied or 0) + applied["page_bytes"]
        log_report.applied_entries.append(
            {
                "sequence_number": applied["sequence_number"],
                "hive_bin_size": applied["hive_bin_size"],
                "dirty_pages": applied["dirty_pages"],
                "page_bytes": applied["page_bytes"],
            }
        )

    report.pages_applied = outcome.pages_applied
    report.page_bytes_applied = outcome.page_bytes_applied
    report.first_applied_sequence = outcome.first_sequence
    report.last_applied_sequence = outcome.last_sequence
    report.final_primary_sequence = outcome.last_sequence
    report.final_secondary_sequence = outcome.last_sequence - 1 if outcome.last_sequence is not None else None
    report.final_hbins_data_size = outcome.last_bin_size
    report.apply_stop_reason = outcome.stop_reason
    report.apply_stop_detail = outcome.stop_detail
    report.apply_expected_sequence = outcome.expected_sequence
    report.apply_actual_sequence = outcome.actual_sequence

    return report
