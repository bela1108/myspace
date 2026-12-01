"""Replayable view identities for recovered registry hives.

A forensic view of a registry hive is not just the file currently on disk:
it is the combination of (1) the original hive bytes, (2) the transaction
log sources applied to it, (3) the exact sequence scope that was
successfully replayed, and (4) the gaps that could not be closed. Two
investigators who open the unrecovered original and a recovered copy must
therefore hold different, content-addressed receipts even when the two
views differ by only a handful of bytes.

The identity core deliberately excludes filesystem paths, human labels and
timestamps: those are provenance metadata recorded in the receipt document
but do not change what the view *is*, so evidence copied to another
directory or machine replays to the same ``view_id``.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from regipy import __version__ as REGIPY_VERSION
from regipy.exceptions import ViewIdentityError
from regipy.recovery import LogRecoveryReport, RecoveryReport, recover_hive_with_report
from regipy.registry import RegistryHive

RECEIPT_SCHEMA = "regipy.view_receipt/v1"
REGISTRY_INDEX_SCHEMA = "regipy.view_registry/v1"
VIEW_ID_PREFIX = "vr1"

GAP_SCAN_STOP_REASONS = frozenset(
    {
        "hash_mismatch",
        "parse_error",
        "entry_beyond_eof",
        "invalid_bin_size_alignment",
        "page_data_out_of_bounds",
    }
)


def sha256_file(path: str, chunk_size: int = 1024 * 1024) -> str:
    """Return the hex SHA-256 digest of the file at *path*."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json_bytes(payload: Any) -> bytes:
    """Serialize *payload* to deterministic UTF-8 JSON bytes."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


@dataclass
class FileFingerprint:
    """Content identity of a bound evidence file (hive or transaction log)."""

    sha256: str
    size_bytes: int
    name: str = ""
    path: str | None = None
    kind: str = "file"

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "name": self.name,
            "path": self.path,
            "kind": self.kind,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FileFingerprint:
        return cls(
            sha256=data["sha256"],
            size_bytes=int(data["size_bytes"]),
            name=data.get("name", ""),
            path=data.get("path"),
            kind=data.get("kind", "file"),
        )

    def identity_projection(self) -> dict[str, Any]:
        """Location-independent projection used by the view identity core."""
        return {"sha256": self.sha256, "size_bytes": self.size_bytes}


@dataclass
class Gap:
    """A remaining recovery gap or provenance warning bound to a view."""

    kind: str
    message: str
    severity: str = "warning"
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "message": self.message,
            "details": self.details,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Gap:
        return cls(
            kind=data["kind"],
            message=data["message"],
            severity=data.get("severity", "warning"),
            details=dict(data.get("details", {})),
        )

    def identity_projection(self) -> dict[str, Any]:
        # Paths, file names and caller-argument indexes are provenance only;
        # the identity core stays stable when the same evidence is replayed
        # from another directory or the logs are passed in another order.
        provenance_keys = {"log_name", "dropped_log_name", "previous_log_name", "log_requested_index", "dropped_log_index"}
        details = {
            key: value for key, value in self.details.items() if not key.endswith("_path") and key not in provenance_keys
        }
        return {"kind": self.kind, "severity": self.severity, "details": details}


@dataclass
class LogScope:
    """Applied scope for one transaction-log source."""

    source: FileFingerprint
    format: str = "unknown"
    requested_index: int = 0
    chain_status: str = "pending"
    chain_detail: str | None = None
    entries_scanned: int = 0
    entries_applied: int = 0
    pages_applied: int = 0
    page_bytes_applied: int | None = None
    first_sequence: int | None = None
    last_sequence: int | None = None
    scan_stop_reason: str | None = None
    scan_stop_detail: str | None = None
    stopped_at_offset: int | None = None
    rejected_sequence: int | None = None
    applied_entries: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source.to_dict(),
            "format": self.format,
            "requested_index": self.requested_index,
            "chain_status": self.chain_status,
            "chain_detail": self.chain_detail,
            "entries_scanned": self.entries_scanned,
            "entries_applied": self.entries_applied,
            "pages_applied": self.pages_applied,
            "page_bytes_applied": self.page_bytes_applied,
            "first_sequence": self.first_sequence,
            "last_sequence": self.last_sequence,
            "scan_stop_reason": self.scan_stop_reason,
            "scan_stop_detail": self.scan_stop_detail,
            "stopped_at_offset": self.stopped_at_offset,
            "rejected_sequence": self.rejected_sequence,
            "applied_entries": list(self.applied_entries),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LogScope:
        return cls(
            source=FileFingerprint.from_dict(data["source"]),
            format=data.get("format", "unknown"),
            requested_index=int(data.get("requested_index", 0)),
            chain_status=data.get("chain_status", "pending"),
            chain_detail=data.get("chain_detail"),
            entries_scanned=int(data.get("entries_scanned", 0)),
            entries_applied=int(data.get("entries_applied", 0)),
            pages_applied=int(data.get("pages_applied", 0)),
            page_bytes_applied=data.get("page_bytes_applied"),
            first_sequence=data.get("first_sequence"),
            last_sequence=data.get("last_sequence"),
            scan_stop_reason=data.get("scan_stop_reason"),
            scan_stop_detail=data.get("scan_stop_detail"),
            stopped_at_offset=data.get("stopped_at_offset"),
            rejected_sequence=data.get("rejected_sequence"),
            applied_entries=list(data.get("applied_entries", [])),
        )

    def identity_projection(self) -> dict[str, Any]:
        return {
            "source": self.source.identity_projection(),
            "format": self.format,
            "chain_status": self.chain_status,
            "entries_scanned": self.entries_scanned,
            "entries_applied": self.entries_applied,
            "pages_applied": self.pages_applied,
            "page_bytes_applied": self.page_bytes_applied,
            "first_sequence": self.first_sequence,
            "last_sequence": self.last_sequence,
            "scan_stop_reason": self.scan_stop_reason,
            "rejected_sequence": self.rejected_sequence,
            "applied_entries": [dict(entry) for entry in self.applied_entries],
        }


@dataclass
class AppliedScope:
    """Aggregate successfully-applied scope across all log sources."""

    pages_applied: int = 0
    page_bytes_applied: int = 0
    first_sequence: int | None = None
    last_sequence: int | None = None
    final_primary_sequence: int | None = None
    final_secondary_sequence: int | None = None
    final_hbins_data_size: int | None = None
    logs: list[LogScope] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pages_applied": self.pages_applied,
            "page_bytes_applied": self.page_bytes_applied,
            "first_sequence": self.first_sequence,
            "last_sequence": self.last_sequence,
            "final_primary_sequence": self.final_primary_sequence,
            "final_secondary_sequence": self.final_secondary_sequence,
            "final_hbins_data_size": self.final_hbins_data_size,
            "logs": [log.to_dict() for log in self.logs],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AppliedScope:
        return cls(
            pages_applied=int(data.get("pages_applied", 0)),
            page_bytes_applied=int(data.get("page_bytes_applied", 0)),
            first_sequence=data.get("first_sequence"),
            last_sequence=data.get("last_sequence"),
            final_primary_sequence=data.get("final_primary_sequence"),
            final_secondary_sequence=data.get("final_secondary_sequence"),
            final_hbins_data_size=data.get("final_hbins_data_size"),
            logs=[LogScope.from_dict(item) for item in data.get("logs", [])],
        )

    def identity_projection(self) -> dict[str, Any]:
        ordered_logs = sorted(
            self.logs,
            key=lambda log: (
                log.first_sequence is None,
                log.first_sequence if log.first_sequence is not None else 0,
                log.source.sha256,
            ),
        )
        return {
            "pages_applied": self.pages_applied,
            "page_bytes_applied": self.page_bytes_applied,
            "first_sequence": self.first_sequence,
            "last_sequence": self.last_sequence,
            "final_primary_sequence": self.final_primary_sequence,
            "final_secondary_sequence": self.final_secondary_sequence,
            "final_hbins_data_size": self.final_hbins_data_size,
            "logs": [log.identity_projection() for log in ordered_logs],
        }


@dataclass
class ResultView:
    """The produced (or untouched) view file and its readable header state."""

    sha256: str
    size_bytes: int
    path: str | None = None
    readable: bool = True
    primary_sequence: int | None = None
    secondary_sequence: int | None = None
    hbins_data_size: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "path": self.path,
            "readable": self.readable,
            "primary_sequence": self.primary_sequence,
            "secondary_sequence": self.secondary_sequence,
            "hbins_data_size": self.hbins_data_size,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ResultView:
        return cls(
            sha256=data["sha256"],
            size_bytes=int(data["size_bytes"]),
            path=data.get("path"),
            readable=bool(data.get("readable", True)),
            primary_sequence=data.get("primary_sequence"),
            secondary_sequence=data.get("secondary_sequence"),
            hbins_data_size=data.get("hbins_data_size"),
        )

    def identity_projection(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "readable": self.readable,
            "primary_sequence": self.primary_sequence,
            "secondary_sequence": self.secondary_sequence,
            "hbins_data_size": self.hbins_data_size,
        }


@dataclass
class ViewReceipt:
    """A replayable identity receipt for one registry view.

    The ``view_id`` is ``vr1:<sha256>`` over :meth:`identity_core`; a
    receipt constructed with an empty ``view_id`` is sealed automatically.
    """

    original: FileFingerprint
    result: ResultView
    applied_scope: AppliedScope = field(default_factory=AppliedScope)
    gaps: list[Gap] = field(default_factory=list)
    log_sources: list[FileFingerprint] = field(default_factory=list)
    original_header: dict[str, Any] = field(default_factory=dict)
    combination: dict[str, Any] = field(default_factory=dict)
    schema: str = RECEIPT_SCHEMA
    view_id: str = ""
    view_name: str | None = None
    description: str | None = None
    tool: str = "regipy"
    tool_version: str = REGIPY_VERSION

    def __post_init__(self) -> None:
        if not self.view_id and self.original is not None and self.result is not None:
            self.view_id = self.compute_view_id()

    def identity_core(self) -> dict[str, Any]:
        """Location-independent binding core hashed into ``view_id``."""
        return {
            "schema": self.schema,
            "original": self.original.identity_projection(),
            "original_header": dict(self.original_header),
            "combination": dict(self.combination),
            "log_sources": sorted(
                (source.identity_projection() for source in self.log_sources),
                key=lambda item: item["sha256"],
            ),
            "applied_scope": self.applied_scope.identity_projection(),
            "gaps": sorted(
                (gap.identity_projection() for gap in self.gaps),
                key=lambda item: canonical_json_bytes(item).decode("utf-8"),
            ),
            "result": self.result.identity_projection(),
        }

    def compute_view_id(self) -> str:
        digest = hashlib.sha256(canonical_json_bytes(self.identity_core())).hexdigest()
        return f"{VIEW_ID_PREFIX}:{digest}"

    def seal(self) -> ViewReceipt:
        self.view_id = self.compute_view_id()
        return self

    def verify_view_id(self) -> bool:
        return self.view_id == self.compute_view_id()

    @property
    def has_remaining_gaps(self) -> bool:
        return any(gap.severity in ("warning", "error") for gap in self.gaps)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "view_id": self.view_id,
            "view_name": self.view_name,
            "description": self.description,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "original": self.original.to_dict(),
            "original_header": dict(self.original_header),
            "log_sources": [source.to_dict() for source in self.log_sources],
            "combination": dict(self.combination),
            "applied_scope": self.applied_scope.to_dict(),
            "gaps": [gap.to_dict() for gap in self.gaps],
            "result": self.result.to_dict(),
        }

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True, ensure_ascii=False)

    def save(self, receipt_path: str) -> str:
        parent = os.path.dirname(os.path.abspath(receipt_path))
        os.makedirs(parent, exist_ok=True)
        with open(receipt_path, "w", encoding="utf-8") as handle:
            handle.write(self.to_json())
            handle.write("\n")
        return receipt_path

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ViewReceipt:
        return cls(
            original=FileFingerprint.from_dict(data["original"]),
            result=ResultView.from_dict(data["result"]),
            applied_scope=AppliedScope.from_dict(data.get("applied_scope", {})),
            gaps=[Gap.from_dict(item) for item in data.get("gaps", [])],
            log_sources=[FileFingerprint.from_dict(item) for item in data.get("log_sources", [])],
            original_header=dict(data.get("original_header", {})),
            combination=dict(data.get("combination", {})),
            schema=data.get("schema", RECEIPT_SCHEMA),
            view_id=data.get("view_id", ""),
            view_name=data.get("view_name"),
            description=data.get("description"),
            tool=data.get("tool", "regipy"),
            tool_version=data.get("tool_version", REGIPY_VERSION),
        )

    @classmethod
    def load(cls, receipt_path: str) -> ViewReceipt:
        with open(receipt_path, encoding="utf-8") as handle:
            data = json.load(handle)
        return cls.from_dict(data)


def fingerprint_file(path: str, kind: str = "file") -> FileFingerprint:
    """Hash and stat *path* into a :class:`FileFingerprint`."""
    path = str(path)
    return FileFingerprint(
        sha256=sha256_file(path),
        size_bytes=os.path.getsize(path),
        name=os.path.basename(path.rstrip(os.sep)),
        path=path,
        kind=kind,
    )


def read_hive_header(path: str) -> dict[str, int]:
    """Read the REGF header sequence/bin-size fields of the hive at *path*."""
    hive = RegistryHive(path)
    return {
        "primary_sequence_num": int(hive.header.primary_sequence_num),
        "secondary_sequence_num": int(hive.header.secondary_sequence_num),
        "hive_bins_data_size": int(hive.header.hive_bins_data_size),
    }


def _safe_read_hive_header(path: str) -> dict[str, int] | None:
    try:
        return read_hive_header(path)
    except Exception:  # noqa: BLE001 - a receipt records unreadable results
        return None


def _combination_descriptor(log_fingerprints: Sequence[FileFingerprint], report: RecoveryReport) -> dict[str, Any]:
    hashes = sorted(source.sha256 for source in log_fingerprints)
    digest = hashlib.sha256(canonical_json_bytes({"log_sha256": hashes})).hexdigest()[:16]
    formats = [log.format for log in report.logs]
    if not formats:
        combination_type = "original"
    elif all(fmt == "hvle" for fmt in formats):
        combination_type = "hvle_chain"
    else:
        combination_type = "mixed_log_formats"
    return {
        "type": combination_type,
        "log_count": len(log_fingerprints),
        "combination_id": f"combo:{digest}",
        "log_sha256": hashes,
    }


def _derive_gaps(report: RecoveryReport) -> list[Gap]:
    """Translate the structured recovery report into bound :class:`Gap` records."""
    gaps: list[Gap] = []

    for log_report in report.logs:
        reason = log_report.scan_stop_reason
        if reason in GAP_SCAN_STOP_REASONS:
            gaps.append(
                Gap(
                    kind="log_scan_stopped",
                    severity="warning",
                    message=(
                        f"Transaction log {os.path.basename(log_report.path)} stopped scanning at "
                        f"{reason}; only preceding entries can be trusted."
                    ),
                    details={
                        "log_name": os.path.basename(log_report.path),
                        "log_requested_index": log_report.requested_index,
                        "stop_reason": reason,
                        "stop_detail": log_report.scan_stop_detail,
                        "stopped_at_offset": log_report.stopped_at_offset,
                        "rejected_sequence": log_report.rejected_sequence,
                        "entries_scanned": log_report.entries_scanned,
                    },
                )
            )

    for event in report.chain_events:
        if event.get("kind") != "cross_log_chain_break":
            continue
        gaps.append(
            Gap(
                kind="log_chain_break",
                severity="warning",
                message=(
                    "A supplied log does not continue the applied sequence chain "
                    f"(expected sequence {event.get('expected_sequence')}, found "
                    f"{event.get('next_first_sequence')}); that log and later logs were not applied."
                ),
                details={
                    "dropped_log_name": os.path.basename(str(event.get("dropped_log_path", ""))),
                    "dropped_log_index": event.get("dropped_log_index"),
                    "previous_log_name": os.path.basename(str(event.get("previous_log_path", ""))),
                    "previous_last_sequence": event.get("previous_last_sequence"),
                    "next_first_sequence": event.get("next_first_sequence"),
                    "expected_sequence": event.get("expected_sequence"),
                    "missing_sequence_start": event.get("missing_sequence_start"),
                    "missing_sequence_end": event.get("missing_sequence_end"),
                },
            )
        )

    if report.apply_stop_reason == "sequence_discontinuity":
        gaps.append(
            Gap(
                kind="applied_chain_gap",
                severity="warning",
                message=report.apply_stop_detail or "Application stopped at a sequence discontinuity.",
                details={
                    "expected_sequence": report.apply_expected_sequence,
                    "actual_sequence": report.apply_actual_sequence,
                    "last_applied_sequence": report.last_applied_sequence,
                },
            )
        )

    hive_secondary = report.original_secondary_sequence
    first_applied = report.first_applied_sequence
    if first_applied is not None and hive_secondary is not None:
        if first_applied > hive_secondary:
            gaps.append(
                Gap(
                    kind="hive_log_sequence_gap",
                    severity="warning",
                    message=(
                        f"The first applied entry sequence {first_applied} is ahead of the original hive "
                        f"secondary sequence {hive_secondary}; sequences {hive_secondary}..{first_applied - 1} "
                        "are not represented by the supplied logs."
                    ),
                    details={
                        "hive_secondary_sequence": hive_secondary,
                        "first_applied_sequence": first_applied,
                        "missing_sequence_start": hive_secondary,
                        "missing_sequence_end": first_applied - 1,
                    },
                )
            )
        elif first_applied < hive_secondary:
            gaps.append(
                Gap(
                    kind="applied_log_stale",
                    severity="warning",
                    message=(
                        f"The first applied entry sequence {first_applied} is below the original hive secondary "
                        f"sequence {hive_secondary}; the supplied logs are stale relative to the hive."
                    ),
                    details={
                        "hive_secondary_sequence": hive_secondary,
                        "first_applied_sequence": first_applied,
                    },
                )
            )

    return gaps


def _original_view_gaps(header: Mapping[str, int]) -> list[Gap]:
    gaps = [
        Gap(
            kind="no_logs_applied",
            severity="info",
            message="This receipt identifies the unrecovered original hive; no transaction logs were applied.",
            details={"log_count": 0},
        )
    ]
    primary = header.get("primary_sequence_num")
    secondary = header.get("secondary_sequence_num")
    if primary is not None and secondary is not None and primary != secondary:
        gaps.append(
            Gap(
                kind="unrecovered_dirty_hive",
                severity="warning",
                message=(
                    f"The original hive header sequence numbers differ (primary {primary}, secondary {secondary}); "
                    "the hive appears dirty and transaction-log recovery has not been applied to this view."
                ),
                details={"primary_sequence": primary, "secondary_sequence": secondary},
            )
        )
    return gaps


def _log_scope_from_report(log_report: LogRecoveryReport, source: FileFingerprint) -> LogScope:
    return LogScope(
        source=source,
        format=log_report.format,
        requested_index=log_report.requested_index,
        chain_status=log_report.chain_status,
        chain_detail=log_report.chain_detail,
        entries_scanned=log_report.entries_scanned,
        entries_applied=log_report.entries_applied,
        pages_applied=log_report.pages_applied,
        page_bytes_applied=log_report.page_bytes_applied,
        first_sequence=log_report.first_sequence,
        last_sequence=log_report.last_sequence,
        scan_stop_reason=log_report.scan_stop_reason,
        scan_stop_detail=log_report.scan_stop_detail,
        stopped_at_offset=log_report.stopped_at_offset,
        rejected_sequence=log_report.rejected_sequence,
        applied_entries=[dict(entry) for entry in log_report.applied_entries],
    )


def _temporary_view_path() -> str:
    descriptor, path = tempfile.mkstemp(prefix="regipy-view-", suffix=".dat")
    os.close(descriptor)
    return path


def build_view_receipt(
    hive_path: str,
    log_paths: Sequence[str] | None = None,
    *,
    logs: Sequence[str] | None = None,
    view_name: str | None = None,
    description: str | None = None,
    restored_hive_path: str | None = None,
    receipt_path: str | None = None,
    verify_readable: bool = True,
) -> ViewReceipt:
    """Build a replayable :class:`ViewReceipt` for *hive_path* and *log_paths*.

    With no logs the receipt identifies the untouched original view. With
    one or more logs the regipy recovery pipeline runs (HvLE chains are
    ordered by sequence content; DIRT logs use the legacy semantics) and the
    produced view is hashed together with the applied scope and remaining
    gaps. The same inputs always yield the same ``view_id``; paths and labels
    are provenance metadata excluded from the content identity core.
    """
    resolved_logs = list(log_paths) if log_paths is not None else (list(logs) if logs is not None else [])
    hive_fingerprint = fingerprint_file(hive_path, kind="hive")
    header = read_hive_header(hive_path)

    if not resolved_logs:
        receipt = ViewReceipt(
            original=hive_fingerprint,
            result=ResultView(
                sha256=hive_fingerprint.sha256,
                size_bytes=hive_fingerprint.size_bytes,
                path=hive_fingerprint.path,
                readable=True,
                primary_sequence=header["primary_sequence_num"],
                secondary_sequence=header["secondary_sequence_num"],
                hbins_data_size=header["hive_bins_data_size"],
            ),
            applied_scope=AppliedScope(),
            gaps=_original_view_gaps(header),
            log_sources=[],
            original_header=header,
            combination={
                "type": "original",
                "log_count": 0,
                "combination_id": "combo:original",
                "log_sha256": [],
            },
            view_name=view_name or f"{hive_fingerprint.name} (original view)",
            description=description or "Unrecovered original hive; no transaction logs applied.",
        )
        receipt.seal()
        if receipt_path:
            receipt.save(receipt_path)
        return receipt

    output_path = restored_hive_path or _temporary_view_path()
    report = recover_hive_with_report(hive_path, resolved_logs, restored_hive_path=output_path)

    result_fingerprint = fingerprint_file(output_path, kind="recovered_hive")
    result_header = _safe_read_hive_header(output_path) if verify_readable else None
    readable = result_header is not None

    log_fingerprints = [fingerprint_file(log_path, kind="transaction_log") for log_path in resolved_logs]
    log_scopes = [
        _log_scope_from_report(log_report, source_fingerprint)
        for log_report, source_fingerprint in zip(report.logs, log_fingerprints)
    ]

    scope = AppliedScope(
        pages_applied=report.pages_applied,
        page_bytes_applied=report.page_bytes_applied,
        first_sequence=report.first_applied_sequence,
        last_sequence=report.last_applied_sequence,
        final_primary_sequence=report.final_primary_sequence,
        final_secondary_sequence=report.final_secondary_sequence,
        final_hbins_data_size=report.final_hbins_data_size,
        logs=log_scopes,
    )

    gaps = _derive_gaps(report)
    if verify_readable and not readable:
        gaps.append(
            Gap(
                kind="result_unreadable",
                severity="error",
                message="The recovered view could not be opened by RegistryHive.",
                details={"result_path": output_path},
            )
        )

    receipt = ViewReceipt(
        original=hive_fingerprint,
        result=ResultView(
            sha256=result_fingerprint.sha256,
            size_bytes=result_fingerprint.size_bytes,
            path=output_path,
            readable=readable,
            primary_sequence=result_header["primary_sequence_num"]
            if result_header is not None
            else report.final_primary_sequence,
            secondary_sequence=result_header["secondary_sequence_num"]
            if result_header is not None
            else report.final_secondary_sequence,
            hbins_data_size=result_header["hive_bins_data_size"] if result_header is not None else report.final_hbins_data_size,
        ),
        applied_scope=scope,
        gaps=gaps,
        log_sources=log_fingerprints,
        original_header=header,
        combination=_combination_descriptor(log_fingerprints, report),
        view_name=view_name,
        description=description,
    )
    receipt.seal()
    if receipt_path:
        receipt.save(receipt_path)
    return receipt


@dataclass
class ReplayOutcome:
    """Result of replaying a receipt against (possibly relocated) sources."""

    matched: bool
    expected_view_id: str
    replayed_view_id: str | None
    source_hashes_match: bool
    result_hash_match: bool
    receipt: ViewReceipt
    replayed_receipt: ViewReceipt | None
    restored_hive_path: str
    mismatches: list[str] = field(default_factory=list)
    replay_error: str | None = None


def replay_view_receipt(
    receipt: ViewReceipt,
    hive_path: str | None = None,
    log_paths: Sequence[str] | None = None,
    *,
    restored_hive_path: str | None = None,
    verify_readable: bool = True,
) -> ReplayOutcome:
    """Re-run the recovery described by *receipt* and compare identities.

    Source file hashes are checked against the fingerprints bound in the
    receipt before recovery. The fresh receipt's ``view_id`` and result hash
    must match the sealed receipt for the replay to be considered faithful.
    """
    resolved_hive = hive_path or receipt.original.path
    if not resolved_hive or not os.path.exists(resolved_hive):
        raise ViewIdentityError(f"Original hive for receipt {receipt.view_id} is not available: {resolved_hive!r}")

    mismatches: list[str] = []
    original_fingerprint = fingerprint_file(resolved_hive, kind="hive")
    source_hashes_match = original_fingerprint.sha256 == receipt.original.sha256
    if not source_hashes_match:
        mismatches.append(
            f"original hive sha256 mismatch: receipt binds {receipt.original.sha256}, source is {original_fingerprint.sha256}"
        )

    if log_paths is None:
        log_paths = [source.path for source in receipt.log_sources if source.path]
    resolved_logs = list(log_paths or [])

    expected_log_hashes = {source.sha256 for source in receipt.log_sources}
    actual_log_hashes = set()
    for log_path in resolved_logs:
        log_fingerprint = fingerprint_file(log_path, kind="transaction_log")
        actual_log_hashes.add(log_fingerprint.sha256)
        if log_fingerprint.sha256 not in expected_log_hashes:
            mismatches.append(f"log source {log_path} ({log_fingerprint.sha256}) is not bound by the receipt")

    if actual_log_hashes != expected_log_hashes:
        missing = sorted(expected_log_hashes - actual_log_hashes)
        extra = sorted(actual_log_hashes - expected_log_hashes)
        if missing:
            mismatches.append(f"missing log sources bound by receipt: {missing}")
        if extra:
            mismatches.append(f"unexpected log sources supplied: {extra}")
        source_hashes_match = False

    output_path = restored_hive_path or _temporary_view_path()
    try:
        replayed = build_view_receipt(
            resolved_hive,
            resolved_logs,
            view_name=receipt.view_name,
            restored_hive_path=output_path,
            verify_readable=verify_readable,
        )
    except Exception as exc:  # noqa: BLE001 - a substituted source may be incompatible
        error = f"{type(exc).__name__}: {exc}"
        mismatches.append(f"replay recovery failed: {error}")
        return ReplayOutcome(
            matched=False,
            expected_view_id=receipt.view_id,
            replayed_view_id=None,
            source_hashes_match=source_hashes_match,
            result_hash_match=False,
            receipt=receipt,
            replayed_receipt=None,
            restored_hive_path=output_path,
            mismatches=mismatches,
            replay_error=error,
        )

    view_id_match = replayed.view_id == receipt.view_id
    result_hash_match = replayed.result.sha256 == receipt.result.sha256
    if not view_id_match:
        mismatches.append(f"view_id mismatch: receipt {receipt.view_id} vs replay {replayed.view_id}")
    if not result_hash_match:
        mismatches.append("replayed view bytes hash does not match the receipt result hash")

    return ReplayOutcome(
        matched=source_hashes_match and view_id_match and result_hash_match,
        expected_view_id=receipt.view_id,
        replayed_view_id=replayed.view_id,
        source_hashes_match=source_hashes_match,
        result_hash_match=result_hash_match,
        receipt=receipt,
        replayed_receipt=replayed,
        restored_hive_path=output_path,
        mismatches=mismatches,
    )


def verify_receipt_file(receipt_path: str) -> bool:
    """Load a receipt JSON file and verify its sealed ``view_id``."""
    receipt = ViewReceipt.load(receipt_path)
    return receipt.verify_view_id()


class ViewRegistry:
    """A coexisting collection of named view receipts.

    Multiple log combinations for the same original hive are held as distinct
    receipts keyed by their content ``view_id``; optional names act as aliases
    (for example ``original``, ``log1``, ``log1+log2``).
    """

    def __init__(self) -> None:
        self._receipts: dict[str, ViewReceipt] = {}
        self._names: dict[str, str] = {}

    def add(
        self,
        receipt: ViewReceipt,
        name: str | None = None,
        *,
        overwrite: bool = False,
    ) -> ViewReceipt:
        receipt.seal()
        view_id = receipt.view_id
        alias = name or receipt.view_name
        if alias:
            current = self._names.get(alias)
            if current is not None and current != view_id and not overwrite:
                raise ViewIdentityError(f"View name {alias!r} is already bound to {current}; use overwrite=True to rebind.")
        if view_id in self._receipts and not overwrite:
            if alias:
                self._names[alias] = view_id
            return self._receipts[view_id]
        self._receipts[view_id] = receipt
        if alias:
            self._names[alias] = view_id
        return receipt

    def get(self, view_id: str) -> ViewReceipt:
        return self._receipts[view_id]

    def by_name(self, name: str) -> ViewReceipt:
        return self._receipts[self._names[name]]

    def has_name(self, name: str) -> bool:
        return name in self._names

    def names(self) -> list[str]:
        return sorted(self._names)

    def view_ids(self) -> list[str]:
        return sorted(self._receipts)

    def receipts(self) -> list[ViewReceipt]:
        return [self._receipts[view_id] for view_id in sorted(self._receipts)]

    def __len__(self) -> int:
        return len(self._receipts)

    def __contains__(self, view_id: object) -> bool:
        return view_id in self._receipts

    def name_for(self, view_id: str) -> str | None:
        for name, bound_id in self._names.items():
            if bound_id == view_id:
                return name
        receipt = self._receipts.get(view_id)
        return receipt.view_name if receipt is not None else None

    def save(self, directory: str) -> list[str]:
        """Write receipts as ``receipts/<view_id>.json`` plus ``index.json``."""
        os.makedirs(directory, exist_ok=True)
        receipts_dir = os.path.join(directory, "receipts")
        os.makedirs(receipts_dir, exist_ok=True)

        written_paths: list[str] = []
        index_views: list[dict[str, Any]] = []
        for receipt in self.receipts():
            file_name = f"{receipt.view_id.replace(':', '_')}.json"
            receipt_path = os.path.join(receipts_dir, file_name)
            receipt.save(receipt_path)
            written_paths.append(receipt_path)
            index_views.append(
                {
                    "name": self.name_for(receipt.view_id),
                    "view_id": receipt.view_id,
                    "receipt": os.path.join("receipts", file_name),
                }
            )

        index_payload = {"schema": REGISTRY_INDEX_SCHEMA, "views": index_views}
        index_path = os.path.join(directory, "index.json")
        with open(index_path, "w", encoding="utf-8") as handle:
            json.dump(index_payload, handle, indent=2, sort_keys=True, ensure_ascii=False)
            handle.write("\n")
        return written_paths

    @classmethod
    def load(cls, directory: str) -> ViewRegistry:
        """Load a registry previously written by :meth:`save`."""
        registry = cls()
        index_path = os.path.join(directory, "index.json")
        if os.path.exists(index_path):
            with open(index_path, encoding="utf-8") as handle:
                index_payload = json.load(handle)
            for item in index_payload.get("views", []):
                receipt_path = os.path.join(directory, item["receipt"])
                registry.add(ViewReceipt.load(receipt_path), name=item.get("name"))
            return registry

        for file_name in sorted(os.listdir(directory)):
            if file_name.endswith(".json") and file_name != "index.json":
                registry.add(ViewReceipt.load(os.path.join(directory, file_name)))
        return registry


def build_view_set(
    hive_path: str,
    combinations: Mapping[str, Sequence[str]],
    *,
    registry: ViewRegistry | None = None,
    output_dir: str | None = None,
    registry_dir: str | None = None,
    verify_readable: bool = True,
) -> ViewRegistry:
    """Build one receipt per named log combination and collect them.

    *combinations* maps a view name to its log paths; an empty sequence
    denotes the original-only view. When *output_dir* is given each recovered
    view is written there as ``<name>.restored.dat``; otherwise temporary
    output files are used.
    """
    registry = registry or ViewRegistry()
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    for name, log_paths in combinations.items():
        safe_name = "".join(char if char.isalnum() or char in ("-", "_", ".") else "_" for char in name)
        restored_path = os.path.join(output_dir, f"{safe_name}.restored.dat") if output_dir else None
        receipt = build_view_receipt(
            hive_path,
            list(log_paths),
            view_name=name,
            restored_hive_path=restored_path,
            verify_readable=verify_readable,
        )
        registry.add(receipt, name=name)

    if registry_dir:
        registry.save(registry_dir)
    return registry


# Vocabulary aliases: the feature is described as a "view identity" with a
# "receipt" and a coexisting "store" of combinations. The canonical names
# above are the primary API; these aliases keep the wording discoverable.
ViewIdentity = ViewReceipt
ViewReceiptStore = ViewRegistry


def load_view_receipt(receipt_path: str) -> ViewReceipt:
    """Load a sealed :class:`ViewReceipt` from a JSON receipt file."""
    return ViewReceipt.load(receipt_path)


create_view_receipt = build_view_receipt
issue_view_receipt = build_view_receipt
build_receipt = build_view_receipt
replay_receipt = replay_view_receipt
load_receipt = load_view_receipt
