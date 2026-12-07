# Copyright 2026, TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline observation-extension approval entry coordinated with TUF.

Isolated nodes may stop receiving new metadata for months.  An approval group
can extend the installation observation window for one specifically approved
firmware digest while every other package keeps its existing judgment.  This
module implements the offline approval entry used in that situation.

The entry never replaces TUF verification.  Every evaluation first runs the
library's complete top-level verification flow with
:class:`tuf.ngclient._internal.trusted_metadata_set.TrustedMetadataSet`
(root anchor, timestamp, snapshot and targets signatures, versions, rollback
and expiry checks).  Target content hashes are then checked against the
verified ``targets`` metadata.  Only after that does the extension-record
layer decide a disposition.

An extension record binds four values and a disposition is only granted when
all of them match the evidence being read:

* the exact target digest (never the version string or file name),
* the evaluating node identifier,
* the observation deadline (a timezone-aware instant), and
* the acceptable trust snapshot (root/snapshot/targets versions and, when
  provided, the digest of the verified snapshot metadata bytes).

Current evidence (a live image directory and the current clock) and historical
reads (a frozen evidence bundle replayed at an explicit ``as_of`` time) use
separate entry points and input types.  Historical evaluation never reads the
live image or the wall clock, so later changes cannot alter a recorded read.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any

from tuf.api import exceptions as tuf_exceptions
from tuf.ngclient._internal.trusted_metadata_set import TrustedMetadataSet
from tuf.ngclient.config import EnvelopeType

if TYPE_CHECKING:
    from tuf.api.metadata import TargetFile

__all__ = [
    "ApprovalRecordError",
    "ApprovalReport",
    "DigestRef",
    "DispositionStatus",
    "EvidenceBundleError",
    "ExtensionRecord",
    "HistoricalEvidence",
    "OfflineApprovalEntry",
    "OfflineApprovalError",
    "TargetDisposition",
    "TrustSnapshotBinding",
    "TrustView",
    "evaluate_evidence",
    "load_record_dicts",
    "main",
    "render_text_report",
    "verify_trust_view",
]

METADATA_DIRNAME = "metadata"
TARGETS_DIRNAME = "targets"
APPROVALS_DIRNAME = "approvals"
RECORDS_FILENAME = "extension-records.json"
BUNDLE_MANIFEST = "bundle.json"
DIGEST_ALGORITHM = "sha256"
RECORD_SCHEMA = "tuf-offline-observation-extension/v1"
BUNDLE_SCHEMA = "tuf-offline-approval-history/v1"

METADATA_FILENAMES = (
    "root.json",
    "timestamp.json",
    "snapshot.json",
    "targets.json",
)


class OfflineApprovalError(Exception):
    """Base class for errors raised by the offline approval entry."""


class ApprovalRecordError(OfflineApprovalError):
    """Extension records are missing required fields or are unreadable."""


class EvidenceBundleError(OfflineApprovalError):
    """A frozen historical evidence bundle is incomplete or unreadable."""


class DispositionStatus(StrEnum):
    """Independent disposition conclusion for one target digest."""

    APPROVED_EXTENDED = "approved_extended_observation"
    PENDING_RE_REVIEW = "pending_re_review"
    EXTENSION_EXPIRED = "extension_deadline_passed"
    NODE_MISMATCH = "node_binding_mismatch"
    TRUST_SNAPSHOT_MISMATCH = "trust_snapshot_binding_mismatch"
    RECORD_REJECTED = "extension_record_rejected"


@dataclass(frozen=True)
class DigestRef:
    """A content digest identified by hash algorithm and hex value."""

    algorithm: str
    value: str

    @classmethod
    def parse(cls, text: str) -> DigestRef:
        """Parse an ``algorithm:hex`` digest identifier."""
        if not isinstance(text, str) or ":" not in text:
            raise ApprovalRecordError(f"Invalid digest identifier: {text!r}")
        algorithm, value = text.split(":", 1)
        algorithm = algorithm.strip().lower()
        value = value.strip().lower()
        if not algorithm or not value:
            raise ApprovalRecordError(f"Invalid digest identifier: {text!r}")
        return cls(algorithm, value)

    @classmethod
    def of_bytes(
        cls, data: bytes, algorithm: str = DIGEST_ALGORITHM
    ) -> DigestRef:
        """Compute a digest reference for raw bytes."""
        return cls(algorithm, hashlib.new(algorithm, data).hexdigest())

    @property
    def identifier(self) -> str:
        """Canonical ``algorithm:hex`` representation."""
        return f"{self.algorithm}:{self.value}"

    def matches(self, other: DigestRef) -> bool:
        """Return whether two digest references name the same content."""
        return self.algorithm == other.algorithm and self.value == other.value

    def to_dict(self) -> dict[str, str]:
        """Serialize the digest reference to a mapping."""
        return {"algorithm": self.algorithm, "value": self.value}


@dataclass(frozen=True)
class TrustSnapshotBinding:
    """The trust snapshot an extension record accepts as its basis.

    Version bindings are always compared.  ``snapshot_digest`` additionally
    pins the exact verified snapshot metadata bytes when present.
    """

    root_version: int
    snapshot_version: int
    snapshot_digest: DigestRef | None = None
    targets_version: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TrustSnapshotBinding:
        """Build a binding from a record's ``trust_snapshot`` object."""
        try:
            root_version = int(data["root_version"])
            snapshot_version = int(data["snapshot_version"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ApprovalRecordError(
                "trust_snapshot requires integer root_version and "
                "snapshot_version"
            ) from exc
        if root_version < 1 or snapshot_version < 1:
            raise ApprovalRecordError(
                "trust_snapshot versions must be positive"
            )

        snapshot_digest_raw = data.get("snapshot_digest")
        snapshot_digest = (
            DigestRef.parse(snapshot_digest_raw)
            if isinstance(snapshot_digest_raw, str)
            else None
        )
        targets_version_raw = data.get("targets_version")
        targets_version = (
            int(targets_version_raw)
            if targets_version_raw is not None
            else None
        )
        return cls(
            root_version=root_version,
            snapshot_version=snapshot_version,
            snapshot_digest=snapshot_digest,
            targets_version=targets_version,
        )

    def matches_view(self, view: TrustView) -> list[str]:
        """Return human-readable binding violations against a verified view."""
        problems: list[str] = []
        if self.root_version != view.root_version:
            problems.append(
                f"root version record={self.root_version} "
                f"verified={view.root_version}"
            )
        if self.snapshot_version != view.snapshot_version:
            problems.append(
                f"snapshot version record={self.snapshot_version}"
                f" verified={view.snapshot_version}"
            )
        if (
            self.targets_version is not None
            and self.targets_version != view.targets_version
        ):
            problems.append(
                f"targets version record={self.targets_version}"
                f" verified={view.targets_version}"
            )
        if (
            self.snapshot_digest is not None
            and not self.snapshot_digest.matches(view.snapshot_digest)
        ):
            problems.append(
                f"snapshot digest record={self.snapshot_digest.identifier}"
                f" verified={view.snapshot_digest.identifier}"
            )
        return problems

    def to_dict(self) -> dict[str, Any]:
        """Serialize the trust snapshot binding to a mapping."""
        result: dict[str, Any] = {
            "root_version": self.root_version,
            "snapshot_version": self.snapshot_version,
        }
        if self.targets_version is not None:
            result["targets_version"] = self.targets_version
        if self.snapshot_digest is not None:
            result["snapshot_digest"] = self.snapshot_digest.identifier
        return result


def parse_datetime(value: str | datetime, field_name: str) -> datetime:
    """Parse a timezone-aware ISO-8601 instant, treating naive values as UTC."""
    if isinstance(value, datetime):
        parsed = value
    else:
        if not isinstance(value, str) or not value.strip():
            raise ApprovalRecordError(
                f"{field_name} must be an ISO-8601 datetime"
            )
        try:
            parsed = datetime.fromisoformat(value.strip())
        except ValueError as exc:
            raise ApprovalRecordError(
                f"{field_name} is not a valid ISO-8601 datetime: {value!r}"
            ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


@dataclass(frozen=True)
class ExtensionRecord:
    """A local approval-group record extending observation for one digest."""

    record_id: str
    node_id: str
    target_digest: DigestRef
    observation_deadline: datetime
    trust_snapshot: TrustSnapshotBinding
    decision: str = "approved"
    target_path: str | None = None
    firmware_version: str | None = None
    approver_group: str | None = None
    issued_at: datetime | None = None
    rationale: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExtensionRecord:
        """Parse one extension record from its JSON-compatible mapping."""
        if not isinstance(data, Mapping):
            raise ApprovalRecordError("Extension record must be a JSON object")

        record_id = data.get("record_id")
        node_id = data.get("node_id")
        if not isinstance(record_id, str) or not record_id.strip():
            raise ApprovalRecordError(
                "Extension record requires a string record_id"
            )
        if not isinstance(node_id, str) or not node_id.strip():
            raise ApprovalRecordError(
                f"Record {record_id} requires a string node_id"
            )

        target = data.get("target")
        digest_raw: Any = data.get("target_digest")
        target_path: str | None = None
        firmware_version: str | None = None
        if isinstance(target, Mapping):
            digest_raw = target.get("digest", digest_raw)
            path_raw = target.get("path")
            version_raw = target.get("firmware_version") or target.get(
                "version"
            )
            target_path = path_raw if isinstance(path_raw, str) else None
            firmware_version = (
                version_raw if isinstance(version_raw, str) else None
            )
        if digest_raw is None:
            raise ApprovalRecordError(
                f"Record {record_id} requires target.digest or target_digest"
            )
        target_digest = DigestRef.parse(str(digest_raw))

        deadline_raw = data.get("observation_deadline")
        if deadline_raw is None:
            raise ApprovalRecordError(
                f"Record {record_id} requires observation_deadline"
            )
        deadline = parse_datetime(deadline_raw, "observation_deadline")

        trust_raw = data.get("trust_snapshot")
        if not isinstance(trust_raw, Mapping):
            raise ApprovalRecordError(
                f"Record {record_id} requires a trust_snapshot object"
            )
        trust_snapshot = TrustSnapshotBinding.from_dict(trust_raw)

        issued_raw = data.get("issued_at")
        issued_at = (
            parse_datetime(issued_raw, "issued_at")
            if isinstance(issued_raw, str)
            else None
        )
        decision = data.get("decision", "approved")
        if not isinstance(decision, str) or not decision.strip():
            raise ApprovalRecordError(
                f"Record {record_id} has invalid decision"
            )

        approver_group = data.get("approver_group")
        rationale = data.get("rationale")
        return cls(
            record_id=record_id,
            node_id=node_id,
            target_digest=target_digest,
            observation_deadline=deadline,
            trust_snapshot=trust_snapshot,
            decision=decision,
            target_path=target_path,
            firmware_version=firmware_version,
            approver_group=approver_group
            if isinstance(approver_group, str)
            else None,
            issued_at=issued_at,
            rationale=rationale if isinstance(rationale, str) else None,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the record to a JSON-compatible mapping."""
        target: dict[str, Any] = {"digest": self.target_digest.identifier}
        if self.target_path is not None:
            target["path"] = self.target_path
        if self.firmware_version is not None:
            target["firmware_version"] = self.firmware_version
        result: dict[str, Any] = {
            "schema": RECORD_SCHEMA,
            "record_id": self.record_id,
            "decision": self.decision,
            "node_id": self.node_id,
            "target": target,
            "observation_deadline": _iso(self.observation_deadline),
            "trust_snapshot": self.trust_snapshot.to_dict(),
        }
        if self.issued_at is not None:
            result["issued_at"] = _iso(self.issued_at)
        if self.approver_group is not None:
            result["approver_group"] = self.approver_group
        if self.rationale is not None:
            result["rationale"] = self.rationale
        return result


@dataclass(frozen=True)
class TrustView:
    """The TUF trust state produced by the library's full verification flow."""

    reference_time: datetime
    root_version: int
    timestamp_version: int
    snapshot_version: int
    targets_version: int
    snapshot_digest: DigestRef
    targets: Mapping[str, TargetFile]

    def summary_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible summary of the verified trust state."""
        return {
            "reference_time": _iso(self.reference_time),
            "root_version": self.root_version,
            "timestamp_version": self.timestamp_version,
            "snapshot_version": self.snapshot_version,
            "targets_version": self.targets_version,
            "snapshot_digest": self.snapshot_digest.identifier,
            "registered_targets": sorted(self.targets),
        }


@dataclass
class TargetDisposition:
    """The independent disposition conclusion for one target digest."""

    target_path: str
    digest: DigestRef
    length: int
    status: DispositionStatus
    approved: bool
    conclusion: str
    reasons: list[str] = field(default_factory=list)
    node_id: str = ""
    evaluated_at: datetime | None = None
    firmware_version: str | None = None
    record_id: str | None = None
    observation_deadline: datetime | None = None
    trust_snapshot: dict[str, Any] | None = None
    evidence_mode: str = "current"

    def to_dict(self) -> dict[str, Any]:
        """Serialize the disposition to a JSON-compatible mapping."""
        return {
            "target_path": self.target_path,
            "firmware_version": self.firmware_version,
            "digest": self.digest.identifier,
            "length": self.length,
            "status": self.status.value,
            "approved": self.approved,
            "conclusion": self.conclusion,
            "reasons": list(self.reasons),
            "node_id": self.node_id,
            "evaluated_at": _iso(self.evaluated_at)
            if self.evaluated_at
            else None,
            "evidence_mode": self.evidence_mode,
            "record_id": self.record_id,
            "observation_deadline": (
                _iso(self.observation_deadline)
                if self.observation_deadline
                else None
            ),
            "trust_snapshot": self.trust_snapshot,
        }


@dataclass
class ApprovalReport:
    """Disposition report for every evaluated target digest."""

    node_id: str
    evidence_mode: str
    evaluated_at: datetime
    reference_time: datetime
    trust: TrustView
    dispositions: list[TargetDisposition]

    @property
    def approved(self) -> list[TargetDisposition]:
        """Dispositions granted an extended observation approval."""
        return [item for item in self.dispositions if item.approved]

    @property
    def pending_re_review(self) -> list[TargetDisposition]:
        """Dispositions left at the pending re-review judgment."""
        return [
            item
            for item in self.dispositions
            if item.status is DispositionStatus.PENDING_RE_REVIEW
        ]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report to a JSON-compatible mapping."""
        return {
            "schema": "tuf-offline-approval-report/v1",
            "node_id": self.node_id,
            "evidence_mode": self.evidence_mode,
            "evaluated_at": _iso(self.evaluated_at),
            "reference_time": _iso(self.reference_time),
            "tuf_trust": self.trust.summary_dict(),
            "dispositions": [item.to_dict() for item in self.dispositions],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        """Serialize the report to JSON text."""
        return json.dumps(
            self.to_dict(), ensure_ascii=False, indent=indent, sort_keys=False
        )


@dataclass
class HistoricalEvidence:
    """A frozen read of an offline image used for historical evaluation.

    The bundle contains raw metadata bytes, target artifact bytes and the
    extension record mappings exactly as captured.  Evaluation only touches
    these in-memory/frozen bytes and an explicit ``as_of`` time.
    """

    metadata: dict[str, bytes]
    artifacts: dict[str, bytes]
    records: list[dict[str, Any]]
    captured_at: datetime
    source: str | None = None

    @classmethod
    def capture(
        cls,
        image_dir: str | Path,
        *,
        captured_at: datetime | None = None,
    ) -> HistoricalEvidence:
        """Freeze the metadata, artifacts and records of a live image."""
        image = Path(image_dir)
        if not image.is_dir():
            raise EvidenceBundleError(f"Image directory not found: {image}")

        metadata_dir = image / METADATA_DIRNAME
        metadata: dict[str, bytes] = {}
        for filename in METADATA_FILENAMES:
            path = metadata_dir / filename
            if path.is_file():
                metadata[filename] = path.read_bytes()

        artifacts: dict[str, bytes] = {}
        targets_dir = image / TARGETS_DIRNAME
        if targets_dir.is_dir():
            for path in sorted(targets_dir.rglob("*")):
                if path.is_file():
                    artifacts[path.relative_to(targets_dir).as_posix()] = (
                        path.read_bytes()
                    )

        records = load_record_dicts(image / APPROVALS_DIRNAME)
        return cls(
            metadata=metadata,
            artifacts=artifacts,
            records=records,
            captured_at=captured_at or datetime.now(UTC),
            source=str(image.resolve()),
        )

    @classmethod
    def load(cls, bundle_dir: str | Path) -> HistoricalEvidence:
        """Load a bundle previously written with :meth:`write`."""
        bundle = Path(bundle_dir)
        evidence = cls.capture(bundle)
        manifest_path = bundle / BUNDLE_MANIFEST
        if manifest_path.is_file():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise EvidenceBundleError(
                    f"Invalid bundle manifest {manifest_path}: {exc}"
                ) from exc
            captured_at = manifest.get("captured_at")
            if isinstance(captured_at, str):
                evidence.captured_at = parse_datetime(
                    captured_at, "captured_at"
                )
            source = manifest.get("source")
            if isinstance(source, str):
                evidence.source = source
        return evidence

    def write(self, bundle_dir: str | Path) -> None:
        """Write the frozen bundle as an image-like directory."""
        bundle = Path(bundle_dir)
        metadata_dir = bundle / METADATA_DIRNAME
        targets_dir = bundle / TARGETS_DIRNAME
        approvals_dir = bundle / APPROVALS_DIRNAME
        metadata_dir.mkdir(parents=True, exist_ok=True)
        targets_dir.mkdir(parents=True, exist_ok=True)
        approvals_dir.mkdir(parents=True, exist_ok=True)

        for filename, data in self.metadata.items():
            (metadata_dir / filename).write_bytes(data)
        for target_path, data in self.artifacts.items():
            artifact_path = targets_dir / target_path
            artifact_path.parent.mkdir(parents=True, exist_ok=True)
            artifact_path.write_bytes(data)
        records_document = {
            "schema": RECORD_SCHEMA,
            "records": self.records,
        }
        (approvals_dir / RECORDS_FILENAME).write_text(
            json.dumps(records_document, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        manifest = {
            "schema": BUNDLE_SCHEMA,
            "captured_at": _iso(self.captured_at),
            "source": self.source,
            "record_count": len(self.records),
        }
        (bundle / BUNDLE_MANIFEST).write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.isoformat()


def _ensure_aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


def _extract_record_mappings(
    document: object, source: Path
) -> list[dict[str, Any]]:
    if isinstance(document, list):
        return [item for item in document if isinstance(item, dict)]
    if isinstance(document, Mapping):
        records = document.get("records")
        if isinstance(records, list):
            return [item for item in records if isinstance(item, dict)]
        if (
            "record_id" in document
            or "target_digest" in document
            or "target" in document
        ):
            return [dict(document)]
    raise ApprovalRecordError(f"No extension records found in {source}")


def load_record_dicts(approvals_path: str | Path) -> list[dict[str, Any]]:
    """Load raw extension-record mappings from a records file or directory.

    A missing approvals location yields an empty list: with no extension
    record a digest keeps the default pending re-review judgment.
    """
    path = Path(approvals_path)
    if not path.exists():
        return []

    if path.is_file():
        files = [path]
    elif path.is_dir():
        files = sorted(
            candidate
            for candidate in path.glob("*.json")
            if candidate.name != BUNDLE_MANIFEST
        )
    else:
        return []

    records: list[dict[str, Any]] = []
    for record_file in files:
        try:
            document = json.loads(record_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ApprovalRecordError(
                f"Invalid JSON in extension records {record_file}: {exc}"
            ) from exc
        records.extend(_extract_record_mappings(document, record_file))
    return records


def verify_trust_view(
    metadata: Mapping[str, bytes],
    *,
    reference_time: datetime,
    envelope_type: EnvelopeType = EnvelopeType.METADATA,
) -> TrustView:
    """Run the library's complete top-level TUF verification flow.

    The required ``root.json`` is the trust anchor and is verified against
    itself; timestamp, snapshot and targets are then loaded in the mandatory
    order with all signature, version, rollback, hash and expiry checks.
    """
    missing = [name for name in METADATA_FILENAMES if name not in metadata]
    if missing:
        raise OfflineApprovalError(
            "TUF metadata bundle is missing required roles: "
            f"{', '.join(missing)}"
        )

    trusted_set = TrustedMetadataSet(metadata["root.json"], envelope_type)
    # The reference time drives every expiry check in the library flow.  It is
    # the current clock for live evaluation and the frozen ``as_of`` instant
    # for historical replay.
    trusted_set.reference_time = _ensure_aware(reference_time)

    trusted_set.update_timestamp(metadata["timestamp.json"])
    trusted_set.update_snapshot(metadata["snapshot.json"])
    trusted_set.update_targets(metadata["targets.json"])

    snapshot_bytes = metadata["snapshot.json"]
    targets = dict(trusted_set.targets.targets)
    return TrustView(
        reference_time=trusted_set.reference_time,
        root_version=trusted_set.root.version,
        timestamp_version=trusted_set.timestamp.version,
        snapshot_version=trusted_set.snapshot.version,
        targets_version=trusted_set.targets.version,
        snapshot_digest=DigestRef.of_bytes(snapshot_bytes),
        targets=targets,
    )


@dataclass(frozen=True)
class _Check:
    code: str
    ok: bool
    detail: str = ""


def _record_checks(
    record: ExtensionRecord, view: TrustView, node_id: str, at: datetime
) -> list[_Check]:
    snapshot_problems = record.trust_snapshot.matches_view(view)
    return [
        _Check(
            "record_decision_approved",
            record.decision == "approved",
            f"decision={record.decision!r}",
        ),
        _Check(
            "node_binding",
            record.node_id == node_id,
            f"record_node={record.node_id!r} evaluator_node={node_id!r}",
        ),
        _Check(
            "trust_snapshot_binding",
            not snapshot_problems,
            "; ".join(snapshot_problems) or "matches verified TUF snapshot",
        ),
        _Check(
            "observation_window_open",
            at < record.observation_deadline,
            f"reference={_iso(at)} "
            f"deadline={_iso(record.observation_deadline)}",
        ),
    ]


def _firmware_version(target_file: TargetFile) -> str | None:
    custom = target_file.custom
    if isinstance(custom, Mapping):
        version = custom.get("firmware_version") or custom.get("version")
        if isinstance(version, str):
            return version
    return None


def _digest_for_target(target_file: TargetFile) -> DigestRef:
    algorithm = (
        DIGEST_ALGORITHM
        if DIGEST_ALGORITHM in target_file.hashes
        else next(iter(target_file.hashes))
    )
    return DigestRef(algorithm, target_file.hashes[algorithm].lower())


def _negative_status(failed_codes: set[str]) -> DispositionStatus:
    if "observation_window_open" in failed_codes:
        return DispositionStatus.EXTENSION_EXPIRED
    if "trust_snapshot_binding" in failed_codes:
        return DispositionStatus.TRUST_SNAPSHOT_MISMATCH
    if "node_binding" in failed_codes:
        return DispositionStatus.NODE_MISMATCH
    return DispositionStatus.RECORD_REJECTED


def _disposition_for_target(
    *,
    target_path: str,
    target_file: TargetFile,
    artifact_data: bytes,
    records: list[ExtensionRecord],
    view: TrustView,
    node_id: str,
    at: datetime,
    evidence_mode: str,
) -> TargetDisposition:
    # Complete the TUF target-content verification: the artifact bytes must
    # match the hashes/length pinned by the verified targets metadata.
    target_file.verify_length_and_hashes(artifact_data)
    digest = _digest_for_target(target_file)
    firmware_version = _firmware_version(target_file)

    base: dict[str, Any] = {
        "target_path": target_path,
        "digest": digest,
        "length": target_file.length,
        "node_id": node_id,
        "evaluated_at": at,
        "firmware_version": firmware_version,
        "evidence_mode": evidence_mode,
    }

    matching = [
        record for record in records if record.target_digest.matches(digest)
    ]
    if not matching:
        return TargetDisposition(
            status=DispositionStatus.PENDING_RE_REVIEW,
            approved=False,
            conclusion="pending_re_review",
            reasons=["no_extension_record_binds_this_digest"],
            **base,
        )

    evaluated = [
        (record, _record_checks(record, view, node_id, at))
        for record in matching
    ]
    for record, checks in evaluated:
        if all(check.ok for check in checks):
            return TargetDisposition(
                status=DispositionStatus.APPROVED_EXTENDED,
                approved=True,
                conclusion="extended_observation_approved",
                reasons=["digest_bound_to_approved_extension_record"]
                + [check.code for check in checks],
                record_id=record.record_id,
                observation_deadline=record.observation_deadline,
                trust_snapshot=record.trust_snapshot.to_dict(),
                **base,
            )

    failed_reasons: list[str] = []
    failed_codes: set[str] = set()
    for _record, checks in evaluated:
        for check in checks:
            if not check.ok:
                failed_codes.add(check.code)
                detail = f"{check.code} ({check.detail})"
                if detail not in failed_reasons:
                    failed_reasons.append(detail)
    first_record = matching[0]
    return TargetDisposition(
        status=_negative_status(failed_codes),
        approved=False,
        conclusion="extension_record_not_applicable",
        reasons=failed_reasons,
        record_id=first_record.record_id,
        observation_deadline=first_record.observation_deadline,
        trust_snapshot=first_record.trust_snapshot.to_dict(),
        **base,
    )


def evaluate_evidence(
    *,
    node_id: str,
    metadata: Mapping[str, bytes],
    artifacts: Mapping[str, bytes],
    record_mappings: list[Mapping[str, Any]] | list[dict[str, Any]],
    reference_time: datetime,
    evidence_mode: str,
    envelope_type: EnvelopeType = EnvelopeType.METADATA,
) -> ApprovalReport:
    """Run TUF verification and the binding decision over one evidence set.

    This is the shared decision core used by both current image evaluation
    and historical bundle replay.  ``reference_time`` is the single time
    anchor for TUF expiry and the observation deadline window.
    """
    if not isinstance(node_id, str) or not node_id.strip():
        raise OfflineApprovalError("A non-empty node_id is required")
    at = _ensure_aware(reference_time)
    view = verify_trust_view(
        metadata, reference_time=at, envelope_type=envelope_type
    )
    records = [
        ExtensionRecord.from_dict(mapping) for mapping in record_mappings
    ]

    dispositions: list[TargetDisposition] = []
    for target_path in sorted(view.targets):
        target_file = view.targets[target_path]
        artifact_data = artifacts.get(target_path)
        if artifact_data is None:
            # A registered target without local artifact bytes cannot be
            # bound to a digest read from the image; skip it rather than
            # inventing evidence.
            continue
        dispositions.append(
            _disposition_for_target(
                target_path=target_path,
                target_file=target_file,
                artifact_data=artifact_data,
                records=records,
                view=view,
                node_id=node_id,
                at=at,
                evidence_mode=evidence_mode,
            )
        )

    return ApprovalReport(
        node_id=node_id,
        evidence_mode=evidence_mode,
        evaluated_at=at,
        reference_time=at,
        trust=view,
        dispositions=dispositions,
    )


class OfflineApprovalEntry:
    """Offline approval entry coordinating extension records with TUF.

    Args:
        node_id: Identifier of the isolated node performing the read.
        clock: Optional zero-argument clock returning the current time.  It
            defaults to UTC now and is mainly useful for deterministic tests.
        envelope_type: TUF metadata envelope format (classic metadata by
            default).
    """

    def __init__(
        self,
        node_id: str,
        *,
        clock: Callable[[], datetime] | None = None,
        envelope_type: EnvelopeType = EnvelopeType.METADATA,
    ) -> None:
        if not isinstance(node_id, str) or not node_id.strip():
            raise OfflineApprovalError("A non-empty node_id is required")
        self.node_id = node_id
        self._clock = clock or (lambda: datetime.now(UTC))
        self.envelope_type = envelope_type

    def evaluate_current(
        self,
        image_dir: str | Path,
        *,
        now: datetime | None = None,
    ) -> ApprovalReport:
        """Evaluate a live image directory using current evidence and clock.

        The image layout is ``metadata/`` for TUF roles, ``targets/`` for
        artifact bytes mirroring target paths and ``approvals/`` for local
        extension records.
        """
        image = Path(image_dir)
        if not image.is_dir():
            raise OfflineApprovalError(
                f"Offline image directory not found: {image}"
            )
        evidence = HistoricalEvidence.capture(image)
        reference_time = (
            _ensure_aware(now) if now is not None else self._clock()
        )
        return evaluate_evidence(
            node_id=self.node_id,
            metadata=evidence.metadata,
            artifacts=evidence.artifacts,
            record_mappings=evidence.records,
            reference_time=reference_time,
            evidence_mode="current",
            envelope_type=self.envelope_type,
        )

    def capture_history(
        self, image_dir: str | Path, *, captured_at: datetime | None = None
    ) -> HistoricalEvidence:
        """Freeze the current image as a historical evidence bundle."""
        return HistoricalEvidence.capture(
            image_dir, captured_at=captured_at or self._clock()
        )

    def evaluate_historical(
        self,
        bundle: HistoricalEvidence | str | Path,
        *,
        as_of: datetime,
    ) -> ApprovalReport:
        """Replay a frozen evidence bundle at an explicit ``as_of`` time.

        This path reads only the bundle bytes and never the live image or the
        wall clock, so historical conclusions are reproducible and are not
        affected by records or metadata added after capture.
        """
        if isinstance(bundle, HistoricalEvidence):
            evidence = bundle
        else:
            evidence = HistoricalEvidence.load(bundle)
        return evaluate_evidence(
            node_id=self.node_id,
            metadata=evidence.metadata,
            artifacts=evidence.artifacts,
            record_mappings=evidence.records,
            reference_time=as_of,
            evidence_mode="historical",
            envelope_type=self.envelope_type,
        )


def render_text_report(report: ApprovalReport) -> str:
    """Render a compact human-readable disposition report."""
    lines = [
        f"Offline approval report — node={report.node_id} "
        f"mode={report.evidence_mode} at={_iso(report.reference_time)}",
        "TUF verification: "
        f"root v{report.trust.root_version}, "
        f"timestamp v{report.trust.timestamp_version}, "
        f"snapshot v{report.trust.snapshot_version} "
        f"({report.trust.snapshot_digest.identifier[:25]}…), "
        f"targets v{report.trust.targets_version}",
        f"Targets evaluated: {len(report.dispositions)}",
    ]
    for item in report.dispositions:
        version = item.firmware_version or "-"
        lines.append(
            f"- {item.target_path} [version={version}] "
            f"{item.digest.identifier[:19]}… -> {item.status.value}"
        )
        lines.append(
            f"    conclusion={item.conclusion} approved={item.approved} "
            f"record={item.record_id or '-'}"
        )
        if item.reasons:
            lines.append(f"    checks: {'; '.join(item.reasons)}")
    return "\n".join(lines)


def _parse_cli_time(value: str) -> datetime:
    return parse_datetime(value, "--now/--as-of")


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser for ``python -m tuf.offline_approval``."""
    parser = argparse.ArgumentParser(
        prog="python -m tuf.offline_approval",
        description=(
            "Offline observation-extension approval entry coordinated with "
            "full TUF metadata verification."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    current = subparsers.add_parser(
        "evaluate", help="Evaluate a live offline image"
    )
    current.add_argument(
        "--image", required=True, help="Offline image directory"
    )
    current.add_argument(
        "--node", required=True, help="Evaluating node identifier"
    )
    current.add_argument(
        "--now", help="ISO-8601 reference time (defaults to current UTC time)"
    )
    current.add_argument(
        "--json", action="store_true", help="Print JSON report"
    )

    history = subparsers.add_parser(
        "history", help="Replay a frozen historical evidence bundle"
    )
    history.add_argument(
        "--bundle", required=True, help="Frozen bundle directory"
    )
    history.add_argument(
        "--node", required=True, help="Evaluating node identifier"
    )
    history.add_argument("--as-of", required=True, help="ISO-8601 replay time")
    history.add_argument(
        "--json", action="store_true", help="Print JSON report"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point. Returns a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    entry = OfflineApprovalEntry(args.node)
    try:
        if args.command == "evaluate":
            now = _parse_cli_time(args.now) if args.now else None
            report = entry.evaluate_current(args.image, now=now)
        else:
            report = entry.evaluate_historical(
                args.bundle, as_of=_parse_cli_time(args.as_of)
            )
    except (
        OfflineApprovalError,
        tuf_exceptions.RepositoryError,
        OSError,
        ValueError,
    ) as exc:
        sys.stderr.write(
            f"offline approval failed: {type(exc).__name__}: {exc}\n",
        )
        return 2

    if args.json:
        sys.stdout.write(report.to_json() + "\n")
    else:
        sys.stdout.write(render_text_report(report) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
