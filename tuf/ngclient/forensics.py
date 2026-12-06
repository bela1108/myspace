# Copyright 2026, the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline reconstruction of target paths from captured ngclient evidence.

The module evaluates static metadata archives using the same role order and
hash bindings as ``Updater``: root is the trust anchor, timestamp binds
snapshot, snapshot binds targets/delegated metadata, and target entries bind
downloaded content. It never performs network I/O.

The report deliberately separates three questions:

* whether a metadata route has a complete signature and hash chain;
* whether equal target digests are merely repeated material in another
  description;
* which signed version order supports a replacement timeline.

When a route is incomplete, the report records the exact role signatures,
trusted keyids, metadata files, and hash bindings that are missing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote

from securesystemslib import exceptions as sslib_exceptions

from tuf.api import exceptions
from tuf.api.metadata import (
    Metadata,
    MetaFile,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

ROUTE_CONFIRMED = "confirmed"
ROUTE_AMBIGUOUS_TRUSTED = "ambiguous_trusted"
ROUTE_POSSIBLE_UNVERIFIED = "possible_unverified"
ROUTE_TRUSTED_DESCRIPTION = "trusted_description_without_artifact"
ROUTE_DECLARED_ONLY = "declared_without_artifact"
ROUTE_UNLINKED_ARTIFACT = "unlinked_artifact"

RELATION_SINGLE = "single_description"
RELATION_SAME_DIGEST = "same_digest_reoccurrence"
RELATION_REPLACED = "replaced_digest_generations"
RELATION_MIXED = "replaced_with_repeated_digest"


@dataclass(frozen=True)
class TargetArtifact:
    """A downloaded target file preserved at the offline site."""

    artifact_id: str
    data: bytes
    source_name: str = ""
    observed_at: datetime | None = None

    @property
    def sha256(self) -> str:
        """Return the SHA-256 digest of the preserved artifact bytes."""
        digest = hashlib.new("sha256")
        digest.update(self.data)
        return digest.hexdigest()


@dataclass(frozen=True)
class MetadataArchive:
    """A static collection of TUF metadata files captured from one state."""

    archive_id: str
    metadata: Mapping[str, bytes]
    sources: Mapping[str, str] = field(default_factory=dict)
    source_path: str | None = None
    filesystem_time: datetime | None = None


@dataclass(frozen=True)
class EvidenceBundle:
    """All artifacts and metadata archives available for reconstruction."""

    trusted_root: bytes | Metadata[Root]
    archives: Sequence[MetadataArchive] = ()
    artifacts: Sequence[TargetArtifact] = ()
    reference_time: datetime | None = None


@dataclass
class StageReport:
    """Evidence for one metadata role or one signature/hash binding stage."""

    role: str
    source_file: str | None = None
    present: bool = True
    parsed: bool = False
    version: int | None = None
    expected_version: int | None = None
    threshold: int = 0
    signature_status: str = "missing"
    binding_status: str = "missing"
    freshness_status: str = "unknown"
    required_keyids: list[str] = field(default_factory=list)
    signed_keyids: list[str] = field(default_factory=list)
    missing_keyids: list[str] = field(default_factory=list)
    missing_signature_materials: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)


@dataclass
class RoleChainReport:
    """The complete root-to-role chain assessment for one Targets role."""

    role: str
    trust_state: str
    freshness_state: str
    trust_complete: bool
    signature_verified: bool
    binding_verified: bool
    version_match: bool
    generation_key: list[int]
    stages: list[StageReport]
    missing_signature_materials: list[str]
    blockers: list[str]


@dataclass
class OccurrenceReport:
    """One target description found in one archive and one Targets role."""

    archive_id: str
    role: str
    target_path: str
    metadata_version: int
    length: int
    hashes: dict[str, str]
    expires: str
    matches_artifact_ids: list[str]
    trust_state: str
    freshness_state: str
    signature_verified: bool
    snapshot_connected: bool
    artifact_verified: bool
    generation_key: list[int]
    missing_signature_materials: list[str]
    blockers: list[str]

    @property
    def occurrence_key(self) -> str:
        """Return a stable identifier for this archive/role/path occurrence."""
        return f"{self.archive_id}/{self.role}/{self.target_path}"


@dataclass
class PathCandidate:
    """A possible repository path for one preserved downloaded artifact."""

    artifact_id: str | None
    target_path: str | None
    artifact_digest: str
    status: str
    attribution_archive_id: str | None
    attribution_role: str | None
    routes: list[OccurrenceReport]
    missing_signature_materials: list[str]
    time_basis: list[str]
    reasons: list[str]


@dataclass
class PathLineage:
    """All descriptions of one target path across archives and generations."""

    target_path: str
    relation: str
    occurrence_keys: list[str]
    trusted_occurrence_keys: list[str]
    time_basis: list[str]


@dataclass
class ArchiveReport:
    """Assessment of one metadata archive."""

    archive_id: str
    source_path: str | None
    filesystem_time: str | None
    metadata_roles: list[str]
    parse_errors: dict[str, str]
    chains: list[RoleChainReport]


@dataclass
class ArtifactReport:
    """Identity of a preserved target file."""

    artifact_id: str
    source_name: str
    length: int
    sha256: str
    observed_at: str | None


@dataclass
class ReconstructionReport:
    """Complete forensic reconstruction result."""

    reference_time: str
    trust_anchor: StageReport | None
    trust_anchor_verified: bool
    archives: list[ArchiveReport]
    artifacts: list[ArtifactReport]
    paths: list[PathCandidate]
    lineages: list[PathLineage]
    verified_target_paths: list[str]
    findings: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        """Return the report as deterministic UTF-8 JSON."""
        return json.dumps(
            self.to_dict(), ensure_ascii=False, indent=indent, sort_keys=True
        )


def reconstruct_bundle(bundle: EvidenceBundle) -> ReconstructionReport:
    """Reconstruct all verifiable target paths in an evidence bundle.

    Args:
        bundle: Trusted root, metadata archives, preserved targets, and the
            fixed reference time used for expiry checks.

    Returns:
        A report containing chain states, duplicate/replacement lineages,
        candidate paths, attribution decisions, and missing signature
        materials.
    """
    reference_time = _as_utc(bundle.reference_time)
    anchor_stage, anchor_md = _load_trusted_anchor(
        bundle.trusted_root, reference_time
    )

    report = ReconstructionReport(
        reference_time=reference_time.isoformat(),
        trust_anchor=anchor_stage,
        trust_anchor_verified=anchor_stage.signature_status == "verified",
        archives=[],
        artifacts=[],
        paths=[],
        lineages=[],
        verified_target_paths=[],
        findings=[],
    )

    occurrences: list[OccurrenceReport] = []
    for archive in bundle.archives:
        inspector = _ArchiveInspector(
            archive, anchor_stage, anchor_md, reference_time
        )
        archive_report, archive_occurrences = inspector.inspect()
        report.archives.append(archive_report)
        occurrences.extend(archive_occurrences)

    artifact_reports: list[ArtifactReport] = []
    for artifact in bundle.artifacts:
        artifact_reports.append(
            ArtifactReport(
                artifact_id=artifact.artifact_id,
                source_name=artifact.source_name,
                length=len(artifact.data),
                sha256=artifact.sha256,
                observed_at=_iso_or_none(artifact.observed_at),
            )
        )
    report.artifacts = artifact_reports

    for occurrence in occurrences:
        target_info = TargetFile(
            length=occurrence.length,
            hashes=dict(occurrence.hashes),
            path=occurrence.target_path,
        )
        occurrence.matches_artifact_ids = [
            artifact.artifact_id
            for artifact in bundle.artifacts
            if _artifact_matches(artifact.data, target_info)
        ]
        occurrence.artifact_verified = bool(occurrence.matches_artifact_ids)

    lineages = _build_lineages(occurrences)
    report.lineages = lineages
    report.paths = _build_path_candidates(
        bundle.artifacts, occurrences, lineages
    )
    report.verified_target_paths = sorted(
        {
            candidate.target_path
            for candidate in report.paths
            if candidate.status == ROUTE_CONFIRMED and candidate.target_path
        }
    )
    report.findings = _build_findings(report, occurrences, lineages)
    return report


def load_bundle_directory(  # noqa: C901
    directory: str | Path,
    trusted_root: str | Path | bytes | Metadata[Root] | None = None,
    reference_time: datetime | None = None,
) -> EvidenceBundle:
    """Load the conventional on-disk evidence bundle layout.

    Expected layout::

        bundle/
          trusted-root.json      # optional if ``trusted_root`` is given
          targets/               # preserved downloaded target files
          archives/<id>/*.json   # one ngclient metadata directory per archive

    A single JSON file under ``archives/`` is also accepted as one archive.
    """
    base = Path(directory)
    if not base.is_dir():
        raise FileNotFoundError(
            f"Evidence bundle directory does not exist: {base}"
        )

    artifacts: list[TargetArtifact] = []
    target_dir = base / "targets"
    if target_dir.is_dir():
        for path in sorted(target_dir.rglob("*")):
            if not path.is_file():
                continue
            artifacts.append(
                TargetArtifact(
                    artifact_id=path.relative_to(target_dir).as_posix(),
                    data=path.read_bytes(),
                    source_name=path.name,
                    observed_at=datetime.fromtimestamp(
                        path.stat().st_mtime, UTC
                    ),
                )
            )

    archives: list[MetadataArchive] = []
    archives_dir = base / "archives"
    if archives_dir.is_dir():
        for item in sorted(archives_dir.iterdir(), key=lambda path: path.name):
            if item.is_dir():
                archives.append(_load_archive_directory(item))
            elif item.is_file() and item.suffix == ".json":
                archives.append(_load_archive_file(item))

    root_value = trusted_root
    if root_value is None:
        for root_candidate in (base / "trusted-root.json", base / "root.json"):
            if root_candidate.is_file():
                root_value = root_candidate.read_bytes()
                break

    return EvidenceBundle(
        trusted_root=_coerce_root(root_value)
        if root_value is not None
        else b"",
        archives=archives,
        artifacts=artifacts,
        reference_time=reference_time,
    )


class _ArchiveInspector:
    """Evaluate every metadata role in one static archive."""

    def __init__(
        self,
        archive: MetadataArchive,
        anchor_stage: StageReport,
        anchor_md: Metadata[Any] | None,
        reference_time: datetime,
    ) -> None:
        self.archive = archive
        self.anchor_stage = anchor_stage
        self.anchor_md = anchor_md
        self.reference_time = reference_time
        self.parsed: dict[str, Metadata[Any] | None] = {}
        self.parse_errors: dict[str, str] = {}
        self.chains: dict[str, RoleChainReport] = {}
        self.occurrences: list[OccurrenceReport] = []
        self.top_chain: RoleChainReport | None = None

    def inspect(self) -> tuple[ArchiveReport, list[OccurrenceReport]]:
        """Parse, verify, and extract target occurrences from the archive."""
        for role, data in self.archive.metadata.items():
            self._parse_role(role, data)

        timestamp_md = self.parsed.get(Timestamp.type)
        snapshot_md = self.parsed.get(Snapshot.type)
        targets_md = self.parsed.get(Targets.type)

        timestamp_stage = _evaluate_stage(
            Timestamp.type,
            self.archive.metadata.get(Timestamp.type),
            timestamp_md,
            self.anchor_md,
            None,
            self.reference_time,
            self.archive.sources.get(Timestamp.type),
            binding_required=False,
        )

        snapshot_binding = None
        if isinstance(timestamp_md, Metadata) and isinstance(
            timestamp_md.signed, Timestamp
        ):
            snapshot_binding = timestamp_md.signed.snapshot_meta
        snapshot_stage = _evaluate_stage(
            Snapshot.type,
            self.archive.metadata.get(Snapshot.type),
            snapshot_md,
            self.anchor_md,
            snapshot_binding,
            self.reference_time,
            self.archive.sources.get(Snapshot.type),
            binding_required=True,
        )

        targets_binding = None
        if isinstance(snapshot_md, Metadata) and isinstance(
            snapshot_md.signed, Snapshot
        ):
            targets_binding = snapshot_md.signed.meta.get(
                f"{Targets.type}.json"
            )
        targets_stage = _evaluate_stage(
            Targets.type,
            self.archive.metadata.get(Targets.type),
            targets_md,
            self.anchor_md,
            targets_binding,
            self.reference_time,
            self.archive.sources.get(Targets.type),
            binding_required=True,
        )

        generation_key = [
            _metadata_version(timestamp_md),
            _metadata_version(snapshot_md),
            _metadata_version(targets_md),
        ]
        self.top_chain = _build_chain(
            Targets.type,
            [self.anchor_stage, timestamp_stage, snapshot_stage, targets_stage],
            generation_key,
        )
        self.chains[Targets.type] = self.top_chain

        for role, metadata in self.parsed.items():
            if isinstance(metadata, Metadata) and isinstance(
                metadata.signed, Targets
            ):
                self._target_chain(role)

        for role, metadata in self.parsed.items():
            if not isinstance(metadata, Metadata) or not isinstance(
                metadata.signed, Targets
            ):
                continue
            chain = self.chains[role]
            for target_path, target_info in metadata.signed.targets.items():
                self.occurrences.append(
                    _occurrence_from_target(
                        self.archive.archive_id,
                        role,
                        target_path,
                        metadata.signed.version,
                        target_info,
                        metadata.signed.expires.isoformat(),
                        chain,
                    )
                )

        archive_report = ArchiveReport(
            archive_id=self.archive.archive_id,
            source_path=self.archive.source_path,
            filesystem_time=_iso_or_none(self.archive.filesystem_time),
            metadata_roles=sorted(self.archive.metadata),
            parse_errors=dict(self.parse_errors),
            chains=list(self.chains.values()),
        )
        return archive_report, self.occurrences

    def _parse_role(self, role: str, data: bytes) -> None:
        try:
            self.parsed[role] = Metadata.from_bytes(data)
        except (
            ValueError,
            TypeError,
            KeyError,
            OSError,
            exceptions.RepositoryError,
            sslib_exceptions.Error,
        ) as exc:
            self.parse_errors[role] = f"{type(exc).__name__}: {exc}"
            self.parsed[role] = None

    def _target_chain(
        self, role: str, active: set[str] | None = None
    ) -> RoleChainReport:
        if role in self.chains:
            return self.chains[role]
        active_roles = active if active is not None else set()
        if role in active_roles:
            chain = _build_chain(
                role,
                [self.anchor_stage],
                [0, 0, 0],
                blockers=[
                    f"Cyclic delegation graph encountered at role {role}"
                ],
            )
            self.chains[role] = chain
            return chain

        active_roles.add(role)
        metadata = self.parsed.get(role)
        if role == Targets.type:
            assert self.top_chain is not None  # noqa: S101
            return self.top_chain

        if not isinstance(metadata, Metadata) or not isinstance(
            metadata.signed, Targets
        ):
            stage = _evaluate_stage(
                role,
                self.archive.metadata.get(role),
                metadata,
                None,
                None,
                self.reference_time,
                self.archive.sources.get(role),
                binding_required=True,
            )
            chain = _build_chain(
                role,
                [self.anchor_stage, stage],
                [0, 0, _metadata_version(metadata)],
            )
            self.chains[role] = chain
            return chain

        parent = self._find_parent(role)
        snapshot_md = self.parsed.get(Snapshot.type)
        binding = None
        if isinstance(snapshot_md, Metadata) and isinstance(
            snapshot_md.signed, Snapshot
        ):
            binding = snapshot_md.signed.meta.get(f"{role}.json")

        if parent is None:
            stage = _evaluate_stage(
                role,
                self.archive.metadata.get(role),
                metadata,
                None,
                binding,
                self.reference_time,
                self.archive.sources.get(role),
                binding_required=True,
            )
            chain = _build_chain(
                role, [self.anchor_stage, stage], self._generation_key(metadata)
            )
            self.chains[role] = chain
            return chain

        parent_role, parent_metadata = parent
        parent_chain = self._target_chain(parent_role, active_roles)
        stage = _evaluate_stage(
            role,
            self.archive.metadata.get(role),
            metadata,
            parent_metadata,
            binding,
            self.reference_time,
            self.archive.sources.get(role),
            binding_required=True,
        )
        chain = _build_chain(
            role,
            [*parent_chain.stages, stage],
            self._generation_key(metadata),
        )
        self.chains[role] = chain
        return chain

    def _find_parent(self, role: str) -> tuple[str, Metadata[Any]] | None:
        for candidate_role, metadata in self.parsed.items():
            if not isinstance(metadata, Metadata) or not isinstance(
                metadata.signed, Targets
            ):
                continue
            delegations = metadata.signed.delegations
            if delegations is None:
                continue
            if delegations.roles is not None and role in delegations.roles:
                return candidate_role, metadata
            if (
                delegations.succinct_roles is not None
                and delegations.succinct_roles.is_delegated_role(role)
            ):
                return candidate_role, metadata
        return None

    def _generation_key(self, metadata: Metadata[Any]) -> list[int]:
        timestamp_md = self.parsed.get(Timestamp.type)
        snapshot_md = self.parsed.get(Snapshot.type)
        return [
            _metadata_version(timestamp_md),
            _metadata_version(snapshot_md),
            metadata.signed.version,
        ]


def _load_trusted_anchor(
    trusted_root: bytes | Metadata[Root], reference_time: datetime
) -> tuple[StageReport, Metadata[Any] | None]:
    if isinstance(trusted_root, Metadata):
        root_md: Metadata[Any] = trusted_root
        root_bytes = root_md.to_bytes()
    else:
        root_bytes = trusted_root
        root_md = _parse_metadata(root_bytes) if root_bytes else None

    stage = _evaluate_stage(
        Root.type,
        root_bytes or None,
        root_md,
        root_md if isinstance(root_md, Metadata) else None,
        None,
        reference_time,
        "trusted-root.json",
        binding_required=False,
    )
    return stage, root_md


def _evaluate_stage(  # noqa: C901, PLR0912, PLR0915
    role: str,
    raw: bytes | None,
    metadata: Metadata[Any] | None,
    delegator: Metadata[Any] | None,
    binding: MetaFile | None,
    reference_time: datetime,
    source_file: str | None,
    *,
    binding_required: bool,
) -> StageReport:
    stage = StageReport(role=role, source_file=source_file)

    if raw is None:
        stage.present = False
        stage.signature_status = "missing"
        stage.binding_status = "not_checked"
        stage.missing_signature_materials.append(
            f"{role}.json metadata file is absent from the archive"
        )
        return stage

    if metadata is None:
        stage.parsed = False
        stage.signature_status = "invalid"
        stage.binding_status = "not_checked"
        stage.missing_signature_materials.append(
            f"{role}.json is present but cannot be parsed as TUF metadata"
        )
        return stage

    signed = metadata.signed
    stage.parsed = True
    stage.version = signed.version
    stage.freshness_status = (
        "expired" if signed.is_expired(reference_time) else "valid"
    )

    if delegator is None:
        stage.signature_status = "missing"
        stage.missing_signature_materials.append(
            f"No trusted delegator metadata is available to verify {role}"
        )
    else:
        try:
            role_definition = delegator.signed.get_delegated_role(role)
            verification = delegator.signed.get_verification_result(
                role, metadata.signed_bytes, metadata.signatures
            )
        except ValueError as exc:
            stage.signature_status = "invalid"
            stage.blockers.append(str(exc))
        else:
            stage.threshold = role_definition.threshold
            stage.required_keyids = list(role_definition.keyids)
            stage.signed_keyids = sorted(verification.signed)
            stage.missing_keyids = [
                keyid
                for keyid in role_definition.keyids
                if keyid not in verification.signed
            ]
            stage.signature_status = (
                "verified" if verification.verified else "invalid"
            )
            if not verification.verified:
                stage.missing_signature_materials.append(
                    f"{role}: threshold {verification.threshold}; "
                    f"{len(verification.signed)} valid signature(s); "
                    f"missing {verification.missing}; keyids without a "
                    "valid signature: "
                    f"{', '.join(stage.missing_keyids) or 'none'}"
                )
                for keyid in role_definition.keyids:
                    try:
                        delegator.signed.get_key(keyid)
                    except ValueError:
                        stage.missing_signature_materials.append(
                            f"{role}: trusted public key {keyid} is absent "
                            "from the delegator key store"
                        )

    if binding is None:
        if binding_required:
            stage.binding_status = "missing"
            stage.blockers.append(
                f"Preceding metadata has no MetaFile binding for {role}.json"
            )
        else:
            stage.binding_status = "not_required"
    else:
        stage.expected_version = binding.version
        version_matches = signed.version == binding.version
        try:
            binding.verify_length_and_hashes(raw)
            hash_matches = True
        except exceptions.LengthOrHashMismatchError as exc:
            hash_matches = False
            stage.blockers.append(
                f"{role}.json does not match its predecessor MetaFile: {exc}"
            )
        if not version_matches:
            stage.blockers.append(
                f"{role} version {signed.version} does not match binding "
                f"version {binding.version}"
            )
        stage.binding_status = (
            "verified" if hash_matches and version_matches else "mismatch"
        )

    return stage


def _build_chain(
    role: str,
    stages: Sequence[StageReport],
    generation_key: Sequence[int],
    *,
    blockers: Sequence[str] = (),
) -> RoleChainReport:
    signature_verified = all(
        stage.signature_status == "verified" for stage in stages
    )
    binding_verified = all(
        stage.binding_status in {"verified", "not_required"} for stage in stages
    )
    version_match = all(
        stage.expected_version is None
        or stage.version == stage.expected_version
        for stage in stages
    )

    freshness_states = [
        stage.freshness_status
        for stage in stages
        if stage.freshness_status != "unknown"
    ]
    if "expired" in freshness_states:
        freshness_state = "expired"
    elif freshness_states:
        freshness_state = "valid"
    else:
        freshness_state = "unknown"

    anchor_verified = bool(
        stages
        and stages[0].role == Root.type
        and stages[0].signature_status == "verified"
    )
    if not anchor_verified:
        trust_state = "anchor_untrusted"
    elif any(stage.signature_status == "missing" for stage in stages):
        trust_state = "incomplete"
    elif not signature_verified or not binding_verified or not version_match:
        trust_state = "broken"
    else:
        trust_state = "verified"

    missing_materials = _dedupe(
        material
        for stage in stages
        for material in stage.missing_signature_materials
    )
    chain_blockers = _dedupe(
        [
            *blockers,
            *(blocker for stage in stages for blocker in stage.blockers),
        ]
    )

    return RoleChainReport(
        role=role,
        trust_state=trust_state,
        freshness_state=freshness_state,
        trust_complete=trust_state == "verified",
        signature_verified=signature_verified,
        binding_verified=binding_verified,
        version_match=version_match,
        generation_key=list(generation_key),
        stages=list(stages),
        missing_signature_materials=missing_materials,
        blockers=chain_blockers,
    )


def _occurrence_from_target(
    archive_id: str,
    role: str,
    target_path: str,
    metadata_version: int,
    target_info: TargetFile,
    expires: str,
    chain: RoleChainReport,
) -> OccurrenceReport:
    return OccurrenceReport(
        archive_id=archive_id,
        role=role,
        target_path=target_path,
        metadata_version=metadata_version,
        length=target_info.length,
        hashes=dict(target_info.hashes),
        expires=expires,
        matches_artifact_ids=[],
        trust_state=chain.trust_state,
        freshness_state=chain.freshness_state,
        signature_verified=chain.signature_verified,
        snapshot_connected=chain.binding_verified,
        artifact_verified=False,
        generation_key=list(chain.generation_key),
        missing_signature_materials=list(chain.missing_signature_materials),
        blockers=list(chain.blockers),
    )


def _build_lineages(
    occurrences: Sequence[OccurrenceReport],
) -> list[PathLineage]:
    groups: dict[str, list[OccurrenceReport]] = defaultdict(list)
    for occurrence in occurrences:
        groups[occurrence.target_path].append(occurrence)

    lineages: list[PathLineage] = []
    for target_path in sorted(groups):
        group = groups[target_path]
        digest_keys = {_description_digest(occurrence) for occurrence in group}
        if len(digest_keys) > 1 and len(group) > len(digest_keys):
            relation = RELATION_MIXED
        elif len(digest_keys) > 1:
            relation = RELATION_REPLACED
        elif len(group) > 1:
            relation = RELATION_SAME_DIGEST
        else:
            relation = RELATION_SINGLE

        lineages.append(
            PathLineage(
                target_path=target_path,
                relation=relation,
                occurrence_keys=[
                    occurrence.occurrence_key for occurrence in group
                ],
                trusted_occurrence_keys=[
                    occurrence.occurrence_key
                    for occurrence in group
                    if occurrence.trust_state == "verified"
                ],
                time_basis=_time_basis(group),
            )
        )
    return lineages


def _build_path_candidates(
    artifacts: Sequence[TargetArtifact],
    occurrences: Sequence[OccurrenceReport],
    lineages: Sequence[PathLineage],
) -> list[PathCandidate]:
    lineage_by_path = {lineage.target_path: lineage for lineage in lineages}
    candidates: list[PathCandidate] = []

    for artifact in artifacts:
        matching = [
            occurrence
            for occurrence in occurrences
            if artifact.artifact_id in occurrence.matches_artifact_ids
        ]
        routes_by_path: dict[str, list[OccurrenceReport]] = defaultdict(list)
        for occurrence in matching:
            routes_by_path[occurrence.target_path].append(occurrence)

        if not routes_by_path:
            candidates.append(
                PathCandidate(
                    artifact_id=artifact.artifact_id,
                    target_path=None,
                    artifact_digest=artifact.sha256,
                    status=ROUTE_UNLINKED_ARTIFACT,
                    attribution_archive_id=None,
                    attribution_role=None,
                    routes=[],
                    missing_signature_materials=[
                        "No parsed Targets description verifies this artifact"
                    ],
                    time_basis=[],
                    reasons=[
                        "The preserved bytes match no length/hash description "
                        "in the supplied metadata archives."
                    ],
                )
            )

        for target_path, routes in sorted(routes_by_path.items()):
            candidate = _candidate_from_routes(
                artifact.artifact_id,
                target_path,
                artifact.sha256,
                routes,
                lineage_by_path.get(target_path),
            )
            candidates.append(candidate)

    for lineage in lineages:
        artifact_links = [
            occurrence.matches_artifact_ids
            for occurrence in occurrences
            if occurrence.target_path == lineage.target_path
        ]
        linked_artifact_ids = {
            artifact_id for links in artifact_links for artifact_id in links
        }
        if linked_artifact_ids:
            continue
        routes = [
            occurrence
            for occurrence in occurrences
            if occurrence.target_path == lineage.target_path
        ]
        candidate = _candidate_from_routes(
            None,
            lineage.target_path,
            "",
            routes,
            lineage,
        )
        if candidate.status == ROUTE_CONFIRMED:
            candidate.status = ROUTE_TRUSTED_DESCRIPTION
        else:
            candidate.status = ROUTE_DECLARED_ONLY
        candidates.append(candidate)

    return candidates


def _candidate_from_routes(
    artifact_id: str | None,
    target_path: str,
    artifact_digest: str,
    routes: Sequence[OccurrenceReport],
    lineage: PathLineage | None,
) -> PathCandidate:
    trusted_routes = [
        route for route in routes if route.trust_state == "verified"
    ]
    if len(trusted_routes) == 1:
        status = ROUTE_CONFIRMED
        attribution = trusted_routes[0]
        attribution_archive = attribution.archive_id
        attribution_role = attribution.role
        reasons = [
            "The artifact hash verifies and exactly one matching route has a "
            "complete trusted root-to-snapshot-to-Targets chain."
        ]
        if attribution.freshness_state == "expired":
            reasons.append(
                "The chain is cryptographically complete but expired at the "
                "reference time; use the incident validity window for "
                "historical attribution."
            )
    elif len(trusted_routes) > 1:
        status = ROUTE_AMBIGUOUS_TRUSTED
        attribution_archive = None
        attribution_role = None
        reasons = [
            "More than one matching route reaches a trusted snapshot; signed "
            "versions order generations but do not by themselves record which "
            "archive the operator selected."
        ]
    else:
        status = ROUTE_POSSIBLE_UNVERIFIED
        attribution_archive = None
        attribution_role = None
        reasons = [
            "Content matches a metadata description, but no route has a "
            "complete trusted signature and snapshot-binding chain."
        ]

    missing_materials = _dedupe(
        material
        for route in routes
        for material in route.missing_signature_materials
    )
    time_basis = (
        list(lineage.time_basis) if lineage is not None else _time_basis(routes)
    )

    return PathCandidate(
        artifact_id=artifact_id,
        target_path=target_path,
        artifact_digest=artifact_digest,
        status=status,
        attribution_archive_id=attribution_archive,
        attribution_role=attribution_role,
        routes=list(routes),
        missing_signature_materials=missing_materials,
        time_basis=time_basis,
        reasons=reasons,
    )


def _build_findings(  # noqa: C901
    report: ReconstructionReport,
    occurrences: Sequence[OccurrenceReport],
    lineages: Sequence[PathLineage],
) -> list[str]:
    findings: list[str] = []
    anchor = report.trust_anchor
    if anchor is None or not report.trust_anchor_verified:
        findings.append(
            "Trusted root is missing or fails self-signature verification; "
            "no archive route can be attributed as trusted."
        )
    else:
        findings.append(
            "Trusted root "
            f"v{anchor.version} self-signature threshold is satisfied."
        )

    for candidate in report.paths:
        if candidate.status == ROUTE_CONFIRMED and candidate.target_path:
            findings.append(
                f"Attribution: {candidate.artifact_id or 'metadata-only'} -> "
                f"{candidate.attribution_archive_id}/"
                f"{candidate.attribution_role}/{candidate.target_path}"
            )
        elif candidate.status == ROUTE_AMBIGUOUS_TRUSTED:
            findings.append(
                f"Ambiguous trusted routes for {candidate.target_path}; "
                "additional operation-selection evidence is required."
            )
        elif candidate.status in {
            ROUTE_POSSIBLE_UNVERIFIED,
            ROUTE_UNLINKED_ARTIFACT,
        }:
            missing_material_text = (
                "; ".join(candidate.missing_signature_materials)
                or "none listed"
            )
            findings.append(
                "Unresolved candidate "
                f"{candidate.target_path or candidate.artifact_id}; "
                "missing signature material: "
                f"{missing_material_text}"
            )

    for lineage in lineages:
        if lineage.relation == RELATION_SAME_DIGEST:
            findings.append(
                f"Same digest repeats at {lineage.target_path} in "
                f"{len(lineage.occurrence_keys)} descriptions; digest equality "
                "proves material identity but not which description was "
                "selected."
            )
        elif lineage.relation == RELATION_REPLACED:
            findings.append(
                f"Digest replacement lineage for {lineage.target_path}: "
                f"{', '.join(lineage.time_basis)}"
            )
        elif lineage.relation == RELATION_MIXED:
            findings.append(
                f"{lineage.target_path} has both repeated digest material and "
                "digest replacement across signed generations."
            )

    verified_paths = sorted(
        {
            occurrence.target_path
            for occurrence in occurrences
            if occurrence.trust_state == "verified"
        }
    )
    if verified_paths:
        findings.append(
            "Independently verifiable target descriptions in trusted chains: "
            + ", ".join(verified_paths)
        )
    return findings


def _load_archive_directory(directory: Path) -> MetadataArchive:
    files: dict[str, bytes] = {}
    sources: dict[str, str] = {}
    for path in sorted(directory.rglob("*.json")):
        role = _role_name_from_path(path, directory)
        relative_source = path.relative_to(directory).as_posix()
        if role not in files or _source_preference(
            relative_source, role
        ) < _source_preference(sources[role], role):
            files[role] = path.read_bytes()
            sources[role] = relative_source
    filesystem_time = datetime.fromtimestamp(directory.stat().st_mtime, UTC)
    return MetadataArchive(
        archive_id=directory.name,
        metadata=files,
        sources=sources,
        source_path=str(directory),
        filesystem_time=filesystem_time,
    )


def _load_archive_file(path: Path) -> MetadataArchive:
    data = path.read_bytes()
    role = path.stem
    parsed = _parse_metadata(data)
    if isinstance(parsed, Metadata):
        role = parsed.signed.type
    return MetadataArchive(
        archive_id=path.stem,
        metadata={role: data},
        sources={role: path.name},
        source_path=str(path),
        filesystem_time=datetime.fromtimestamp(path.stat().st_mtime, UTC),
    )


def _role_name_from_path(path: Path, base: Path) -> str:
    relative_parent = path.relative_to(base).parent
    if relative_parent.name == "root_history":
        return Root.type
    match = re.fullmatch(r"(?:[0-9]+\.)?(.+)", path.stem)
    role_name = match.group(1) if match is not None else path.stem
    return unquote(role_name)


def _source_preference(source: str, role: str) -> int:
    if Path(source).name == f"{role}.json":
        return 0
    if "/root_history/" in f"/{source}":
        return 2
    return 1


def _coerce_root(
    trusted_root: str | Path | bytes | Metadata[Root],
) -> bytes | Metadata[Root]:
    if isinstance(trusted_root, (str, Path)):
        return Path(trusted_root).read_bytes()
    return trusted_root


def _parse_metadata(data: bytes) -> Metadata[Any] | None:
    try:
        return Metadata.from_bytes(data)
    except (
        ValueError,
        TypeError,
        KeyError,
        OSError,
        exceptions.RepositoryError,
        sslib_exceptions.Error,
    ):
        return None


def _artifact_matches(data: bytes, target_info: TargetFile) -> bool:
    try:
        target_info.verify_length_and_hashes(data)
    except (exceptions.LengthOrHashMismatchError, ValueError, TypeError):
        return False
    return True


def _description_digest(
    occurrence: OccurrenceReport,
) -> tuple[int, tuple[tuple[str, str], ...]]:
    return occurrence.length, tuple(sorted(occurrence.hashes.items()))


def _time_basis(occurrences: Sequence[OccurrenceReport]) -> list[str]:
    ordered = sorted(
        occurrences, key=lambda occurrence: tuple(occurrence.generation_key)
    )
    lines = [
        f"{occurrence.occurrence_key}: target metadata "
        f"v{occurrence.metadata_version}, chain generation "
        f"[timestamp,snapshot,targets]={occurrence.generation_key}, "
        f"expires={occurrence.expires}"
        for occurrence in ordered
    ]
    generation_keys = {
        tuple(occurrence.generation_key) for occurrence in ordered
    }
    if len(generation_keys) > 1:
        lines.append(
            "Signed version tuples provide rollback-protected generation "
            "order; expiry is a validity bound, not an issuance timestamp."
        )
    else:
        lines.append(
            "Signed version tuples are identical; file mtimes are non-signing "
            "corroboration and cannot establish selection order by themselves."
        )
    return lines


def _metadata_version(metadata: Metadata[Any] | None) -> int:
    if metadata is None:
        return 0
    return metadata.signed.version


def _as_utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _iso_or_none(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _dedupe(values: Iterable[object]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        text = str(value)
        if text not in seen:
            seen.add(text)
            result.append(text)
    return result


def main(argv: Sequence[str] | None = None) -> int:
    """Run the offline reconstruction CLI and write a JSON report."""
    parser = argparse.ArgumentParser(
        description=(
            "Reconstruct verifiable TUF target paths from offline evidence."
        )
    )
    parser.add_argument(
        "--bundle", required=True, help="Evidence bundle directory"
    )
    parser.add_argument(
        "--trusted-root",
        help=(
            "Path to the out-of-band trusted root.json "
            "(defaults to bundle root)"
        ),
    )
    parser.add_argument(
        "--reference-time",
        help=(
            "UTC ISO-8601 time used for expiry checks, "
            "e.g. 2026-12-07T00:00:00Z"
        ),
    )
    parser.add_argument("--output", "-o", help="Write JSON report to this file")
    args = parser.parse_args(argv)

    reference_time = None
    if args.reference_time is not None:
        reference_time = datetime.fromisoformat(args.reference_time)

    bundle = load_bundle_directory(
        args.bundle,
        trusted_root=args.trusted_root,
        reference_time=reference_time,
    )
    report = reconstruct_bundle(bundle)
    report_json = report.to_json()

    if args.output is not None:
        Path(args.output).write_text(report_json + "\n", encoding="utf-8")
    else:
        sys.stdout.write(report_json + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
