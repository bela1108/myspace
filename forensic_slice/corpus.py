"""Corpus registry: physical captures, reliable attribution and mirrors.

A Corpus loads one or more offline pcap sources (manifest-declared and/or
explicit paths), attaches RecordLocation and Provenance to every record, and
verifies mirror relationships declared by the collection manifest.

Collection points are resolved ONLY from manifest declarations or explicit
operator mappings.  A concatenated blob is split into pcap segments and each
segment is matched back to a registered recording by its exact segment
SHA-256; if no match exists the segment stays unattested instead of guessing.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from forensic_slice.manifest import CollectionManifest, SourceDecl
from forensic_slice.model import (
    ATTEST_CLI_MAPPING,
    ATTEST_MANIFEST,
    ATTEST_NONE,
    ROLE_MIRROR,
    ROLE_PRIMARY,
    ROLE_STITCHED,
    ROLE_UNKNOWN,
    ForensicRecord,
    MirrorAssociation,
    Provenance,
    RecordLocation,
    SourceSummary,
    sha256_hex,
)
from forensic_slice.pcap_source import (
    RawRecord,
    PhysicalCapture,
    decode_flow,
    extract_application_payload,
    extract_session_id,
    load_physical_capture,
    payload_preview,
)


@dataclass
class RuntimeSource:
    runtime_id: str
    physical_path: Path
    capture: PhysicalCapture
    decl: Optional[SourceDecl] = None
    explicit_point: Optional[str] = None
    explicit_label: Optional[str] = None


class Corpus:
    """A set of offline captures with attribution and mirror state."""

    def __init__(
        self,
        manifest: Optional[CollectionManifest] = None,
        explicit_mappings: Optional[dict[str, str]] = None,
    ) -> None:
        self.manifest = manifest
        self.explicit_mappings: dict[str, str] = dict(explicit_mappings or {})
        self.sources: list[RuntimeSource] = []
        self.records: list[ForensicRecord] = []
        self.associations: list[MirrorAssociation] = []
        self.warnings: list[str] = []
        self._path_index: dict[str, RuntimeSource] = {}
        self._sha_decls: dict[str, list[SourceDecl]] = {}
        if manifest is not None:
            # Declared hashes let segment matching work even when the
            # manifest's own files are not all loaded as physical sources.
            for decl in manifest.sources:
                if decl.sha256:
                    self._sha_decls.setdefault(decl.sha256.lower(), []).append(decl)

    def add_manifest_sources(self) -> "Corpus":
        if self.manifest is None:
            return self
        for decl in self.manifest.sources:
            path = self.manifest.resolve_path(decl.path)
            self._add_source(path, decl=decl, runtime_id=f"manifest:{decl.source_id}")
        return self

    def add_path(
        self,
        path: str | Path,
        collection_point: Optional[str] = None,
        collection_point_label: Optional[str] = None,
    ) -> RuntimeSource:
        resolved = Path(path).expanduser().resolve()
        existing = self._path_index.get(str(resolved))
        if existing is not None:
            return existing
        decl = None
        if self.manifest is not None:
            decl = self.manifest.path_index().get(str(resolved))
        point = collection_point or self.explicit_mappings.get(str(resolved))
        runtime_id = (
            f"file:{resolved.name}:{sha256_hex(str(resolved).encode())[:10]}"
        )
        return self._add_source(
            resolved,
            decl=decl,
            runtime_id=runtime_id,
            explicit_point=point,
            explicit_label=collection_point_label,
        )

    def _add_source(
        self,
        path: Path,
        *,
        decl: Optional[SourceDecl],
        runtime_id: str,
        explicit_point: Optional[str] = None,
        explicit_label: Optional[str] = None,
    ) -> RuntimeSource:
        capture = load_physical_capture(path)
        runtime = RuntimeSource(
            runtime_id=runtime_id,
            physical_path=path,
            capture=capture,
            decl=decl,
            explicit_point=explicit_point,
            explicit_label=explicit_label,
        )
        self.sources.append(runtime)
        self._path_index[str(path)] = runtime
        self._sha_decls.setdefault(capture.sha256, [])
        if decl is not None and decl not in self._sha_decls[capture.sha256]:
            self._sha_decls[capture.sha256].append(decl)
        if decl is not None and decl.sha256 and decl.sha256.lower() != capture.sha256:
            self.warnings.append(
                f"manifest source {decl.source_id} ({decl.path}) declares sha256 "
                f"{decl.sha256[:16]}... but offline file has {capture.sha256[:16]}...; "
                "hash attestation failed"
            )
        return runtime

    def resolve_mirror_associations(self) -> list[MirrorAssociation]:
        associations: list[MirrorAssociation] = []
        runtime_by_decl: dict[str, RuntimeSource] = {}
        for runtime in self.sources:
            if runtime.decl is not None:
                runtime_by_decl[runtime.decl.source_id] = runtime

        for runtime in self.sources:
            decl = runtime.decl
            if decl is None or not decl.is_mirror:
                continue
            origin_runtime: Optional[RuntimeSource] = None
            origin_decl: Optional[SourceDecl] = None
            if decl.origin_source_id:
                origin_runtime = runtime_by_decl.get(decl.origin_source_id)
                if origin_runtime is not None:
                    origin_decl = origin_runtime.decl
            if origin_decl is None and decl.mirror_of and self.manifest is not None:
                origin_decl = self.manifest.by_capture_id(decl.mirror_of)
                if origin_decl is not None:
                    origin_runtime = runtime_by_decl.get(origin_decl.source_id)

            manifest_attested = bool(
                (decl.mirror_of or decl.origin_source_id) and origin_decl is not None
            )
            declared_hash_ok = (
                not decl.sha256 or decl.sha256.lower() == runtime.capture.sha256
            )
            content_match = bool(
                origin_runtime is not None
                and origin_runtime.capture.sha256 == runtime.capture.sha256
            )
            verified = manifest_attested and declared_hash_ok and content_match
            if verified:
                detail = (
                    "manifest declares mirror relationship and SHA-256 of mirror "
                    "and origin recordings match byte-for-byte"
                )
            elif not manifest_attested:
                detail = "manifest does not name a resolvable origin capture"
            elif not declared_hash_ok:
                detail = "declared SHA-256 does not match the mirror file"
            else:
                detail = "mirror bytes do not match the origin recording"
            association = MirrorAssociation(
                mirror_source_id=decl.source_id,
                mirror_path=str(runtime.physical_path),
                origin_source_id=origin_decl.source_id if origin_decl else None,
                origin_capture_id=decl.mirror_of
                or (origin_decl.capture_id if origin_decl else None),
                declared_relation="mirror-of" if decl.mirror_of else "copy-of",
                manifest_attested=manifest_attested,
                hash_verified=declared_hash_ok,
                content_match=content_match,
                verified=verified,
                detail=detail,
            )
            associations.append(association)
            if not verified:
                self.warnings.append(
                    f"mirror source {decl.source_id} not reliably associated: {detail}"
                )
        self.associations = associations
        return associations

    def build_records(self) -> list[ForensicRecord]:
        self.resolve_mirror_associations()
        records: list[ForensicRecord] = []
        for runtime in self.sources:
            for segment in runtime.capture.segments:
                for raw in segment.records:
                    records.append(self._build_record(runtime, segment.index, raw))
        self._apply_mirror_groups(records)
        self.records = records
        return records

    def _attribution_for_segment(
        self, runtime: RuntimeSource, segment_sha: str
    ) -> tuple[Optional[SourceDecl], bool]:
        decl = runtime.decl
        if decl is not None and decl.role != ROLE_STITCHED:
            return decl, False
        matches = self._sha_decls.get(segment_sha, [])
        if matches:
            preferred = sorted(
                matches, key=lambda item: 0 if item.role == ROLE_PRIMARY else 1
            )[0]
            return preferred, True
        return decl, False

    def _build_record(
        self, runtime: RuntimeSource, segment_index: int, raw: RawRecord
    ) -> ForensicRecord:
        attributed_decl, matched_by_hash = self._attribution_for_segment(
            runtime, runtime.capture.segments[segment_index].sha256
        )
        multi_segment = len(runtime.capture.segments) > 1

        if attributed_decl is not None:
            collection_point = attributed_decl.collection_point
            point_label = attributed_decl.collection_point_label
            capture_id = attributed_decl.capture_id
            role = attributed_decl.role
            mirror_of = attributed_decl.mirror_of
            custody_note = attributed_decl.custody_note
            attestation = ATTEST_MANIFEST
            location_source_id = attributed_decl.source_id
            if self.manifest is not None:
                location_source_path = str(
                    self.manifest.resolve_path(attributed_decl.path)
                )
            else:
                location_source_path = attributed_decl.path
            canonical_source_id = attributed_decl.source_id if matched_by_hash else None
        else:
            collection_point = runtime.explicit_point
            point_label = runtime.explicit_label
            capture_id = None
            role = ROLE_UNKNOWN
            mirror_of = None
            custody_note = None
            attestation = ATTEST_CLI_MAPPING if collection_point else ATTEST_NONE
            location_source_id = runtime.runtime_id
            location_source_path = str(runtime.physical_path)
            canonical_source_id = None

        if matched_by_hash:
            # The segment bytes are an exact copy of a registered recording,
            # so ordinal/segment-relative offset are the ORIGINAL coordinates.
            location = RecordLocation(
                source_id=location_source_id,
                source_path=location_source_path,
                record_index=raw.ordinal,
                record_offset=raw.record_offset,
                source_sha256=self._declared_or_actual_sha(attributed_decl, runtime),
                linktype=raw.linktype,
                byteorder=raw.byteorder,
                physical_source_path=str(runtime.physical_path),
                physical_offset=raw.absolute_offset,
                physical_segment_index=raw.segment_index,
                physical_segment_start=raw.segment_start,
                canonical_source_id=canonical_source_id,
            )
        else:
            location = RecordLocation(
                source_id=location_source_id,
                source_path=location_source_path,
                record_index=raw.ordinal,
                record_offset=raw.absolute_offset if multi_segment else raw.record_offset,
                source_sha256=self._declared_or_actual_sha(attributed_decl, runtime),
                linktype=raw.linktype,
                byteorder=raw.byteorder,
                segment_index=raw.segment_index if multi_segment else None,
                segment_start=raw.segment_start if multi_segment else None,
            )

        provenance = Provenance(
            collection_point=collection_point,
            attestation=attestation,
            collection_point_label=point_label,
            capture_id=capture_id,
            capture_group=capture_id,
            source_id=(
                attributed_decl.source_id
                if attributed_decl is not None
                else runtime.runtime_id
            ),
            copy_role=role,
            mirror_of=mirror_of,
            mirror_verified=False,
            custody_note=custody_note,
        )

        flow = decode_flow(raw.frame, raw.linktype)
        app_payload = extract_application_payload(raw.frame, raw.linktype)
        session_id, extractor = extract_session_id(app_payload, raw.frame)
        frame_sha = sha256_hex(raw.frame)
        payload_sha = sha256_hex(app_payload) if app_payload is not None else None

        physical_key = f"{runtime.runtime_id}:{raw.absolute_offset}:{raw.ordinal}"
        record_id = "rec-" + hashlib.sha256(
            f"{physical_key}|{frame_sha}".encode("utf-8")
        ).hexdigest()[:16]

        return ForensicRecord(
            record_id=record_id,
            timestamp=raw.timestamp,
            location=location,
            provenance=provenance,
            flow=flow,
            session_id=session_id,
            session_extractor=extractor,
            session_attribution="payload-marker" if session_id else None,
            payload_sha256=payload_sha,
            payload_length=len(app_payload) if app_payload is not None else 0,
            payload_preview=payload_preview(
                app_payload if app_payload is not None else raw.frame
            ),
            frame_sha256=frame_sha,
            frame=raw.frame,
            record_header_raw=raw.record_header_raw,
        )

    def _declared_or_actual_sha(
        self, decl: Optional[SourceDecl], runtime: RuntimeSource
    ) -> Optional[str]:
        if decl is not None and decl.sha256:
            return decl.sha256.lower()
        return runtime.capture.sha256

    def _apply_mirror_groups(self, records: list[ForensicRecord]) -> None:
        associations_by_source = {
            item.mirror_source_id: item for item in self.associations
        }
        for record in records:
            provenance = record.provenance
            association = associations_by_source.get(provenance.source_id or "")
            if association is None:
                if provenance.capture_group is None and provenance.capture_id:
                    provenance.capture_group = provenance.capture_id
                continue
            provenance.copy_role = ROLE_MIRROR
            provenance.mirror_of = association.origin_capture_id
            provenance.mirror_verified = association.verified
            if association.verified and association.origin_capture_id:
                provenance.capture_group = association.origin_capture_id
            elif provenance.capture_id:
                provenance.capture_group = provenance.capture_id

    def source_summaries(self) -> list[SourceSummary]:
        summaries: list[SourceSummary] = []
        for runtime in self.sources:
            decl = runtime.decl
            declared = decl.sha256 if decl is not None else None
            matches: Optional[bool] = None
            if declared:
                matches = declared.lower() == runtime.capture.sha256
            point = decl.collection_point if decl is not None else runtime.explicit_point
            attestation = (
                ATTEST_MANIFEST
                if decl is not None
                else (ATTEST_CLI_MAPPING if point else ATTEST_NONE)
            )
            summaries.append(
                SourceSummary(
                    source_id=decl.source_id if decl is not None else runtime.runtime_id,
                    path=str(runtime.physical_path),
                    role=decl.role if decl is not None else "extra",
                    collection_point=point,
                    attestation=attestation,
                    capture_id=decl.capture_id if decl is not None else None,
                    sha256=runtime.capture.sha256,
                    sha256_declared=declared.lower() if declared else None,
                    hash_matches_manifest=matches,
                    record_count=len(runtime.capture.records),
                    segment_count=len(runtime.capture.segments),
                    custody_note=decl.custody_note if decl is not None else None,
                )
            )
        return summaries


def build_corpus(
    manifest: Optional[CollectionManifest] = None,
    paths: Optional[list[str | Path]] = None,
    explicit_mappings: Optional[dict[str, str]] = None,
    load_manifest_sources: bool = True,
) -> Corpus:
    """Convenience factory: register manifest sources and extra paths."""
    corpus = Corpus(manifest=manifest, explicit_mappings=explicit_mappings)
    if manifest is not None and load_manifest_sources:
        corpus.add_manifest_sources()
    for path in paths or []:
        corpus.add_path(path)
    corpus.build_records()
    return corpus
