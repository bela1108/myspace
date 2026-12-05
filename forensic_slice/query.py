"""Offline forensic slice query engine.

Pipeline (every stage keeps the per-record provenance untouched):

    ingest corpus records
      -> annotate session markers (custom regex optional) and expand session
         identity over the bidirectional flow of each marked packet
      -> filter by requested session / time boundary / endpoints / payload
      -> detect cross-point session ambiguity (never merge)
      -> apply collection-point inclusion filter
      -> group by (collection_point, session_id)
      -> deterministic per-slice sampling
      -> build SliceIdentity (point + boundary + original locations + fingerprint)

The engine is purely offline: it only reads the already-loaded Corpus.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional

from forensic_slice.corpus import Corpus
from forensic_slice.model import (
    PIPELINE_VERSION,
    SCHEMA_SLICE_REPORT,
    Ambiguity,
    ForensicRecord,
    LineageStage,
    QuerySpec,
    Slice,
    SliceBoundary,
    SliceIdentity,
    SliceReport,
    TimeSpan,
    fingerprint,
)
from forensic_slice.pcap_source import (
    extract_application_payload,
    extract_session_id,
)
from forensic_slice.sampling import apply_sample

#: Sentinel accepted in QuerySpec.collection_points / CLI --point for records
#: whose source carries no reliable collection point.
UNATTESTED_POINT_TOKEN = "__unattested__"

RULE_STATEMENTS = [
    "Slice identity binds collection_point + query/result boundary + original "
    "record locations (source, 1-based record index, byte offset, segment coords).",
    "Session grouping key is (collection_point, session_id). The same fictional "
    "session id and overlapping times in two isolated segments produce separate "
    "slices; byte-identical payloads are never merged across collection points.",
    "When the collection point is omitted or a source is unattested, the engine "
    "reports ambiguity and emits one slice per attested point plus an explicit "
    "unattested group; it never infers a unique source.",
    "Mirror copies are associated only when a reliable collection manifest "
    "declares the relationship and offline SHA-256 verification succeeds; a "
    "confirmed mirror shares the origin capture group but keeps its own locations.",
    "Concatenation, filtering and sampling preserve RecordLocation; sampled "
    "records keep their original record indices and offsets.",
    "All outputs are derived solely from offline pcap samples and their "
    "collection manifest; no network or external lookup is performed.",
]


class ForensicQueryEngine:
    """Run a QuerySpec against a loaded Corpus."""

    def __init__(self, corpus: Corpus) -> None:
        self.corpus = corpus

    def query(
        self, spec: QuerySpec, *, generated_at: Optional[datetime] = None
    ) -> SliceReport:
        lineage: list[LineageStage] = []
        total_ingested = len(self.corpus.records)
        lineage.append(
            LineageStage(
                "ingest",
                total_ingested,
                total_ingested,
                f"{len(self.corpus.sources)} physical source(s), "
                f"{sum(len(s.capture.segments) for s in self.corpus.sources)} pcap segment(s)",
            )
        )

        annotated = self._annotate_sessions(self.corpus.records, spec)
        marked = sum(
            1 for record in annotated if record.session_attribution == "payload-marker"
        )
        expanded = sum(
            1 for record in annotated if record.session_attribution == "flow-expansion"
        )
        lineage.append(
            LineageStage(
                "annotate-session",
                total_ingested,
                sum(1 for record in annotated if record.session_id),
                f"{marked} payload marker(s), {expanded} flow-expanded record(s)",
            )
        )

        content_matched = self._apply_content_filters(annotated, spec)
        lineage.append(
            LineageStage(
                "filter-content-time",
                len(annotated),
                len(content_matched),
                "session/time/endpoint/payload predicates",
            )
        )

        ambiguities = self._detect_ambiguities(content_matched)

        scoped = self._apply_point_filter(content_matched, spec)
        lineage.append(
            LineageStage(
                "filter-collection-point",
                len(content_matched),
                len(scoped),
                "collection-point inclusion / unattested policy",
            )
        )

        groups = self._group_by_slice_key(scoped)
        query_fingerprint = fingerprint(
            {"spec": spec.to_dict(), "pipeline_version": PIPELINE_VERSION}
        )

        slices: list[Slice] = []
        sampled_total = 0
        for (point_key, session_id), group_records in sorted(
            groups.items(),
            key=lambda item: (
                item[0][0] is None,
                item[0][0] or "",
                item[0][1] or "",
            ),
        ):
            ordered = self._order_records(group_records)
            candidate_count = len(ordered)
            dedup_note = ""
            working = ordered
            if spec.dedupe_confirmed_mirrors:
                working, removed = self._dedupe_confirmed_mirrors(ordered)
                if removed:
                    dedup_note = f"removed {removed} confirmed mirror duplicate record(s)"
            selected = apply_sample(
                working,
                spec.sample,
                slice_seed_key=f"{point_key or UNATTESTED_POINT_TOKEN}|{session_id or 'none'}",
            )
            sampled_total += len(selected)
            slice_item = self._build_slice(
                spec=spec,
                query_fingerprint=query_fingerprint,
                point_key=point_key,
                session_id=session_id,
                candidates=ordered,
                selected=selected,
                candidate_count=candidate_count,
                dedup_note=dedup_note,
            )
            slices.append(slice_item)

        lineage.append(
            LineageStage(
                "group-slice-sample",
                len(scoped),
                sampled_total,
                f"{len(slices)} slice(s); sampling mode={spec.sample.mode}",
            )
        )

        warnings = list(self.corpus.warnings)
        if spec.payload_regex:
            try:
                re.compile(spec.payload_regex)
            except re.error as exc:
                warnings.append(
                    f"invalid payload_regex {spec.payload_regex!r}: {exc}"
                )

        generated = generated_at or datetime.now(timezone.utc)
        return SliceReport(
            schema=SCHEMA_SLICE_REPORT,
            pipeline_version=PIPELINE_VERSION,
            generated_at=generated.isoformat(),
            query=spec,
            query_fingerprint=query_fingerprint,
            rule_statements=list(RULE_STATEMENTS),
            sources=self.corpus.source_summaries(),
            slices=slices,
            ambiguities=ambiguities,
            mirror_associations=list(self.corpus.associations),
            lineage=lineage,
            warnings=warnings,
        )

    def _annotate_sessions(
        self, records: list[ForensicRecord], spec: QuerySpec
    ) -> list[ForensicRecord]:
        """Re-extract marker session ids and expand over canonical flows."""
        flow_session: dict[tuple, str] = {}
        flow_conflicts: dict[tuple, list[str]] = defaultdict(list)

        for record in records:
            app_payload = extract_application_payload(
                record.frame, record.location.linktype
            )
            session_id, extractor = extract_session_id(
                app_payload, record.frame, spec.session_regex
            )
            if session_id:
                record.session_id = session_id
                record.session_extractor = extractor
                record.session_attribution = "payload-marker"
                flow_key = self._flow_scope_key(record)
                if flow_key is not None:
                    existing = flow_session.get(flow_key)
                    if existing is None:
                        flow_session[flow_key] = session_id
                    elif existing != session_id:
                        flow_conflicts[flow_key].append(session_id)

        for flow_key, conflicting in flow_conflicts.items():
            self.corpus.warnings.append(
                f"flow {flow_key} carries conflicting session markers "
                f"{conflicting}; flow expansion keeps the earliest marker"
            )

        for record in records:
            if record.session_id is not None:
                continue
            flow_key = self._flow_scope_key(record)
            if flow_key is not None and flow_key in flow_session:
                record.session_id = flow_session[flow_key]
                record.session_extractor = "flow-expansion"
                record.session_attribution = "flow-expansion"
        return records

    @staticmethod
    def _flow_scope_key(record: ForensicRecord) -> Optional[tuple]:
        if record.flow is None:
            return None
        canonical = record.flow.canonical_key()
        if canonical is None:
            return None
        point = record.provenance.collection_point or UNATTESTED_POINT_TOKEN
        return (point, canonical)

    def _apply_content_filters(
        self, records: list[ForensicRecord], spec: QuerySpec
    ) -> list[ForensicRecord]:
        requested = set(spec.requested_sessions())
        time_window = spec.time_boundary()
        hosts = set(spec.hosts or [])
        ports = set(spec.ports or [])
        protocols = {value.lower() for value in (spec.protocols or [])}
        payload_needle = (
            spec.payload_contains.encode("utf-8", errors="replace")
            if spec.payload_contains
            else None
        )
        payload_pattern = re.compile(spec.payload_regex) if spec.payload_regex else None

        matched: list[ForensicRecord] = []
        for record in records:
            if requested and record.session_id not in requested:
                continue
            if not time_window.contains(record.timestamp):
                continue
            if hosts:
                flow = record.flow
                if flow is None or (
                    flow.src_ip not in hosts and flow.dst_ip not in hosts
                ):
                    continue
            if ports:
                flow = record.flow
                if flow is None or (
                    flow.src_port not in ports and flow.dst_port not in ports
                ):
                    continue
            if protocols:
                flow = record.flow
                if flow is None or (flow.protocol or "").lower() not in protocols:
                    continue
            if payload_needle is not None or payload_pattern is not None:
                app_payload = extract_application_payload(
                    record.frame, record.location.linktype
                )
                haystack = app_payload if app_payload is not None else record.frame
                if payload_needle is not None and payload_needle not in haystack:
                    continue
                if payload_pattern is not None:
                    text = haystack.decode("utf-8", errors="replace")
                    if not payload_pattern.search(text):
                        continue
            matched.append(record)
        return matched

    def _apply_point_filter(
        self, records: list[ForensicRecord], spec: QuerySpec
    ) -> list[ForensicRecord]:
        if spec.collection_points is None:
            if spec.include_unattested:
                return list(records)
            return [r for r in records if r.provenance.collection_point is not None]

        allowed = set(spec.collection_points)
        keep: list[ForensicRecord] = []
        for record in records:
            point = record.provenance.collection_point
            if point is not None:
                if point in allowed:
                    keep.append(record)
            elif spec.include_unattested and UNATTESTED_POINT_TOKEN in allowed:
                keep.append(record)
        return keep

    @staticmethod
    def _group_by_slice_key(
        records: list[ForensicRecord],
    ) -> dict[tuple[Optional[str], Optional[str]], list[ForensicRecord]]:
        groups: dict[
            tuple[Optional[str], Optional[str]], list[ForensicRecord]
        ] = defaultdict(list)
        for record in records:
            key = (record.provenance.collection_point, record.session_id)
            groups[key].append(record)
        return dict(groups)

    def _detect_ambiguities(
        self, records: list[ForensicRecord]
    ) -> list[Ambiguity]:
        by_session: dict[Optional[str], list[ForensicRecord]] = defaultdict(list)
        for record in records:
            if record.session_id is not None:
                by_session[record.session_id].append(record)

        ambiguities: list[Ambiguity] = []
        for session_id in sorted(key for key in by_session if key is not None):
            session_records = by_session[session_id]
            point_groups: dict[Optional[str], list[ForensicRecord]] = defaultdict(list)
            for record in session_records:
                point_groups[record.provenance.collection_point].append(record)

            attested_points = sorted(
                point for point in point_groups if point is not None
            )
            candidates = [
                self._candidate_summary(point, point_groups[point])
                for point in [*attested_points, None]
                if point in point_groups
            ]

            if len(attested_points) >= 2:
                ambiguities.append(
                    Ambiguity(
                        kind="cross-point-session",
                        session_id=session_id,
                        message=(
                            f"session {session_id!r} appears under "
                            f"{len(attested_points)} isolated collection points "
                            f"{attested_points}; the same fictional id and overlapping "
                            "time are not a cross-segment session. Results are split "
                            "per collection point and no unique source is inferred."
                        ),
                        unique_source_inferred=False,
                        candidates=candidates,
                    )
                )
            if None in point_groups:
                ambiguities.append(
                    Ambiguity(
                        kind="unattested-source",
                        session_id=session_id,
                        message=(
                            f"session {session_id!r} also occurs in records without a "
                            "reliable collection-point attribution; the source is "
                            "reported as unattested and no collection point is guessed."
                        ),
                        unique_source_inferred=False,
                        candidates=candidates,
                    )
                )
        return ambiguities

    @staticmethod
    def _candidate_summary(
        point: Optional[str], records: list[ForensicRecord]
    ) -> dict:
        source_ids = sorted({r.location.source_id for r in records})
        capture_ids = sorted(
            {r.provenance.capture_id for r in records if r.provenance.capture_id}
        )
        labels = sorted(
            {
                r.provenance.collection_point_label
                for r in records
                if r.provenance.collection_point_label
            }
        )
        return {
            "collection_point": point,
            "collection_point_label": labels[0] if labels else None,
            "record_count": len(records),
            "source_ids": source_ids,
            "capture_ids": capture_ids,
            "attested": point is not None,
        }

    @staticmethod
    def _order_records(records: list[ForensicRecord]) -> list[ForensicRecord]:
        return sorted(
            records,
            key=lambda record: (
                record.timestamp,
                record.location.source_path,
                record.location.record_offset,
                record.location.record_index,
                record.record_id,
            ),
        )

    @staticmethod
    def _dedupe_confirmed_mirrors(
        records: list[ForensicRecord],
    ) -> tuple[list[ForensicRecord], int]:
        canonical_keys = {
            (record.location.record_index, record.frame_sha256)
            for record in records
            if record.provenance.copy_role != "mirror"
        }
        kept: list[ForensicRecord] = []
        removed = 0
        for record in records:
            is_verified_mirror = (
                record.provenance.copy_role == "mirror"
                and record.provenance.mirror_verified
            )
            if is_verified_mirror and (
                record.location.record_index,
                record.frame_sha256,
            ) in canonical_keys:
                removed += 1
                continue
            kept.append(record)
        return kept, removed

    def _build_slice(
        self,
        *,
        spec: QuerySpec,
        query_fingerprint: str,
        point_key: Optional[str],
        session_id: Optional[str],
        candidates: list[ForensicRecord],
        selected: list[ForensicRecord],
        candidate_count: int,
        dedup_note: str,
    ) -> Slice:
        query_window = spec.time_boundary()
        candidate_span = self._span(candidates)
        result_span = self._span(selected)

        ranges: dict[str, dict] = {}
        for record in selected:
            location = record.location
            bucket = ranges.setdefault(
                location.source_id,
                {
                    "source_id": location.source_id,
                    "source_path": location.source_path,
                    "record_count": 0,
                    "min_record_index": location.record_index,
                    "max_record_index": location.record_index,
                    "offsets": [],
                },
            )
            bucket["record_count"] += 1
            bucket["min_record_index"] = min(
                bucket["min_record_index"], location.record_index
            )
            bucket["max_record_index"] = max(
                bucket["max_record_index"], location.record_index
            )
            bucket["offsets"].append(location.record_offset)
        range_list = []
        for bucket in ranges.values():
            offsets = bucket.pop("offsets")
            bucket["min_record_offset"] = min(offsets)
            bucket["max_record_offset"] = max(offsets)
            range_list.append(bucket)
        range_list.sort(key=lambda item: item["source_id"])

        boundary = SliceBoundary(
            query_window=query_window,
            candidate_span=candidate_span,
            result_span=result_span,
            candidate_record_count=candidate_count,
            selected_record_count=len(selected),
            record_index_ranges=range_list,
        )

        point_label = next(
            (
                r.provenance.collection_point_label
                for r in selected
                if r.provenance.collection_point_label
            ),
            None,
        )
        capture_group = next(
            (
                r.provenance.capture_group
                for r in selected
                if r.provenance.capture_group
            ),
            None,
        )
        source_ids = sorted({r.location.source_id for r in selected})
        location_keys = [r.location.location_key() for r in selected]

        identity_core = {
            "schema": "forensic-slice-identity/1",
            "pipeline_version": PIPELINE_VERSION,
            "collection_point": point_key,
            "session_id": session_id,
            "capture_group": capture_group,
            "query_fingerprint": query_fingerprint,
            "boundary": boundary.to_dict(),
            "source_ids": source_ids,
            "location_keys": location_keys,
        }
        slice_id = "SL-" + fingerprint(identity_core)[:16]

        identity = SliceIdentity(
            schema="forensic-slice-identity/1",
            slice_id=slice_id,
            pipeline_version=PIPELINE_VERSION,
            collection_point=point_key,
            collection_point_label=point_label,
            attested=point_key is not None,
            session_id=session_id,
            capture_group=capture_group,
            query_fingerprint=query_fingerprint,
            boundary=boundary,
            source_ids=source_ids,
            location_keys=location_keys,
        )

        slice_lineage = [
            {
                "stage": "slice",
                "candidate_records": candidate_count,
                "selected_records": len(selected),
                "sampling_mode": spec.sample.mode,
                "collection_point": point_key,
                "session_id": session_id,
            }
        ]
        if dedup_note:
            slice_lineage.append({"stage": "mirror-dedupe", "note": dedup_note})

        return Slice(identity=identity, records=selected, lineage=slice_lineage)

    @staticmethod
    def _span(records: list[ForensicRecord]) -> TimeSpan:
        if not records:
            return TimeSpan()
        timestamps = [record.timestamp for record in records]
        return TimeSpan(start=min(timestamps), end=max(timestamps))
