# ruff: noqa: RUF001
"""SQLite-backed offline observation graph and admission analytics.

The store is the offline admission backend: it records original sessions,
archives, stack observations and their actual frame fields, the forwarding
registry legs that distribute observations, and the receipt credentials
issued by archives. All analytics are derived from these provenance links;
content fingerprints only feed the coincident-content comparison view.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .model import (
    AdmissionReport,
    ArchiveRecord,
    ContentGroup,
    CoverageReport,
    CoverageSpec,
    EdgeKind,
    ForwardingRecord,
    GraphEdge,
    LineageReport,
    NodeKind,
    ProvenanceTrace,
    ReceiptRecord,
    ReceiptView,
    SessionRecord,
    StackFrame,
    StackObservation,
    TraceNode,
    frames_from_mappings,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

_SCHEMA = """
CREATE TABLE IF NOT EXISTS session (
    session_id TEXT PRIMARY KEY,
    label      TEXT,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS archive (
    archive_id TEXT PRIMARY KEY,
    name       TEXT,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS coverage_spec (
    spec_id                TEXT PRIMARY KEY,
    stack_ref              TEXT,
    required_frame_ids_json TEXT NOT NULL,
    required_fields_json   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS observation (
    observation_id         TEXT PRIMARY KEY,
    stack_ref              TEXT NOT NULL,
    origin_session_id     TEXT NOT NULL REFERENCES session (session_id),
    parent_observation_id TEXT REFERENCES observation (observation_id),
    kind                   TEXT NOT NULL CHECK (kind IN ('original', 'copy')),
    depth                  INTEGER NOT NULL DEFAULT 0,
    frame_count            INTEGER NOT NULL,
    content_digest         TEXT NOT NULL,
    created_at             TEXT
);

CREATE TABLE IF NOT EXISTS frame (
    observation_id TEXT NOT NULL REFERENCES observation (observation_id) ON DELETE CASCADE,
    frame_id       TEXT NOT NULL,
    ord            INTEGER NOT NULL,
    fields_json    TEXT NOT NULL,
    PRIMARY KEY (observation_id, frame_id)
);

CREATE TABLE IF NOT EXISTS forwarding (
    forward_id             TEXT PRIMARY KEY,
    dispatch_id            TEXT NOT NULL,
    source_observation_id  TEXT NOT NULL REFERENCES observation (observation_id),
    target_observation_id  TEXT REFERENCES observation (observation_id),
    target_archive_id     TEXT REFERENCES archive (archive_id),
    forwarded_at           TEXT,
    note                   TEXT
);

CREATE TABLE IF NOT EXISTS receipt (
    receipt_id     TEXT PRIMARY KEY,
    archive_id     TEXT NOT NULL REFERENCES archive (archive_id),
    observation_id TEXT NOT NULL REFERENCES observation (observation_id),
    forward_id     TEXT REFERENCES forwarding (forward_id),
    credential     TEXT NOT NULL,
    received_at    TEXT,
    ingest_batch   TEXT
);

CREATE INDEX IF NOT EXISTS idx_obs_parent  ON observation (parent_observation_id);
CREATE INDEX IF NOT EXISTS idx_obs_digest ON observation (content_digest);
CREATE INDEX IF NOT EXISTS idx_obs_stack   ON observation (stack_ref);
CREATE INDEX IF NOT EXISTS idx_fwd_source  ON forwarding (source_observation_id);
CREATE INDEX IF NOT EXISTS idx_fwd_target  ON forwarding (target_observation_id);
CREATE INDEX IF NOT EXISTS idx_rcpt_obs    ON receipt (observation_id);
CREATE INDEX IF NOT EXISTS idx_rcpt_arch   ON receipt (archive_id);
"""


class AdmissionStore:
    """Offline traceable observation graph backed by SQLite."""

    def __init__(self, path: str | Path = ":memory:") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        """Close the underlying database connection."""
        self._conn.close()

    def __enter__(self) -> AdmissionStore:  # noqa: PYI034
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    # ------------------------------------------------------------------ #
    # Registration and ingestion
    # ------------------------------------------------------------------ #

    def register_session(
        self,
        session_id: str,
        label: str | None = None,
        created_at: str | None = None,
    ) -> None:
        """Register or update an original session."""
        self._conn.execute(
            "INSERT INTO session (session_id, label, created_at) VALUES (?, ?, ?) "
            "ON CONFLICT(session_id) DO UPDATE SET "
            "label = COALESCE(excluded.label, session.label), "
            "created_at = COALESCE(excluded.created_at, session.created_at)",
            (session_id, label, created_at or self._now()),
        )
        self._conn.commit()

    def register_archive(
        self,
        archive_id: str,
        name: str | None = None,
        created_at: str | None = None,
    ) -> None:
        """Register or update an archive."""
        self._conn.execute(
            "INSERT INTO archive (archive_id, name, created_at) VALUES (?, ?, ?) "
            "ON CONFLICT(archive_id) DO UPDATE SET "
            "name = COALESCE(excluded.name, archive.name), "
            "created_at = COALESCE(excluded.created_at, archive.created_at)",
            (archive_id, name, created_at or self._now()),
        )
        self._conn.commit()

    def register_spec(
        self,
        spec_id: str,
        required_frame_ids: Sequence[str],
        required_fields: Sequence[str],
        stack_ref: str | None = None,
    ) -> CoverageSpec:
        """Register the required frame/field coverage for a stack reference."""
        spec = CoverageSpec(
            spec_id=spec_id,
            required_frame_ids=list(required_frame_ids),
            required_fields=list(required_fields),
            stack_ref=stack_ref,
        )
        self._conn.execute(
            "INSERT INTO coverage_spec "
            "(spec_id, stack_ref, required_frame_ids_json, required_fields_json) "
            "VALUES (?, ?, ?, ?) "
            "ON CONFLICT(spec_id) DO UPDATE SET "
            "stack_ref = excluded.stack_ref, "
            "required_frame_ids_json = excluded.required_frame_ids_json, "
            "required_fields_json = excluded.required_fields_json",
            (
                spec.spec_id,
                spec.stack_ref,
                json.dumps(spec.required_frame_ids, ensure_ascii=False),
                json.dumps(spec.required_fields, ensure_ascii=False),
            ),
        )
        self._conn.commit()
        return spec

    def add_observation(self, observation: StackObservation) -> StackObservation:
        """Persist an observation node together with its actual frames."""
        if observation.content_digest is None:
            observation.content_digest = observation.fingerprint()
        self._conn.execute(
            "INSERT INTO observation ("
            "observation_id, stack_ref, origin_session_id, parent_observation_id, "
            "kind, depth, frame_count, content_digest, created_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                observation.observation_id,
                observation.stack_ref,
                observation.origin_session_id,
                observation.parent_observation_id,
                observation.kind,
                observation.depth,
                len(observation.frames),
                observation.content_digest,
                observation.created_at,
            ),
        )
        self._conn.executemany(
            "INSERT INTO frame (observation_id, frame_id, ord, fields_json) VALUES (?, ?, ?, ?)",
            [
                (
                    observation.observation_id,
                    frame.frame_id,
                    frame.order,
                    json.dumps(frame.fields, ensure_ascii=False, sort_keys=True),
                )
                for frame in sorted(observation.frames, key=lambda item: (item.order, item.frame_id))
            ],
        )
        self._conn.commit()
        return observation

    def admit_original(
        self,
        *,
        observation_id: str,
        stack_ref: str,
        session_id: str,
        frames: Sequence[Any],
        session_label: str | None = None,
        created_at: str | None = None,
    ) -> StackObservation:
        """Register an original stack observation produced by a session."""
        self.register_session(session_id, label=session_label, created_at=created_at)
        observation = StackObservation(
            observation_id=observation_id,
            stack_ref=stack_ref,
            origin_session_id=session_id,
            frames=frames_from_mappings(frames),
            kind="original",
            parent_observation_id=None,
            depth=0,
            created_at=created_at,
        )
        return self.add_observation(observation)

    def register_forward(self, record: ForwardingRecord) -> ForwardingRecord:
        """Persist one forwarding-registry leg."""
        self._conn.execute(
            "INSERT INTO forwarding ("
            "forward_id, dispatch_id, source_observation_id, target_observation_id, "
            "target_archive_id, forwarded_at, note"
            ") VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                record.forward_id,
                record.dispatch_id,
                record.source_observation_id,
                record.target_observation_id,
                record.target_archive_id,
                record.forwarded_at,
                record.note,
            ),
        )
        self._conn.commit()
        return record

    def record_receipt(self, receipt: ReceiptRecord) -> ReceiptRecord:
        """Persist an archive receipt credential."""
        self._conn.execute(
            "INSERT INTO receipt ("
            "receipt_id, archive_id, observation_id, forward_id, credential, "
            "received_at, ingest_batch"
            ") VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                receipt.receipt_id,
                receipt.archive_id,
                receipt.observation_id,
                receipt.forward_id,
                receipt.credential,
                receipt.received_at,
                receipt.ingest_batch,
            ),
        )
        self._conn.commit()
        return receipt

    def admit_copy(
        self,
        *,
        observation_id: str,
        stack_ref: str,
        frames: Sequence[Any],
        archive_id: str,
        receipt_id: str,
        credential: str,
        source_observation_id: str,
        origin_session_id: str | None = None,
        archive_name: str | None = None,
        forward_id: str | None = None,
        dispatch_id: str | None = None,
        forwarded_at: str | None = None,
        received_at: str | None = None,
        created_at: str | None = None,
        ingest_batch: str | None = None,
        note: str | None = None,
    ) -> tuple[StackObservation, ReceiptRecord, ForwardingRecord]:
        """Admit a forwarded copy with its registry leg and receipt.

        The copy inherits the source observation's origin session, so fan-out
        copies never become independent witnesses. A truncated frame set is
        stored exactly as received and assessed against the coverage spec.
        """
        source_row = self._conn.execute(
            "SELECT origin_session_id, depth FROM observation WHERE observation_id = ?",
            (source_observation_id,),
        ).fetchone()
        if source_row is None:
            raise KeyError(f"unknown source observation: {source_observation_id}")
        inherited_session = str(source_row["origin_session_id"])
        if origin_session_id is not None and origin_session_id != inherited_session:
            raise ValueError(
                f"copy {observation_id} declares origin session {origin_session_id!r}, "
                f"but source {source_observation_id} belongs to {inherited_session!r}"
            )

        self.register_archive(archive_id, name=archive_name)
        forward_id = forward_id or f"fwd-{uuid.uuid4().hex[:12]}"
        dispatch_id = dispatch_id or f"dispatch-{uuid.uuid4().hex[:8]}"
        frame_list = frames_from_mappings(frames)
        observation = StackObservation(
            observation_id=observation_id,
            stack_ref=stack_ref,
            origin_session_id=inherited_session,
            frames=frame_list,
            kind="copy",
            parent_observation_id=source_observation_id,
            depth=int(source_row["depth"]) + 1,
            created_at=created_at or received_at,
        )
        forwarding = ForwardingRecord(
            forward_id=forward_id,
            dispatch_id=dispatch_id,
            source_observation_id=source_observation_id,
            target_observation_id=observation_id,
            target_archive_id=archive_id,
            forwarded_at=forwarded_at or received_at or self._now(),
            note=note,
        )
        receipt = ReceiptRecord(
            receipt_id=receipt_id,
            archive_id=archive_id,
            observation_id=observation_id,
            credential=credential,
            received_at=received_at or self._now(),
            forward_id=forward_id,
            ingest_batch=ingest_batch,
        )
        try:
            self.add_observation(observation)
            self.register_forward(forwarding)
            self.record_receipt(receipt)
        except Exception:
            self._conn.rollback()
            raise
        return observation, receipt, forwarding

    # ------------------------------------------------------------------ #
    # Reconstruction queries
    # ------------------------------------------------------------------ #

    def get_session(self, session_id: str) -> SessionRecord | None:
        row = self._conn.execute("SELECT * FROM session WHERE session_id = ?", (session_id,)).fetchone()
        if row is None:
            return None
        return SessionRecord(session_id=row["session_id"], label=row["label"], created_at=row["created_at"])

    def get_archive(self, archive_id: str) -> ArchiveRecord | None:
        row = self._conn.execute("SELECT * FROM archive WHERE archive_id = ?", (archive_id,)).fetchone()
        if row is None:
            return None
        return ArchiveRecord(archive_id=row["archive_id"], name=row["name"], created_at=row["created_at"])

    def get_spec(self, spec_id: str) -> CoverageSpec | None:
        row = self._conn.execute("SELECT * FROM coverage_spec WHERE spec_id = ?", (spec_id,)).fetchone()
        if row is None:
            return None
        return CoverageSpec(
            spec_id=row["spec_id"],
            required_frame_ids=json.loads(row["required_frame_ids_json"]),
            required_fields=json.loads(row["required_fields_json"]),
            stack_ref=row["stack_ref"],
        )

    def get_observation(self, observation_id: str) -> StackObservation:
        row = self._conn.execute("SELECT * FROM observation WHERE observation_id = ?", (observation_id,)).fetchone()
        if row is None:
            raise KeyError(f"unknown observation: {observation_id}")
        frames = [
            StackFrame(
                frame_id=frame_row["frame_id"],
                order=frame_row["ord"],
                fields=json.loads(frame_row["fields_json"]),
            )
            for frame_row in self._conn.execute(
                "SELECT * FROM frame WHERE observation_id = ? ORDER BY ord, frame_id",
                (observation_id,),
            )
        ]
        return StackObservation(
            observation_id=row["observation_id"],
            stack_ref=row["stack_ref"],
            origin_session_id=row["origin_session_id"],
            frames=frames,
            kind=row["kind"],
            parent_observation_id=row["parent_observation_id"],
            depth=row["depth"],
            content_digest=row["content_digest"],
            created_at=row["created_at"],
        )

    def get_receipt(self, receipt_id: str) -> ReceiptRecord:
        row = self._conn.execute("SELECT * FROM receipt WHERE receipt_id = ?", (receipt_id,)).fetchone()
        if row is None:
            raise KeyError(f"unknown receipt: {receipt_id}")
        return ReceiptRecord(
            receipt_id=row["receipt_id"],
            archive_id=row["archive_id"],
            observation_id=row["observation_id"],
            forward_id=row["forward_id"],
            credential=row["credential"],
            received_at=row["received_at"],
            ingest_batch=row["ingest_batch"],
        )

    def get_forward(self, forward_id: str) -> ForwardingRecord:
        row = self._conn.execute("SELECT * FROM forwarding WHERE forward_id = ?", (forward_id,)).fetchone()
        if row is None:
            raise KeyError(f"unknown forwarding leg: {forward_id}")
        return ForwardingRecord(
            forward_id=row["forward_id"],
            dispatch_id=row["dispatch_id"],
            source_observation_id=row["source_observation_id"],
            target_observation_id=row["target_observation_id"],
            target_archive_id=row["target_archive_id"],
            forwarded_at=row["forwarded_at"],
            note=row["note"],
        )

    def list_observation_ids(self) -> list[str]:
        return [
            str(row["observation_id"])
            for row in self._conn.execute("SELECT observation_id FROM observation ORDER BY rowid")
        ]

    def _receipts_for_observation(self, observation_id: str) -> list[ReceiptRecord]:
        return [
            self.get_receipt(row["receipt_id"])
            for row in self._conn.execute(
                "SELECT receipt_id FROM receipt WHERE observation_id = ? ORDER BY rowid",
                (observation_id,),
            )
        ]

    # ------------------------------------------------------------------ #
    # Provenance traversal
    # ------------------------------------------------------------------ #

    def root_observation_id(self, observation_id: str) -> str:
        """Walk parent links to the originating observation of a lineage."""
        current = observation_id
        seen: set[str] = set()
        while True:
            row = self._conn.execute(
                "SELECT parent_observation_id FROM observation WHERE observation_id = ?",
                (current,),
            ).fetchone()
            if row is None:
                raise KeyError(f"unknown observation: {current}")
            parent = row["parent_observation_id"]
            if parent is None or parent in seen:
                return current
            seen.add(current)
            current = str(parent)

    def lineage_root_ids(self) -> list[str]:
        return [
            str(row["observation_id"])
            for row in self._conn.execute(
                "SELECT observation_id FROM observation WHERE parent_observation_id IS NULL ORDER BY rowid"
            )
        ]

    def lineage_member_ids(self, root_observation_id: str) -> list[str]:
        """Return every observation node in the forwarding tree of a root."""
        members = [root_observation_id]
        seen = {root_observation_id}
        frontier = [root_observation_id]
        while frontier:
            current = frontier.pop()
            linked: list[str] = []
            for row in self._conn.execute(
                "SELECT target_observation_id AS oid FROM forwarding "
                "WHERE source_observation_id = ? AND target_observation_id IS NOT NULL",
                (current,),
            ):
                linked.append(str(row["oid"]))
            for row in self._conn.execute(
                "SELECT observation_id AS oid FROM observation WHERE parent_observation_id = ?",
                (current,),
            ):
                linked.append(str(row["oid"]))
            for child in linked:
                if child not in seen:
                    seen.add(child)
                    members.append(child)
                    frontier.append(child)
        return members

    def _forward_into(
        self,
        target_observation_id: str,
        preferred_forward_id: str | None = None,
    ) -> ForwardingRecord | None:
        if preferred_forward_id is not None:
            row = self._conn.execute(
                "SELECT * FROM forwarding WHERE forward_id = ? AND target_observation_id = ?",
                (preferred_forward_id, target_observation_id),
            ).fetchone()
            if row is not None:
                return self._row_to_forward(row)
        row = self._conn.execute(
            "SELECT * FROM forwarding WHERE target_observation_id = ? ORDER BY rowid DESC LIMIT 1",
            (target_observation_id,),
        ).fetchone()
        return self._row_to_forward(row) if row is not None else None

    @staticmethod
    def _row_to_forward(row: sqlite3.Row) -> ForwardingRecord:
        return ForwardingRecord(
            forward_id=row["forward_id"],
            dispatch_id=row["dispatch_id"],
            source_observation_id=row["source_observation_id"],
            target_observation_id=row["target_observation_id"],
            target_archive_id=row["target_archive_id"],
            forwarded_at=row["forwarded_at"],
            note=row["note"],
        )

    # ------------------------------------------------------------------ #
    # Coverage
    # ------------------------------------------------------------------ #

    def _resolve_spec(self, stack_ref: str, root: StackObservation) -> CoverageSpec:
        row = self._conn.execute(
            "SELECT * FROM coverage_spec WHERE stack_ref = ? ORDER BY rowid DESC LIMIT 1",
            (stack_ref,),
        ).fetchone()
        if row is not None:
            return CoverageSpec(
                spec_id=row["spec_id"],
                required_frame_ids=json.loads(row["required_frame_ids_json"]),
                required_fields=json.loads(row["required_fields_json"]),
                stack_ref=row["stack_ref"],
            )
        required_frames = [frame.frame_id for frame in sorted(root.frames, key=lambda f: (f.order, f.frame_id))]
        required_fields = sorted({name for frame in root.frames for name in frame.fields})
        return CoverageSpec(
            spec_id=f"derived:{root.observation_id}",
            required_frame_ids=required_frames,
            required_fields=required_fields,
            stack_ref=stack_ref,
        )

    @staticmethod
    def coverage_for(observation: StackObservation, spec: CoverageSpec) -> CoverageReport:
        """Assess an observation's actual fields against a coverage spec."""
        ordered_frames = sorted(observation.frames, key=lambda frame: (frame.order, frame.frame_id))
        present_frame_ids = [frame.frame_id for frame in ordered_frames]
        present_by_id = {frame.frame_id: frame for frame in observation.frames}
        field_pairs = sorted({pair for frame in observation.frames for pair in frame.actual_pairs()})
        required_frame_set = set(spec.required_frame_ids)
        missing_frame_ids = [frame_id for frame_id in spec.required_frame_ids if frame_id not in present_frame_ids]
        missing_field_pairs: list[tuple[str, str]] = []
        for frame_id in spec.required_frame_ids:
            frame = present_by_id.get(frame_id)
            for field_name in spec.required_fields:
                if frame is not None and not frame.fields.get(field_name):
                    missing_field_pairs.append((frame_id, field_name))
        complete = not missing_frame_ids and not missing_field_pairs and required_frame_set
        return CoverageReport(
            spec_id=spec.spec_id,
            required_frame_ids=list(spec.required_frame_ids),
            required_fields=list(spec.required_fields),
            present_frame_ids=present_frame_ids,
            field_pairs=field_pairs,
            missing_frame_ids=missing_frame_ids,
            missing_field_pairs=missing_field_pairs,
            complete=bool(complete),
            frame_count=len(observation.frames),
        )

    @staticmethod
    def _union_observation(members: Sequence[StackObservation]) -> StackObservation:
        merged: dict[str, StackFrame] = {}
        for observation in members:
            for frame in observation.frames:
                existing = merged.get(frame.frame_id)
                if existing is None:
                    merged[frame.frame_id] = StackFrame(
                        frame_id=frame.frame_id,
                        order=frame.order,
                        fields=dict(frame.fields),
                    )
                else:
                    for name, value in frame.fields.items():
                        existing.fields.setdefault(name, value)
        frames = sorted(merged.values(), key=lambda frame: (frame.order, frame.frame_id))
        return StackObservation(
            observation_id="__lineage_union__",
            stack_ref=members[0].stack_ref if members else "",
            origin_session_id=members[0].origin_session_id if members else "",
            frames=frames,
        )

    # ------------------------------------------------------------------ #
    # Reports
    # ------------------------------------------------------------------ #

    def lineage_report(self, root_observation_id: str) -> LineageReport:
        """Build the admission view for one provenance lineage."""
        root = self.get_observation(root_observation_id)
        member_ids = self.lineage_member_ids(root_observation_id)
        members = [self.get_observation(observation_id) for observation_id in member_ids]
        spec = self._resolve_spec(root.stack_ref, root)
        root_coverage = self.coverage_for(root, spec)
        union_coverage = self.coverage_for(self._union_observation(members), spec)

        receipts: list[ReceiptView] = []
        placeholders = ",".join("?" for _ in member_ids)
        receipt_rows = self._conn.execute(
            f"SELECT receipt_id FROM receipt WHERE observation_id IN ({placeholders}) ORDER BY rowid",
            member_ids,
        ).fetchall()
        for receipt_row in receipt_rows:
            receipt = self.get_receipt(str(receipt_row["receipt_id"]))
            observation = self.get_observation(receipt.observation_id)
            archive = self.get_archive(receipt.archive_id)
            receipts.append(
                ReceiptView(
                    receipt=receipt,
                    archive_name=archive.name if archive is not None else None,
                    observation_id=observation.observation_id,
                    observation_kind=observation.kind,
                    frame_count=len(observation.frames),
                    content_digest=observation.fingerprint(),
                    coverage=self.coverage_for(observation, spec),
                )
            )

        leg_rows = self._conn.execute(
            "SELECT forward_id FROM forwarding "
            f"WHERE source_observation_id IN ({placeholders}) "
            f"OR target_observation_id IN ({placeholders}) ORDER BY rowid",
            [*member_ids, *member_ids],
        ).fetchall()
        legs = [self.get_forward(str(row["forward_id"])) for row in leg_rows]
        dispatch_ids = sorted({leg.dispatch_id for leg in legs if leg.dispatch_id})
        origin_sessions = sorted({member.origin_session_id for member in members})
        session = self.get_session(root.origin_session_id)

        return LineageReport(
            root_observation_id=root.observation_id,
            stack_ref=root.stack_ref,
            origin_session_id=root.origin_session_id,
            session_label=session.label if session is not None else None,
            dispatch_ids=dispatch_ids,
            member_observation_ids=member_ids,
            forwarding_legs=legs,
            receipts=receipts,
            independent_witness_count=len(origin_sessions),
            root_coverage=root_coverage,
            coverage=union_coverage,
            complete=union_coverage.complete,
        )

    def lineage_reports(self) -> list[LineageReport]:
        """Build reports for every root lineage."""
        return [self.lineage_report(root_id) for root_id in self.lineage_root_ids()]

    def lineage_for_stack_ref(self, stack_ref: str) -> LineageReport | None:
        """Return the lineage whose root carries the given business stack ref."""
        row = self._conn.execute(
            "SELECT observation_id FROM observation "
            "WHERE stack_ref = ? AND parent_observation_id IS NULL ORDER BY rowid LIMIT 1",
            (stack_ref,),
        ).fetchone()
        if row is None:
            return None
        return self.lineage_report(str(row["observation_id"]))

    def content_groups(self) -> list[ContentGroup]:
        """Group observations by content fingerprint without merging sources."""
        by_digest: dict[str, list[StackObservation]] = {}
        for observation_id in self.list_observation_ids():
            observation = self.get_observation(observation_id)
            by_digest.setdefault(observation.fingerprint(), []).append(observation)
        complete_roots = {lineage.root_observation_id: lineage.complete for lineage in self.lineage_reports()}
        groups: list[ContentGroup] = []
        for digest, observations in by_digest.items():
            root_ids = sorted({self.root_observation_id(obs.observation_id) for obs in observations})
            origin_sessions = sorted({obs.origin_session_id for obs in observations})
            receipt_ids = sorted(
                receipt.receipt_id
                for obs in observations
                for receipt in self._receipts_for_observation(obs.observation_id)
            )
            groups.append(
                ContentGroup(
                    content_digest=digest,
                    frame_count=len(observations[0].frames),
                    observation_ids=sorted(obs.observation_id for obs in observations),
                    lineage_root_ids=root_ids,
                    origin_session_ids=origin_sessions,
                    receipt_ids=receipt_ids,
                    complete_lineage_ids=sorted(root_id for root_id in root_ids if complete_roots.get(root_id)),
                    independent_witness_count=len(origin_sessions),
                )
            )
        return sorted(groups, key=lambda group: group.content_digest)

    def naive_corroboration_count(self, stack_ref: str) -> int:
        """Count receipts attached to a stack ref: the inflated report metric."""
        row = self._conn.execute(
            "SELECT COUNT(*) AS count FROM receipt r "
            "JOIN observation o ON o.observation_id = r.observation_id "
            "WHERE o.stack_ref = ?",
            (stack_ref,),
        ).fetchone()
        return int(row["count"])

    def overview(self) -> dict[str, int]:
        """Return table counts for the whole backend."""

        def count(table: str) -> int:
            row = self._conn.execute(f"SELECT COUNT(*) AS count FROM {table}").fetchone()
            return int(row["count"])

        return {
            "sessions": count("session"),
            "archives": count("archive"),
            "coverage_specs": count("coverage_spec"),
            "observations": count("observation"),
            "original_observations": self._count_where("observation", "kind = 'original'"),
            "copy_observations": self._count_where("observation", "kind = 'copy'"),
            "frames": count("frame"),
            "forwarding_legs": count("forwarding"),
            "receipts": count("receipt"),
            "lineages": len(self.lineage_root_ids()),
        }

    def _count_where(self, table: str, where: str) -> int:
        row = self._conn.execute(f"SELECT COUNT(*) AS count FROM {table} WHERE {where}").fetchone()
        return int(row["count"])

    def admission_report(self) -> AdmissionReport:
        """Build the full admission report (counts, lineages, content groups)."""
        lineages = self.lineage_reports()
        groups = self.content_groups()
        counts = self.overview()
        counts["independent_sources"] = len({lineage.origin_session_id for lineage in lineages})
        counts["complete_stack_lineages"] = sum(1 for lineage in lineages if lineage.complete)
        counts["content_groups"] = len(groups)
        return AdmissionReport(counts=counts, lineages=lineages, content_groups=groups)

    # ------------------------------------------------------------------ #
    # Traceability and graph export
    # ------------------------------------------------------------------ #

    def trace_receipt(self, receipt_id: str) -> ProvenanceTrace:
        """Trace a receipt back through its forwarding registry to a session."""
        receipt = self.get_receipt(receipt_id)
        archive = self.get_archive(receipt.archive_id)
        target_observation = self.get_observation(receipt.observation_id)
        root_id = self.root_observation_id(target_observation.observation_id)
        root = self.get_observation(root_id)
        session = self.get_session(root.origin_session_id)
        spec = self._resolve_spec(root.stack_ref, root)

        nodes: list[TraceNode] = []
        edges: list[GraphEdge] = []
        path: list[str] = []

        session_label = session.label if session is not None and session.label else root.origin_session_id
        nodes.append(
            TraceNode(
                root.origin_session_id,
                NodeKind.SESSION.value,
                f"原会话 {session_label}",
                {"label": session.label if session is not None else None},
            )
        )
        path.append(f"原会话 {root.origin_session_id}（{session_label}）")

        nodes.append(
            TraceNode(
                root.observation_id,
                NodeKind.OBSERVATION.value,
                f"原始栈观察 {root.observation_id}",
                {
                    "stack_ref": root.stack_ref,
                    "frame_count": len(root.frames),
                    "content_digest": root.fingerprint(),
                },
            )
        )
        edges.append(GraphEdge(root.origin_session_id, root.observation_id, EdgeKind.PRODUCED.value, {}))
        path.append(
            f"产出原始栈观察 {root.observation_id}：业务栈标识 {root.stack_ref}，"
            f"实际 {len(root.frames)} 帧，内容指纹 {root.fingerprint()[:12]}"
        )

        chain = [target_observation]
        current = target_observation
        seen = {target_observation.observation_id}
        while current.parent_observation_id is not None:
            parent = self.get_observation(current.parent_observation_id)
            chain.append(parent)
            if parent.observation_id in seen:
                break
            seen.add(parent.observation_id)
            current = parent
        chain.reverse()

        for child in chain[1:]:
            preferred = receipt.forward_id if child.observation_id == target_observation.observation_id else None
            leg = self._forward_into(child.observation_id, preferred_forward_id=preferred)
            nodes.append(
                TraceNode(
                    child.observation_id,
                    NodeKind.OBSERVATION.value,
                    f"栈观察抄件 {child.observation_id}",
                    {
                        "stack_ref": child.stack_ref,
                        "kind": child.kind,
                        "frame_count": len(child.frames),
                        "content_digest": child.fingerprint(),
                    },
                )
            )
            coverage = self.coverage_for(child, spec)
            if leg is not None:
                edges.append(
                    GraphEdge(
                        leg.source_observation_id,
                        child.observation_id,
                        EdgeKind.FORWARDED.value,
                        {
                            "forward_id": leg.forward_id,
                            "dispatch_id": leg.dispatch_id,
                            "target_archive_id": leg.target_archive_id,
                            "forwarded_at": leg.forwarded_at,
                            "note": leg.note,
                        },
                    )
                )
                leg_archive = self.get_archive(leg.target_archive_id)
                archive_label = (
                    leg_archive.name if leg_archive is not None and leg_archive.name else leg.target_archive_id
                )
                if coverage.complete:
                    coverage_note = f"实际覆盖 {coverage.frame_count} 帧，必需字段齐全"
                else:
                    deficits: list[str] = []
                    if coverage.missing_frame_ids:
                        deficits.append("缺帧 " + ",".join(coverage.missing_frame_ids))
                    if coverage.missing_field_pairs:
                        missing_fields = ",".join(
                            f"{frame_id}.{field_name}" for frame_id, field_name in coverage.missing_field_pairs
                        )
                        deficits.append(f"缺字段 {missing_fields}")
                    coverage_note = f"实际 {len(coverage.present_frame_ids)} 帧；" + "；".join(deficits)
                path.append(
                    f"转发登记 {leg.forward_id}（分发 {leg.dispatch_id}）："
                    f"{leg.source_observation_id} → 抄件 {child.observation_id}，"
                    f"送达归档 {archive_label}；{coverage_note}"
                )
            else:
                edges.append(
                    GraphEdge(
                        child.parent_observation_id or root.observation_id,
                        child.observation_id,
                        EdgeKind.FORWARDED.value,
                        {"via": "parent_link"},
                    )
                )
                path.append(f"转发链（无登记腿）：{child.parent_observation_id} → 抄件 {child.observation_id}")

        archive_id = archive.archive_id if archive is not None else receipt.archive_id
        archive_label = archive.name if archive is not None and archive.name else archive_id
        nodes.append(
            TraceNode(
                archive_id,
                NodeKind.ARCHIVE.value,
                f"归档 {archive_label}",
                {"name": archive.name if archive is not None else None},
            )
        )
        nodes.append(
            TraceNode(
                receipt.receipt_id,
                NodeKind.RECEIPT.value,
                f"收件凭据 {receipt.receipt_id}",
                {
                    "credential": receipt.credential,
                    "received_at": receipt.received_at,
                    "forward_id": receipt.forward_id,
                },
            )
        )
        edges.append(GraphEdge(archive_id, receipt.receipt_id, EdgeKind.RECEIVED.value, {}))
        edges.append(
            GraphEdge(
                receipt.receipt_id,
                receipt.observation_id,
                EdgeKind.ACKNOWLEDGES.value,
                {"credential": receipt.credential},
            )
        )
        path.append(
            f"归档 {archive_label} 签收并出具自己的收件凭据 {receipt.receipt_id}"
            f"（凭证 {receipt.credential}，收件时间 {receipt.received_at}）"
        )

        return ProvenanceTrace(
            start_receipt_id=receipt_id,
            root_observation_id=root_id,
            origin_session_id=root.origin_session_id,
            nodes=nodes,
            edges=edges,
            path=path,
        )

    def graph(self) -> dict[str, Any]:
        """Export the full traceable observation graph as nodes and edges."""
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []

        for session in self._conn.execute("SELECT * FROM session ORDER BY rowid"):
            nodes.append(
                {
                    "id": session["session_id"],
                    "kind": NodeKind.SESSION.value,
                    "label": session["label"] or session["session_id"],
                    "attrs": {"created_at": session["created_at"]},
                }
            )
        for archive in self._conn.execute("SELECT * FROM archive ORDER BY rowid"):
            nodes.append(
                {
                    "id": archive["archive_id"],
                    "kind": NodeKind.ARCHIVE.value,
                    "label": archive["name"] or archive["archive_id"],
                    "attrs": {"created_at": archive["created_at"]},
                }
            )
        for row in self._conn.execute("SELECT * FROM observation ORDER BY rowid"):
            nodes.append(
                {
                    "id": row["observation_id"],
                    "kind": NodeKind.OBSERVATION.value,
                    "label": f"{row['kind']} observation {row['observation_id']}",
                    "attrs": {
                        "stack_ref": row["stack_ref"],
                        "origin_session_id": row["origin_session_id"],
                        "parent_observation_id": row["parent_observation_id"],
                        "frame_count": row["frame_count"],
                        "content_digest": row["content_digest"],
                        "created_at": row["created_at"],
                    },
                }
            )
        for row in self._conn.execute("SELECT * FROM receipt ORDER BY rowid"):
            nodes.append(
                {
                    "id": row["receipt_id"],
                    "kind": NodeKind.RECEIPT.value,
                    "label": f"receipt {row['receipt_id']}",
                    "attrs": {
                        "archive_id": row["archive_id"],
                        "observation_id": row["observation_id"],
                        "forward_id": row["forward_id"],
                        "credential": row["credential"],
                        "received_at": row["received_at"],
                    },
                }
            )

        for row in self._conn.execute(
            "SELECT observation_id, origin_session_id FROM observation WHERE parent_observation_id IS NULL"
        ):
            edges.append(
                {
                    "source": row["origin_session_id"],
                    "target": row["observation_id"],
                    "kind": EdgeKind.PRODUCED.value,
                    "attrs": {},
                }
            )
        for row in self._conn.execute("SELECT * FROM forwarding ORDER BY rowid"):
            if row["target_observation_id"] is not None:
                edges.append(
                    {
                        "source": row["source_observation_id"],
                        "target": row["target_observation_id"],
                        "kind": EdgeKind.FORWARDED.value,
                        "attrs": {
                            "forward_id": row["forward_id"],
                            "dispatch_id": row["dispatch_id"],
                            "target_archive_id": row["target_archive_id"],
                            "forwarded_at": row["forwarded_at"],
                            "note": row["note"],
                        },
                    }
                )
        for row in self._conn.execute("SELECT * FROM receipt ORDER BY rowid"):
            edges.append(
                {
                    "source": row["archive_id"],
                    "target": row["receipt_id"],
                    "kind": EdgeKind.RECEIVED.value,
                    "attrs": {"received_at": row["received_at"]},
                }
            )
            edges.append(
                {
                    "source": row["receipt_id"],
                    "target": row["observation_id"],
                    "kind": EdgeKind.ACKNOWLEDGES.value,
                    "attrs": {"credential": row["credential"]},
                }
            )

        return {"nodes": nodes, "edges": edges}
