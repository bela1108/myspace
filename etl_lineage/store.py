"""Offline query structure for ETL endpoint-forensics lineage.

Only the head and tail buffers of the ETL are retained, so causal-transfer
references may point into the overwritten middle gap. This module persists
events, explicit transfer references and capture-continuity proofs into
SQLite so they can be queried offline.

Design rules:

* Links exist only where an explicit reference exists. Adjacent events are
  never connected automatically.
* Same-activity ("same ID") succession is derived from the shared
  ``activity_id`` and is only an ordering; a :class:`CaptureSpan` may certify
  that the succession is complete, but never turns it into a causal edge.
* Missing sources and missing targets of transfer references are reported
  as two separate directions.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

from etl_lineage.model import CaptureGap, CaptureSpan, Event, GapDirection, TransferRef

SCHEMA = """
CREATE TABLE event (
    event_id    TEXT PRIMARY KEY,
    activity_id TEXT NOT NULL,
    seq         INTEGER NOT NULL,
    timestamp   TEXT NOT NULL,
    kind        TEXT NOT NULL,
    summary     TEXT NOT NULL
);
CREATE INDEX idx_event_activity ON event (activity_id, seq);

CREATE TABLE transfer_ref (
    ref_id              INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_event_id   TEXT NOT NULL REFERENCES event (event_id),
    source_activity_id  TEXT NOT NULL,
    target_activity_id  TEXT NOT NULL,
    note                TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_transfer_source ON transfer_ref (source_activity_id);
CREATE INDEX idx_transfer_target ON transfer_ref (target_activity_id);

CREATE TABLE capture_span (
    span_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    first_seq   INTEGER NOT NULL,
    last_seq    INTEGER NOT NULL,
    proof       TEXT NOT NULL
);

CREATE TABLE capture_gap (
    gap_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    first_seq   INTEGER NOT NULL,
    last_seq    INTEGER NOT NULL,
    reason      TEXT NOT NULL
);

CREATE VIEW pending_source AS
    SELECT  tr.ref_id,
            tr.evidence_event_id,
            tr.source_activity_id AS missing_activity_id,
            tr.target_activity_id AS present_activity_id
    FROM    transfer_ref tr
    WHERE   NOT EXISTS (SELECT 1 FROM event e WHERE e.activity_id = tr.source_activity_id);

CREATE VIEW pending_target AS
    SELECT  tr.ref_id,
            tr.evidence_event_id,
            tr.target_activity_id AS missing_activity_id,
            tr.source_activity_id AS present_activity_id
    FROM    transfer_ref tr
    WHERE   NOT EXISTS (SELECT 1 FROM event e WHERE e.activity_id = tr.target_activity_id);
"""


@dataclass(frozen=True)
class PendingRef:
    """A transfer reference whose source or target activity fell into the gap."""

    ref_id: int
    evidence_event_id: str
    direction: GapDirection
    missing_activity_id: str
    present_activity_id: str


@dataclass(frozen=True)
class SameActivityHop:
    """One step of same-ID succession; ``continuous`` comes from a CaptureSpan."""

    from_event: Event
    to_event: Event
    continuous: bool


@dataclass(frozen=True)
class TransferHop:
    """A causal-transfer edge between two activities."""

    ref_id: int
    ref: TransferRef
    resolved: bool
    pending: GapDirection | None


@dataclass
class ActivitySegment:
    """All retained events of one activity, in capture order."""

    activity_id: str
    events: list[Event]
    hops: list[SameActivityHop] = field(default_factory=list)

    @property
    def present(self) -> bool:
        return bool(self.events)


@dataclass
class Trace:
    """An offline causal path: activity segments joined by explicit transfer hops."""

    start_event_id: str
    segments: list[ActivitySegment]
    hops: list[TransferHop]

    @property
    def defects(self) -> list[str]:
        defects: list[str] = []
        for hop in self.hops:
            if hop.pending is GapDirection.SOURCE:
                defects.append(f"pending source: activity {hop.ref.source_activity_id}")
            elif hop.pending is GapDirection.TARGET:
                defects.append(f"pending target: activity {hop.ref.target_activity_id}")
        for segment in self.segments:
            for hop in segment.hops:
                if not hop.continuous:
                    defects.append(
                        f"unproven capture continuity: activity {segment.activity_id} "
                        f"seq {hop.from_event.seq}->{hop.to_event.seq}"
                    )
        return defects

    @property
    def determined(self) -> bool:
        return not self.defects


def _row_to_event(row: sqlite3.Row) -> Event:
    return Event(
        event_id=row["event_id"],
        activity_id=row["activity_id"],
        seq=row["seq"],
        timestamp=row["timestamp"],
        kind=row["kind"],
        summary=row["summary"],
    )


def _row_to_transfer(row: sqlite3.Row) -> TransferRef:
    return TransferRef(
        evidence_event_id=row["evidence_event_id"],
        source_activity_id=row["source_activity_id"],
        target_activity_id=row["target_activity_id"],
        note=row["note"],
    )


class LineageStore:
    """SQLite-backed offline store for events, transfer refs and capture proofs."""

    def __init__(self, path: str | Path = ":memory:") -> None:
        self._db = sqlite3.connect(str(path))
        self._db.row_factory = sqlite3.Row
        self._db.executescript(SCHEMA)

    @classmethod
    def build(
        cls,
        path: str | Path = ":memory:",
        *,
        events: list[Event],
        transfers: list[TransferRef],
        spans: list[CaptureSpan],
        gaps: list[CaptureGap] | None = None,
    ) -> LineageStore:
        store = cls(path)
        for event in events:
            store.add_event(event)
        for transfer in transfers:
            store.add_transfer(transfer)
        for span in spans:
            store.add_span(span)
        for gap in gaps or []:
            store.add_gap(gap)
        store._db.commit()
        return store

    def close(self) -> None:
        self._db.close()

    # -- ingestion ---------------------------------------------------------

    def add_event(self, event: Event) -> None:
        self._db.execute(
            "INSERT INTO event (event_id, activity_id, seq, timestamp, kind, summary)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (event.event_id, event.activity_id, event.seq, event.timestamp, event.kind, event.summary),
        )

    def add_transfer(self, transfer: TransferRef) -> None:
        self._db.execute(
            "INSERT INTO transfer_ref (evidence_event_id, source_activity_id, target_activity_id, note)"
            " VALUES (?, ?, ?, ?)",
            (
                transfer.evidence_event_id,
                transfer.source_activity_id,
                transfer.target_activity_id,
                transfer.note,
            ),
        )

    def add_span(self, span: CaptureSpan) -> None:
        self._db.execute(
            "INSERT INTO capture_span (first_seq, last_seq, proof) VALUES (?, ?, ?)",
            (span.first_seq, span.last_seq, span.proof),
        )

    def add_gap(self, gap: CaptureGap) -> None:
        self._db.execute(
            "INSERT INTO capture_gap (first_seq, last_seq, reason) VALUES (?, ?, ?)",
            (gap.first_seq, gap.last_seq, gap.reason),
        )

    # -- basic lookups -----------------------------------------------------

    def get_event(self, event_id: str) -> Event:
        row = self._db.execute("SELECT * FROM event WHERE event_id = ?", (event_id,)).fetchone()
        if row is None:
            raise KeyError(f"unknown event: {event_id}")
        return _row_to_event(row)

    def activity_present(self, activity_id: str) -> bool:
        row = self._db.execute(
            "SELECT 1 FROM event WHERE activity_id = ? LIMIT 1", (activity_id,)
        ).fetchone()
        return row is not None

    def events_of_activity(self, activity_id: str) -> list[Event]:
        rows = self._db.execute(
            "SELECT * FROM event WHERE activity_id = ? ORDER BY seq", (activity_id,)
        ).fetchall()
        return [_row_to_event(row) for row in rows]

    def same_activity_events(self, event_id: str) -> list[Event]:
        """The other retained observations carrying the same activity ID."""
        event = self.get_event(event_id)
        return [other for other in self.events_of_activity(event.activity_id) if other.event_id != event_id]

    def is_continuous(self, seq_a: int, seq_b: int) -> bool:
        """True iff a capture-continuity proof covers both sequence numbers."""
        low, high = min(seq_a, seq_b), max(seq_a, seq_b)
        row = self._db.execute(
            "SELECT 1 FROM capture_span WHERE first_seq <= ? AND last_seq >= ? LIMIT 1",
            (low, high),
        ).fetchone()
        return row is not None

    def known_gaps(self) -> list[CaptureGap]:
        rows = self._db.execute("SELECT * FROM capture_gap ORDER BY first_seq").fetchall()
        return [CaptureGap(first_seq=row["first_seq"], last_seq=row["last_seq"], reason=row["reason"]) for row in rows]

    # -- explicit transfer references --------------------------------------

    def outgoing_transfers(self, activity_id: str) -> list[tuple[int, TransferRef]]:
        rows = self._db.execute(
            "SELECT * FROM transfer_ref WHERE source_activity_id = ? ORDER BY ref_id", (activity_id,)
        ).fetchall()
        return [(row["ref_id"], _row_to_transfer(row)) for row in rows]

    def incoming_transfers(self, activity_id: str) -> list[tuple[int, TransferRef]]:
        rows = self._db.execute(
            "SELECT * FROM transfer_ref WHERE target_activity_id = ? ORDER BY ref_id", (activity_id,)
        ).fetchall()
        return [(row["ref_id"], _row_to_transfer(row)) for row in rows]

    def pending(self, direction: GapDirection) -> list[PendingRef]:
        """Dangling references for exactly one direction (source or target)."""
        view = "pending_source" if direction is GapDirection.SOURCE else "pending_target"
        rows = self._db.execute(f"SELECT * FROM {view} ORDER BY ref_id").fetchall()
        return [
            PendingRef(
                ref_id=row["ref_id"],
                evidence_event_id=row["evidence_event_id"],
                direction=direction,
                missing_activity_id=row["missing_activity_id"],
                present_activity_id=row["present_activity_id"],
            )
            for row in rows
        ]

    # -- path tracing ------------------------------------------------------

    def _segment(self, activity_id: str) -> ActivitySegment:
        events = self.events_of_activity(activity_id)
        hops = [
            SameActivityHop(
                from_event=previous,
                to_event=current,
                continuous=self.is_continuous(previous.seq, current.seq),
            )
            for previous, current in zip(events, events[1:])
        ]
        return ActivitySegment(activity_id=activity_id, events=events, hops=hops)

    def trace(self, event_id: str) -> Trace:
        """Walk the causal path through an event, in both directions.

        Only explicit transfer references are followed; temporal or buffer
        adjacency between events of different activities never creates a hop.
        Unresolvable references are kept in the path as pending segments.
        """
        start = self.get_event(event_id)
        seen = {start.activity_id}

        back_hops: list[TransferHop] = []
        activity_id = start.activity_id
        while True:
            incoming = self.incoming_transfers(activity_id)
            if not incoming:
                break
            ref_id, ref = incoming[0]
            present = self.activity_present(ref.source_activity_id)
            back_hops.append(
                TransferHop(
                    ref_id=ref_id,
                    ref=ref,
                    resolved=present,
                    pending=None if present else GapDirection.SOURCE,
                )
            )
            if not present or ref.source_activity_id in seen:
                break
            activity_id = ref.source_activity_id
            seen.add(activity_id)

        forward_hops: list[TransferHop] = []
        activity_id = start.activity_id
        while True:
            outgoing = self.outgoing_transfers(activity_id)
            if not outgoing:
                break
            ref_id, ref = outgoing[0]
            present = self.activity_present(ref.target_activity_id)
            forward_hops.append(
                TransferHop(
                    ref_id=ref_id,
                    ref=ref,
                    resolved=present,
                    pending=None if present else GapDirection.TARGET,
                )
            )
            if not present or ref.target_activity_id in seen:
                break
            activity_id = ref.target_activity_id
            seen.add(activity_id)

        ordered_hops = list(reversed(back_hops)) + forward_hops
        ordered_activities = (
            [hop.ref.source_activity_id for hop in reversed(back_hops)]
            + [start.activity_id]
            + [hop.ref.target_activity_id for hop in forward_hops]
        )
        return Trace(
            start_event_id=event_id,
            segments=[self._segment(activity_id) for activity_id in ordered_activities],
            hops=ordered_hops,
        )

