from __future__ import annotations

import enum
from dataclasses import dataclass


class GapDirection(enum.Enum):
    """Which side of a causal-transfer reference fell into the ETL buffer gap.

    The two directions are tracked separately: a missing source means the
    origin of the causal chain still has to be backfilled, while a missing
    target means the continuation of the chain is unknown.
    """

    SOURCE = "source"
    TARGET = "target"


@dataclass(frozen=True)
class Event:
    """A single retained forensic event (e.g. from a kept ETL head/tail buffer)."""

    event_id: str
    activity_id: str
    seq: int
    timestamp: str
    kind: str
    summary: str


@dataclass(frozen=True)
class TransferRef:
    """An explicit causal-transfer reference carried by an evidence event.

    Links are only ever created from these references, never from temporal
    or buffer adjacency between events.
    """

    evidence_event_id: str
    source_activity_id: str
    target_activity_id: str
    note: str = ""


@dataclass(frozen=True)
class CaptureSpan:
    """Proof that capture was continuous over the sequence range [first_seq, last_seq].

    A span certifies that no events were lost inside the range; it never
    creates causal links by itself.
    """

    first_seq: int
    last_seq: int
    proof: str


@dataclass(frozen=True)
class CaptureGap:
    """A known discontinuity in the capture (e.g. the overwritten middle of the ETL buffer)."""

    first_seq: int
    last_seq: int
    reason: str
