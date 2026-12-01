"""Append-only, hash-chained responsibility ledger (历史账).

The ledger records every state transition of an approval package:
registration of revisions, archived COSE packages, issued old-document
receipts (旧件回单), rollback/resend events, roster corrections and final
closure.  Entries are never mutated; each entry binds the previous entry
hash, so any tampering with the JSONL archive is detectable offline.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from .canonical import canonical_bytes, sha256_hex

GENESIS_HASH = "0" * 64


@dataclass
class LedgerEvent:
    seq: int
    timestamp: str
    event_type: str
    data: dict[str, Any]
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "data": self.data,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "LedgerEvent":
        return cls(
            seq=int(raw["seq"]),
            timestamp=str(raw["timestamp"]),
            event_type=str(raw["event_type"]),
            data=dict(raw.get("data") or {}),
            prev_hash=str(raw.get("prev_hash", GENESIS_HASH)),
            entry_hash=str(raw.get("entry_hash", "")),
        )


def compute_entry_hash(seq: int, timestamp: str, event_type: str,
                      data: dict[str, Any], prev_hash: str) -> str:
    body = {
        "seq": seq,
        "timestamp": timestamp,
        "event_type": event_type,
        "data": data,
        "prev_hash": prev_hash,
    }
    return sha256_hex(canonical_bytes(body))


class HashChainLedger:
    """In-memory append-only ledger with optional JSONL persistence."""

    def __init__(self, events: Optional[Iterable[LedgerEvent]] = None,
                 path: Optional[Path | str] = None):
        self._events: list[LedgerEvent] = list(events) if events else []
        self.path = Path(path) if path is not None else None

    @property
    def events(self) -> list[LedgerEvent]:
        return list(self._events)

    def __len__(self) -> int:
        return len(self._events)

    def append(self, event_type: str, data: dict[str, Any],
               timestamp: Optional[str] = None) -> LedgerEvent:
        """Append a new event and chain it to the previous head."""
        seq = len(self._events) + 1
        ts = timestamp or time.strftime("%Y-%m-%dT%H:%M:%S%z")
        prev_hash = self._events[-1].entry_hash if self._events else GENESIS_HASH
        entry_hash = compute_entry_hash(seq, ts, event_type, data, prev_hash)
        event = LedgerEvent(seq=seq, timestamp=ts, event_type=event_type,
                            data=dict(data), prev_hash=prev_hash,
                            entry_hash=entry_hash)
        self._events.append(event)
        return event

    def find(self, event_type: str) -> list[LedgerEvent]:
        return [e for e in self._events if e.event_type == event_type]

    def find_one(self, event_type: str) -> Optional[LedgerEvent]:
        matches = self.find(event_type)
        return matches[-1] if matches else None

    def verify_chain(self) -> tuple[bool, Optional[int], Optional[str]]:
        """Recompute every hash and link. Returns ``(ok, broken_seq, error)``."""
        prev_hash = GENESIS_HASH
        expected_seq = 1
        for event in self._events:
            if event.seq != expected_seq:
                return False, event.seq, f"sequence gap: expected {expected_seq}"
            if event.prev_hash != prev_hash:
                return False, event.seq, "prev_hash link mismatch"
            recomputed = compute_entry_hash(
                event.seq, event.timestamp, event.event_type,
                event.data, event.prev_hash,
            )
            if recomputed != event.entry_hash:
                return False, event.seq, "entry_hash mismatch (tampered event)"
            prev_hash = event.entry_hash
            expected_seq += 1
        return True, None, None

    def save_jsonl(self, path: Optional[Path | str] = None) -> Path:
        target = Path(path) if path is not None else self.path
        if target is None:
            raise ValueError("No ledger path configured")
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8") as handle:
            for event in self._events:
                handle.write(json.dumps(event.to_dict(), ensure_ascii=False,
                                        sort_keys=True) + "\n")
        self.path = target
        return target

    @classmethod
    def load_jsonl(cls, path: Path | str) -> "HashChainLedger":
        target = Path(path)
        events: list[LedgerEvent] = []
        with target.open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(LedgerEvent.from_dict(json.loads(line)))
                except (json.JSONDecodeError, KeyError, ValueError) as exc:
                    raise ValueError(
                        f"Malformed ledger line {line_number}: {exc}") from exc
        ledger = cls(events=events, path=target)
        return ledger

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for event in self._events:
            counts[event.event_type] = counts.get(event.event_type, 0) + 1
        ok, broken_seq, error = self.verify_chain()
        return {
            "event_count": len(self._events),
            "event_types": counts,
            "chain_ok": ok,
            "broken_seq": broken_seq,
            "error": error,
            "head_hash": self._events[-1].entry_hash if self._events else GENESIS_HASH,
        }
