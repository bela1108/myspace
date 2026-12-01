"""Explicit gateway mapping events: loading, validation and window lookup.

Mapping events are the *proof substrate* for cross-point merging.  Packet
sequence similarity is used only as corroboration; a merge is never allowed
without a mapping event whose endpoints and validity window match.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from .models import Endpoint, MappingEvent


class MappingLoadError(ValueError):
    """Raised when a mapping event file cannot be parsed or validated."""


def load_mapping_events(path: str | Path) -> List[MappingEvent]:
    """Load mapping events from JSONL (one event per line) or a JSON list."""
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    events: List[MappingEvent] = []
    stripped = text.strip()
    if stripped.startswith("["):
        try:
            records = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise MappingLoadError(f"invalid JSON mapping file {path}: {exc}") from exc
        if not isinstance(records, list):
            raise MappingLoadError(f"mapping file {path} must contain a JSON list")
        for record in records:
            events.append(MappingEvent.from_dict(record))
    else:
        for line_number, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise MappingLoadError(
                    f"invalid JSON on line {line_number} of {path}: {exc}"
                ) from exc
            try:
                events.append(MappingEvent.from_dict(record))
            except (KeyError, TypeError, ValueError) as exc:
                raise MappingLoadError(
                    f"invalid mapping event on line {line_number} of {path}: {exc}"
                ) from exc
    events.sort(key=lambda event: (event.timestamp, event.event_id))
    return events


def write_mapping_events(path: str | Path, events: Iterable[MappingEvent]) -> Path:
    """Write mapping events as JSONL (deterministic key order)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for event in sorted(events, key=lambda item: (item.timestamp, item.event_id)):
            handle.write(json.dumps(event.to_dict(), ensure_ascii=False, sort_keys=True))
            handle.write("\n")
    return path


class MappingIndex:
    """Index mapping events by every mapped endpoint they mention.

    Lookup is exact on ``(ip, port)`` for complete endpoints.  Events with
    missing ports are kept separately and only match at IP granularity, which
    the correlator treats as *unproven* rather than as a proven translation.
    """

    def __init__(self, events: Iterable[MappingEvent]):
        self.events: List[MappingEvent] = list(events)
        self._by_endpoint: Dict[Tuple[str, int], List[MappingEvent]] = {}
        self._incomplete: List[MappingEvent] = []
        for event in self.events:
            if not event.endpoints_complete():
                self._incomplete.append(event)
            for endpoint, role in ((event.inside, "inside"), (event.outside, "outside")):
                if endpoint.complete():
                    self._by_endpoint.setdefault(endpoint.key(), []).append(event)
        for bucket in self._by_endpoint.values():
            bucket.sort(key=lambda item: item.valid_from)

    def candidates_for_endpoint(
        self, ip: str, port: int
    ) -> List[Tuple[MappingEvent, str]]:
        """Return ``(event, role)`` where role is 'inside' or 'outside'."""
        matches: List[Tuple[MappingEvent, str]] = []
        for event in self._by_endpoint.get((ip, port), []):
            if event.inside.key() == (ip, port):
                matches.append((event, "inside"))
            if event.outside.key() == (ip, port):
                matches.append((event, "outside"))
        return matches

    def incomplete_for_ip(self, ip: str) -> List[MappingEvent]:
        return [
            event
            for event in self._incomplete
            if event.inside.ip == ip or event.outside.ip == ip
        ]

    def resolve_translation(
        self,
        client: Endpoint,
        start_ts: float,
        end_ts: float,
    ) -> Optional[Tuple[MappingEvent, Endpoint, str]]:
        """Find a complete mapping that translates ``client`` during the interval.

        Returns ``(event, translated_endpoint, matched_role)`` where
        ``matched_role`` is the role of ``client`` in the event.  Only events
        whose validity window covers the whole incarnation interval qualify.
        """
        if not client.complete():
            return None
        best: Optional[Tuple[MappingEvent, Endpoint, str]] = None
        for event, role in self.candidates_for_endpoint(client.ip, client.port):
            if not event.endpoints_complete():
                continue
            if not event.covers_interval(start_ts, end_ts):
                continue
            translated = event.outside if role == "inside" else event.inside
            candidate = (event, translated, role)
            if best is None or event.valid_from > best[0].valid_from:
                best = candidate
        return best

    def find_event(self, event_id: str) -> Optional[MappingEvent]:
        for event in self.events:
            if event.event_id == event_id:
                return event
        return None
