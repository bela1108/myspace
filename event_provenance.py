"""Provenance decision engine for Windows event records.

Distinguishes three independent evidence layers when attributing who
recorded a Windows event:

1. The provider's self-reported name (``Provider_Name``). A forwarded copy
   preserves the *original* provider name, so this layer never identifies
   the writer of record.
2. The writing channel evidence (``Channel``, ``EventRecordID``,
   ``Computer``, ``TimeCreated_SystemTime``) extracted from the EVTX record
   with dissect.eventlog. This is the only layer that proves where the
   record was written.
3. The collector record from external archive metadata, which states which
   collector or forwarding service ingested the event and which fields were
   retained.

Decision rules:

- A record whose channel evidence names a forwarding channel (for example
  ``ForwardedEvents``) or whose collector record marks it as forwarded is a
  forwarded copy; the writer of record is the forwarding service, not the
  provider named inside the event.
- A record with complete channel evidence on a direct channel is a local
  write by the event log service on ``Computer``.
- An archive entry that only retained serialized fields (the translated
  message text) carries no channel evidence and can never prove a local
  write.
- The same translated message may appear as two independent observations
  (for example a forwarded copy and a local write). Observations are only
  the same record when their full channel evidence matches.
- A report is signable only when its channel evidence is complete and
  consistent with the collector record.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any

from dissect.eventlog.evtx import Evtx

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

# Channels written by the Windows Event Collector service when it stores
# events forwarded from other machines. Compared case-insensitively.
FORWARDING_CHANNELS = frozenset({"forwardedevents"})


class Provenance(str, Enum):
    """Who wrote the record, as decided from the available evidence."""

    LOCAL_WRITE = "local_write"
    FORWARDED_COPY = "forwarded_copy"
    SERIALIZED_ONLY = "serialized_only"
    CONFLICT = "conflict"


def normalize_message(message: str | None) -> str:
    """Normalize translated message text for cross-source comparison."""
    if not message:
        return ""
    return " ".join(str(message).split())


@dataclass(frozen=True)
class ChannelEvidence:
    """Evidence of where a record was written, from the EVTX System section."""

    channel: str | None = None
    event_record_id: int | None = None
    computer: str | None = None
    system_time: str | None = None

    @property
    def complete(self) -> bool:
        """Complete channel evidence requires channel, record id and computer."""
        return bool(self.channel) and self.event_record_id is not None and bool(self.computer)

    @property
    def forwarded(self) -> bool:
        """Whether the writing channel is a forwarding channel."""
        return bool(self.channel) and self.channel.lower() in FORWARDING_CHANNELS

    def identity(self) -> tuple[str | None, int | None, str | None]:
        """Identity of the written record: two records match only if all three match."""
        return (self.channel, self.event_record_id, self.computer)


@dataclass(frozen=True)
class CollectorRecord:
    """External archive metadata describing how an event was collected."""

    collector: str | None = None
    forwarded: bool | None = None
    retained_fields: frozenset = frozenset()


@dataclass
class Observation:
    """A single observation of an event, from an EVTX file or archive metadata."""

    source: str
    message: str | None = None
    provider_name: str | None = None
    evidence: ChannelEvidence = field(default_factory=ChannelEvidence)
    collector: CollectorRecord | None = None

    @property
    def serialized_only(self) -> bool:
        """Whether only serialized (translated text) fields were retained."""
        return not self.evidence.channel and self.evidence.event_record_id is None


@dataclass
class Attribution:
    """Provenance decision for a single observation."""

    observation: Observation
    provenance: Provenance
    writer: str
    signable: bool
    reasons: list = field(default_factory=list)


def classify(observation: Observation) -> Attribution:
    """Decide the provenance of a single observation.

    The provider's self-reported name is recorded but never used as evidence
    of the writer: a forwarded copy keeps the original provider name.
    """
    evidence = observation.evidence
    collector = observation.collector
    reasons: list = []

    if observation.provider_name:
        reasons.append(
            f"provider self-reports as {observation.provider_name!r}; "
            "a self-reported name never identifies the writer of record"
        )

    if observation.serialized_only:
        reasons.append("only serialized translated text retained; cannot prove a local write")
        return Attribution(observation, Provenance.SERIALIZED_ONLY, "undetermined", False, reasons)

    if not evidence.complete:
        reasons.append("channel evidence incomplete (need channel, event record id and computer)")
        return Attribution(observation, Provenance.SERIALIZED_ONLY, "undetermined", False, reasons)

    collector_forwarded = collector.forwarded if collector else None
    if collector and collector.collector:
        reasons.append(f"collector record: {collector.collector}")

    if evidence.forwarded and collector_forwarded is False:
        reasons.append(
            f"channel {evidence.channel!r} is a forwarding channel but the collector record claims a local write"
        )
        return Attribution(observation, Provenance.CONFLICT, "undetermined", False, reasons)

    if not evidence.forwarded and collector_forwarded is True:
        reasons.append(
            f"channel {evidence.channel!r} is a direct channel but the collector record marks the event as forwarded"
        )
        return Attribution(observation, Provenance.CONFLICT, "undetermined", False, reasons)

    if evidence.forwarded or collector_forwarded:
        writer = collector.collector if collector and collector.collector else "windows event forwarding service"
        reasons.append(
            f"record landed via forwarding (channel {evidence.channel!r}); "
            f"writer of record is the forwarding service, original machine {evidence.computer!r}"
        )
        return Attribution(observation, Provenance.FORWARDED_COPY, writer, True, reasons)

    writer = f"local event log service on {evidence.computer}"
    reasons.append(
        f"complete channel evidence on direct channel {evidence.channel!r} "
        f"(record {evidence.event_record_id} on {evidence.computer})"
    )
    return Attribution(observation, Provenance.LOCAL_WRITE, writer, True, reasons)


def _rendered_message(record: Any) -> str | None:
    message = record.get("Message")
    if message:
        return str(message)
    data = record.get("Data")
    if isinstance(data, list):
        return " ".join(str(item) for item in data)
    if data:
        return str(data)
    return None


def _value(record: Any, key: str) -> Any:
    value = record.get(key)
    get = getattr(value, "get", None)
    if callable(get) and not isinstance(value, str):
        try:
            return get()
        except Exception:
            return value
    return value


def observations_from_evtx(path: str | Path) -> Iterator[Observation]:
    """Yield one observation per record in an EVTX file via dissect.eventlog."""
    path = Path(path)
    with path.open("rb") as fh:
        for record in Evtx(fh):
            system_time = _value(record, "TimeCreated_SystemTime")
            yield Observation(
                source=f"evtx:{path}",
                message=_rendered_message(record),
                provider_name=_value(record, "Provider_Name"),
                evidence=ChannelEvidence(
                    channel=_value(record, "Channel"),
                    event_record_id=_value(record, "EventRecordID"),
                    computer=_value(record, "Computer"),
                    system_time=system_time.isoformat() if system_time else None,
                ),
            )


def observations_from_archive(entries: Sequence, source: str = "archive") -> Iterator[Observation]:
    """Yield observations from external archive metadata entries.

    Each entry may carry ``message`` (translated text), ``provider_name``,
    ``channel``, ``event_record_id``, ``computer``, ``time_created`` plus the
    collector record fields ``collector``, ``forwarded`` and
    ``retained_fields``. An entry with only a message is a serialized-only
    observation.
    """
    for index, entry in enumerate(entries):
        collector = None
        if any(key in entry for key in ("collector", "forwarded", "retained_fields")):
            collector = CollectorRecord(
                collector=entry.get("collector"),
                forwarded=entry.get("forwarded"),
                retained_fields=frozenset(entry.get("retained_fields") or ()),
            )
        yield Observation(
            source=f"{source}[{index}]",
            message=entry.get("message"),
            provider_name=entry.get("provider_name"),
            evidence=ChannelEvidence(
                channel=entry.get("channel"),
                event_record_id=entry.get("event_record_id"),
                computer=entry.get("computer"),
                system_time=entry.get("time_created"),
            ),
            collector=collector,
        )


@dataclass
class MessageReport:
    """Provenance report for all observations of one translated message."""

    message: str
    attributions: list

    @property
    def signable(self) -> bool:
        """A report is signable only if every observation carries complete,
        consistent channel evidence."""
        return bool(self.attributions) and all(attribution.signable for attribution in self.attributions)

    def to_dict(self) -> dict:
        return {
            "message": self.message,
            "signable": self.signable,
            "observations": [
                {
                    "source": attribution.observation.source,
                    "provenance": attribution.provenance.value,
                    "writer": attribution.writer,
                    "provider_name": attribution.observation.provider_name,
                    "channel": attribution.observation.evidence.channel,
                    "event_record_id": attribution.observation.evidence.event_record_id,
                    "computer": attribution.observation.evidence.computer,
                    "signable": attribution.signable,
                    "reasons": attribution.reasons,
                }
                for attribution in self.attributions
            ],
        }


def build_report(observations: Sequence) -> list:
    """Group observations by translated message and attribute each one.

    The same message may be observed independently more than once (for
    example a forwarded copy and a local write). Observations with identical
    full channel evidence are the same record seen twice and are merged.
    """
    groups: dict = {}
    for observation in observations:
        groups.setdefault(normalize_message(observation.message), [])

    for observation in observations:
        key = normalize_message(observation.message)
        group = groups[key]
        if not observation.serialized_only and any(
            not other.serialized_only and other.evidence.identity() == observation.evidence.identity()
            for other in group
        ):
            continue
        group.append(observation)

    return [MessageReport(message=key, attributions=[classify(obs) for obs in group]) for key, group in groups.items()]


def main(argv: Sequence | None = None) -> int:
    parser = argparse.ArgumentParser(description="Decide the provenance of Windows event records.")
    parser.add_argument("--evtx", nargs="*", default=[], help="EVTX files to read with dissect.eventlog")
    parser.add_argument("--archive", nargs="*", default=[], help="JSON files with external archive metadata")
    args = parser.parse_args(argv)

    observations: list = []
    for evtx_path in args.evtx:
        observations.extend(observations_from_evtx(evtx_path))
    for archive_path in args.archive:
        entries = json.loads(Path(archive_path).read_text(encoding="utf-8"))
        observations.extend(observations_from_archive(entries, source=f"archive:{archive_path}"))

    reports = build_report(observations)
    json.dump([report.to_dict() for report in reports], sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
