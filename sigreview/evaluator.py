"""Deterministic re-evaluation of an archived signature.

An evaluation is fully parameterized by its inputs: the archived
signature, the key set, the revocation record set, and two cut-off
instants. No wall-clock time is read anywhere, so identical parameters
always yield byte-identical reports.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime

from .models import (
    ArchivedSignature,
    PublicKey,
    RevocationRecord,
    format_instant,
)

VERDICT_VALID = "VALID"
VERDICT_REVOKED = "REVOKED"
VERDICT_UNKNOWN_KEY = "UNKNOWN_KEY"


def _record_view(record: RevocationRecord) -> dict:
    return {
        "record_id": record.record_id,
        "key_id": record.key_id,
        "published_at": format_instant(record.published_at),
        "effective_from": format_instant(record.effective_from),
        "retroactive": record.is_retroactive,
        "reason": record.reason,
        "source": record.source,
    }


@dataclass(frozen=True)
class Perspective:
    """One self-consistent view of the signature at a cut-off instant."""

    label: str
    as_of: datetime
    verdict: str
    visible_records: tuple[RevocationRecord, ...]
    decisive_records: tuple[RevocationRecord, ...]
    explanation: str

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "as_of": format_instant(self.as_of),
            "verdict": self.verdict,
            "visible_records": [_record_view(r) for r in self.visible_records],
            "decisive_records": [_record_view(r) for r in self.decisive_records],
            "explanation": self.explanation,
        }


@dataclass(frozen=True)
class EvaluationReport:
    archive_id: str
    key_id: str
    signed_at: datetime
    historical: Perspective
    current: Perspective

    def to_dict(self) -> dict:
        return {
            "archive_id": self.archive_id,
            "key_id": self.key_id,
            "signed_at": format_instant(self.signed_at),
            "historical_view": self.historical.to_dict(),
            "current_view": self.current.to_dict(),
        }

    def to_canonical_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    def digest(self) -> str:
        return hashlib.sha256(self.to_canonical_json().encode("utf-8")).hexdigest()


def _sorted_records(records: list[RevocationRecord]) -> list[RevocationRecord]:
    return sorted(records, key=lambda r: (r.published_at, r.record_id))


def _perspective(
    label: str,
    archive: ArchivedSignature,
    keys: dict[str, PublicKey],
    records: list[RevocationRecord],
    as_of: datetime,
) -> Perspective:
    visible = tuple(
        r for r in _sorted_records(records) if r.published_at <= as_of
    )
    key = keys.get(archive.key_id)
    if key is None or key.created_at > archive.signed_at:
        return Perspective(
            label=label,
            as_of=as_of,
            verdict=VERDICT_UNKNOWN_KEY,
            visible_records=visible,
            decisive_records=(),
            explanation="signing key is not in the trusted key set for the signing time",
        )
    decisive = tuple(
        r
        for r in visible
        if r.key_id == archive.key_id and r.effective_from <= archive.signed_at
    )
    if decisive:
        verdict = VERDICT_REVOKED
        explanation = (
            "revocation record(s) effective on or before the signing time "
            "were part of the public record at this cut-off"
        )
    else:
        verdict = VERDICT_VALID
        explanation = (
            "no revocation record covering the signing time was part of "
            "the public record at this cut-off"
        )
    return Perspective(
        label=label,
        as_of=as_of,
        verdict=verdict,
        visible_records=visible,
        decisive_records=decisive,
        explanation=explanation,
    )


def evaluate(
    archive: ArchivedSignature,
    keys: list[PublicKey],
    records: list[RevocationRecord],
    *,
    historical_as_of: datetime,
    current_as_of: datetime,
) -> EvaluationReport:
    """Evaluate an archived signature from two cut-off instants.

    historical_as_of: only records published on or before this instant
        are visible -- the data the original assessment relied on.
    current_as_of: records published up to this instant are visible --
        everything known now, including late retroactive notices.
    """
    if current_as_of < historical_as_of:
        raise ValueError("current_as_of must not precede historical_as_of")
    key_map = {k.key_id: k for k in keys}
    return EvaluationReport(
        archive_id=archive.archive_id,
        key_id=archive.key_id,
        signed_at=archive.signed_at,
        historical=_perspective(
            "historical", archive, key_map, records, historical_as_of
        ),
        current=_perspective("current", archive, key_map, records, current_as_of),
    )
