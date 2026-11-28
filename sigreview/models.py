from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone


def parse_instant(value: str) -> datetime:
    """Parse an ISO-8601 instant; naive values are treated as UTC."""
    instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=timezone.utc)
    return instant.astimezone(timezone.utc)


def format_instant(value: datetime) -> str:
    """Render an instant in a canonical UTC form for stable reports."""
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class PublicKey:
    key_id: str
    owner: str
    algorithm: str
    fingerprint: str
    created_at: datetime


@dataclass(frozen=True)
class RevocationRecord:
    """A public revocation notice.

    published_at is when the notice became part of the public record;
    effective_from is the moment the key team says the key stopped
    being trustworthy. A notice with effective_from earlier than
    published_at is retroactive.
    """

    record_id: str
    key_id: str
    published_at: datetime
    effective_from: datetime
    reason: str
    source: str

    @property
    def is_retroactive(self) -> bool:
        return self.effective_from < self.published_at


@dataclass(frozen=True)
class ArchivedSignature:
    archive_id: str
    key_id: str
    signed_at: datetime
    archived_at: datetime
    payload_digest: str
