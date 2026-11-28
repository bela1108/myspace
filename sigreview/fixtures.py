"""Synthetic keys and public revocation records for the re-evaluation demo.

Everything here is deterministic: fingerprints and digests are derived
from fixed seed strings, so repeated runs produce identical reports.
"""

from __future__ import annotations

import hashlib

from .models import ArchivedSignature, PublicKey, RevocationRecord, parse_instant


def _digest(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


SIGNING_KEY = PublicKey(
    key_id="key-2025-a",
    owner="ops-signing",
    algorithm="Ed25519",
    fingerprint=_digest("sigreview:key:key-2025-a"),
    created_at=parse_instant("2025-06-01T00:00:00Z"),
)

LEGACY_KEY = PublicKey(
    key_id="key-2023-legacy",
    owner="ops-signing",
    algorithm="Ed25519",
    fingerprint=_digest("sigreview:key:key-2023-legacy"),
    created_at=parse_instant("2023-01-15T00:00:00Z"),
)

KEYS = (SIGNING_KEY, LEGACY_KEY)

ARCHIVED_SIGNATURE = ArchivedSignature(
    archive_id="archive-2026-0110-001",
    key_id=SIGNING_KEY.key_id,
    signed_at=parse_instant("2026-01-10T09:00:00Z"),
    archived_at=parse_instant("2026-01-10T10:00:00Z"),
    payload_digest=_digest("sigreview:payload:archive-2026-0110-001"),
)

ROUTINE_LEGACY_REVOCATION = RevocationRecord(
    record_id="rev-2026-0001",
    key_id=LEGACY_KEY.key_id,
    published_at=parse_instant("2026-01-05T00:00:00Z"),
    effective_from=parse_instant("2026-01-05T00:00:00Z"),
    reason="scheduled key rotation",
    source="key-team-bulletin-2026-01",
)

LATE_RETROACTIVE_REVOCATION = RevocationRecord(
    record_id="rev-2026-0042",
    key_id=SIGNING_KEY.key_id,
    published_at=parse_instant("2026-03-01T00:00:00Z"),
    effective_from=parse_instant("2026-01-01T00:00:00Z"),
    reason="late-disclosed key compromise; retroactively effective",
    source="key-team-bulletin-2026-03",
)


def baseline_records() -> list[RevocationRecord]:
    """Public revocation records as they stood before the late notice."""
    return [ROUTINE_LEGACY_REVOCATION]


def full_records() -> list[RevocationRecord]:
    """Public revocation records after the late notice was added."""
    return [ROUTINE_LEGACY_REVOCATION, LATE_RETROACTIVE_REVOCATION]


RECORD_SNAPSHOTS = {
    "baseline": baseline_records,
    "full": full_records,
}
