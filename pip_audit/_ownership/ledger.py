"""
Sign-off ledger: persistence, reconciliation and merging of responsibility items.

The ledger is keyed by the stable item fingerprint. Reconciliation against a
new lockfile keeps historical records for paths that have disappeared (for
example, when a team removes the direct dependency that pulled in the
vulnerable package), while only still-associated teams are asked to sign the
current sheet. Merging independent ledgers never rewrites a fingerprint, so
past handling remains attributable to the original risk and path.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .tickets import ResponsibilityItem

LEDGER_VERSION = 1


def _utc_now() -> str:
    """Return a timezone-aware UTC timestamp in ISO 8601 form."""
    return datetime.now(timezone.utc).isoformat()


@dataclass
class SignOffRecord:
    """The persisted acceptance state for one responsibility item."""

    item_fingerprint: str
    risk_fingerprint: str
    path_fingerprint: str
    owner: str
    root: str
    path: tuple[str, ...]
    package: str
    version: str
    vulnerability_id: str
    fix_versions: tuple[str, ...]
    status: str = 'pending'
    signed_off_by: str | None = None
    signed_off_at: str | None = None
    note: str | None = None
    current: bool = True
    first_seen_at: str | None = None
    last_seen_at: str | None = None

    @classmethod
    def from_item(cls, item: ResponsibilityItem, now: str | None = None) -> SignOffRecord:
        """Create a pending current record from a freshly generated item."""
        timestamp = now or _utc_now()
        return cls(
            item_fingerprint=item.item_fingerprint,
            risk_fingerprint=item.risk_fingerprint,
            path_fingerprint=item.path_fingerprint,
            owner=item.owner,
            root=item.root,
            path=item.path,
            package=item.package,
            version=item.version,
            vulnerability_id=item.vulnerability_id,
            fix_versions=item.fix_versions,
            first_seen_at=timestamp,
            last_seen_at=timestamp,
        )

    def to_dict(self) -> dict:
        """Serialize the record to a JSON-serializable dictionary."""
        return {
            "item_fingerprint": self.item_fingerprint,
            "risk_fingerprint": self.risk_fingerprint,
            "path_fingerprint": self.path_fingerprint,
            "owner": self.owner,
            "root": self.root,
            "path": list(self.path),
            "package": self.package,
            "version": self.version,
            "vulnerability_id": self.vulnerability_id,
            "fix_versions": list(self.fix_versions),
            "status": self.status,
            "signed_off_by": self.signed_off_by,
            "signed_off_at": self.signed_off_at,
            "note": self.note,
            "current": self.current,
            "first_seen_at": self.first_seen_at,
            "last_seen_at": self.last_seen_at,
        }

    @classmethod
    def from_dict(cls, payload: dict) -> SignOffRecord:
        """Deserialize a ledger record."""
        return cls(
            item_fingerprint=payload['item_fingerprint'],
            risk_fingerprint=payload['risk_fingerprint'],
            path_fingerprint=payload['path_fingerprint'],
            owner=payload['owner'],
            root=payload['root'],
            path=tuple(payload['path']),
            package=payload['package'],
            version=payload['version'],
            vulnerability_id=payload['vulnerability_id'],
            fix_versions=tuple(payload['fix_versions']),
            status=payload.get('status', 'pending'),
            signed_off_by=payload.get('signed_off_by'),
            signed_off_at=payload.get('signed_off_at'),
            note=payload.get('note'),
            current=payload.get('current', True),
            first_seen_at=payload.get('first_seen_at'),
            last_seen_at=payload.get('last_seen_at'),
        )


class LedgerError(Exception):
    """Raised on invalid ledger operations."""


@dataclass
class SignOffLedger:
    """A fingerprint-keyed collection of acceptance records."""

    records: dict[str, SignOffRecord] = field(default_factory=dict)

    @classmethod
    def load(cls, filename: Path) -> SignOffLedger:
        """Load a ledger from disk; a missing file starts an empty ledger."""
        if not filename.exists():
            return cls()
        try:
            with filename.open(encoding='utf-8') as io:
                payload = json.load(io)
        except (json.JSONDecodeError, OSError) as e:
            raise LedgerError(f"{filename}: cannot read ledger") from e

        raw_records = payload.get('records', []) if isinstance(payload, dict) else []
        records = {
            record.item_fingerprint: record
            for record in (SignOffRecord.from_dict(entry) for entry in raw_records)
        }
        return cls(records=records)

    def save(self, filename: Path) -> None:
        """Persist the ledger deterministically by item fingerprint."""
        payload = {
            "ledger_version": LEDGER_VERSION,
            "records": [self.records[key].to_dict() for key in sorted(self.records)],
        }
        filename.parent.mkdir(parents=True, exist_ok=True)
        with filename.open('w', encoding='utf-8') as io:
            json.dump(payload, io, indent=2, sort_keys=True)
            io.write('\n')

    def reconcile(
        self, items: list[ResponsibilityItem], now: str | None = None
    ) -> SignOffLedger:
        """
        Reconcile current items with the existing ledger in place.

        Existing records keep their sign-off state and original fingerprints.
        Records absent from the new lockfile are retained but marked
        non-current, so removed entry points stop generating new acceptance
        requests without losing their history.
        """
        timestamp = now or _utc_now()
        current_fingerprints = {item.item_fingerprint for item in items}

        for record in self.records.values():
            record.current = record.item_fingerprint in current_fingerprints
            if record.current:
                record.last_seen_at = timestamp

        for item in items:
            existing = self.records.get(item.item_fingerprint)
            if existing is None:
                self.records[item.item_fingerprint] = SignOffRecord.from_item(item, timestamp)
            else:
                existing.current = True
                existing.last_seen_at = timestamp
        return self

    def sign_off(
        self,
        item_fingerprint: str,
        signer: str,
        note: str | None = None,
        now: str | None = None,
    ) -> SignOffRecord:
        """Record an independent acceptance for one current item."""
        record = self.records.get(item_fingerprint)
        if record is None:
            raise LedgerError(f"unknown responsibility item: {item_fingerprint}")
        if not record.current:
            raise LedgerError(
                f"item {item_fingerprint} is no longer present in the current lockfile"
            )
        record.status = 'signed'
        record.signed_off_by = signer
        record.signed_off_at = now or _utc_now()
        record.note = note
        return record

    def pending_items(self) -> list[SignOffRecord]:
        """Return current records that still require an acceptance."""
        return [
            record
            for record in self.records.values()
            if record.current and record.status != 'signed'
        ]

    def merge(self, other: SignOffLedger) -> SignOffLedger:
        """
        Merge another independent team ledger into this one.

        Fingerprints are never recomputed. For the same item fingerprint the
        signed record wins over a pending one; historical (non-current)
        records are preserved from both sides.
        """
        for fingerprint, incoming in other.records.items():
            local = self.records.get(fingerprint)
            if local is None:
                self.records[fingerprint] = incoming
                continue
            if local.status != 'signed' and incoming.status == 'signed':
                self.records[fingerprint] = incoming
            elif incoming.current and not local.current:
                local.current = True
                local.last_seen_at = incoming.last_seen_at
        return self
