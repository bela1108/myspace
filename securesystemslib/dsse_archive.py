"""Offline archive accounting for signed DSSE packages.

This module implements a small, offline ledger for archives that receive
signed DSSE envelopes ("packages") together with transport receipts and
internal approval sign-offs that may arrive out of band (and late).

Records are kept apart by kind and by identity:

* "payload" records hold verified DSSE payloads and are identified by the
  keyids of the signers that verified.
* "receipt" records hold transport batch sign-off proofs and are
  identified by the courier that issued them.
* "approval" records hold internal approval sign-offs and are identified
  by the approver.

The ledger supports backdated arrival entries (for paperwork that arrives
after the fact), revocation of erroneous archive entries, and reverse
lookup of the original appendices (the archived envelopes).

A business number alone does not identify a package: several envelopes
may carry the same business number.  A payload record can only be
finalized when a transport receipt explicitly names that package (by its
digest) and a matching internal approval exists.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from securesystemslib import exceptions
from securesystemslib.dsse import Envelope
from securesystemslib.hash import digest as new_digest
from securesystemslib.signer import Key

KIND_PAYLOAD = "payload"
KIND_RECEIPT = "receipt"
KIND_APPROVAL = "approval"

RECORD_KINDS = (KIND_PAYLOAD, KIND_RECEIPT, KIND_APPROVAL)


class ArchiveError(exceptions.Error):
    """Generic archive ledger error."""


class RecordNotFoundError(ArchiveError):
    """A referenced ledger record does not exist."""


class FinalizationError(ArchiveError):
    """A payload record does not meet the finalization requirements."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def envelope_digest(envelope: Envelope) -> str:
    """Returns the sha256 hex digest of the envelope's PAE."""

    hasher = new_digest("sha256")
    hasher.update(envelope.pae())
    return hasher.hexdigest()


@dataclass
class ArchiveRecord:
    """A single ledger entry.

    Attributes:
        record_id: Unique identifier of this record.
        kind: One of "payload", "receipt" or "approval".
        identity: Who produced the record: signer keyids for payloads,
            the courier for receipts, the approver for approvals.
        business_no: Business number carried by the archived package.
        arrived_at: When the underlying document arrived at the archive.
            May be None until the arrival is recorded (backdated entries
            are allowed).
        package_digest: Digest of the package this record refers to.  Set
            on payload records and on receipts that explicitly name a
            package; None on approvals.
        appendix_id: Identifier of the original appendix (the archived
            envelope) this record was derived from, if any.
        revoked: Whether this record was revoked as erroneous.
        revoke_reason: Free-form reason given at revocation time.
        finalized: Whether a payload record was finalized.
        created_at: When the record was entered into the ledger.

    """

    record_id: str
    kind: str
    identity: str
    business_no: str
    arrived_at: datetime | None = None
    package_digest: str | None = None
    appendix_id: str | None = None
    revoked: bool = False
    revoke_reason: str | None = None
    finalized: bool = False
    created_at: datetime = field(default_factory=_utcnow)


class ArchiveLedger:
    """Offline accounting ledger for archived DSSE packages."""

    def __init__(self):
        self._records: dict[str, ArchiveRecord] = {}
        self._appendices: dict[str, dict] = {}

    def _add_record(self, record: ArchiveRecord) -> ArchiveRecord:
        self._records[record.record_id] = record
        return record

    @staticmethod
    def _new_record_id(kind: str) -> str:
        return f"{kind}-" + secrets.token_hex(8)

    def intake_envelope(
        self,
        envelope: Envelope,
        keys: list[Key],
        business_no: str,
        appendix_id: str | None = None,
        arrived_at: datetime | None = None,
        threshold: int = 1,
    ) -> ArchiveRecord:  # noqa: PLR0913
        """Verify a signed envelope and archive it as a payload record.

        Arguments:
            envelope: The DSSE envelope to verify and archive.
            keys: Public keys to verify the envelope signatures with.
            business_no: Business number carried by the package.
            appendix_id: Identifier for the stored original envelope.
                Defaults to the package digest.
            arrived_at: Arrival timestamp; pass a past timestamp to
                backdate the arrival, or None to record it later.
            threshold: Number of signatures needed to pass verification.

        Raises:
            VerificationError: If the envelope signatures do not verify.

        Returns:
            The created payload "ArchiveRecord".
        """

        accepted_keys = envelope.verify(keys, threshold)
        package_digest = envelope_digest(envelope)
        if appendix_id is None:
            appendix_id = package_digest

        self._appendices[appendix_id] = envelope.to_dict()
        identity = ",".join(sorted(accepted_keys))

        return self._add_record(
            ArchiveRecord(
                record_id=self._new_record_id(KIND_PAYLOAD),
                kind=KIND_PAYLOAD,
                identity=identity,
                business_no=business_no,
                arrived_at=arrived_at,
                package_digest=package_digest,
                appendix_id=appendix_id,
            )
        )

    def register_receipt(
        self,
        business_no: str,
        package_digest: str,
        courier: str,
        arrived_at: datetime | None = None,
    ) -> ArchiveRecord:
        """Archive a transport receipt that names a specific package.

        Arguments:
            business_no: Business number of the transported batch.
            package_digest: Digest of the package the receipt names.
            courier: Identity of the courier issuing the receipt.
            arrived_at: Arrival timestamp; pass a past timestamp to
                backdate the arrival, or None to record it later.

        Returns:
            The created receipt "ArchiveRecord".
        """

        return self._add_record(
            ArchiveRecord(
                record_id=self._new_record_id(KIND_RECEIPT),
                kind=KIND_RECEIPT,
                identity=courier,
                business_no=business_no,
                arrived_at=arrived_at,
                package_digest=package_digest,
            )
        )

    def register_approval(
        self,
        business_no: str,
        approver: str,
        arrived_at: datetime | None = None,
    ) -> ArchiveRecord:
        """Archive an internal approval sign-off for a business number.

        Arguments:
            business_no: Business number the approval sign-off covers.
            approver: Identity of the internal approver.
            arrived_at: Arrival timestamp; pass a past timestamp to
                backdate the arrival, or None to record it later.

        Returns:
            The created approval "ArchiveRecord".
        """

        return self._add_record(
            ArchiveRecord(
                record_id=self._new_record_id(KIND_APPROVAL),
                kind=KIND_APPROVAL,
                identity=approver,
                business_no=business_no,
                arrived_at=arrived_at,
            )
        )

    def record_arrival(
        self, record_id: str, arrived_at: datetime
    ) -> ArchiveRecord:
        """Record (or backdate) the arrival of an existing record.

        Arguments:
            record_id: Identifier of the record to update.
            arrived_at: Arrival timestamp; may be in the past.

        Raises:
            RecordNotFoundError: If "record_id" is unknown.
            ArchiveError: If the record already has an arrival timestamp.

        Returns:
            The updated "ArchiveRecord".
        """

        record = self._records.get(record_id)
        if record is None:
            raise RecordNotFoundError("Unknown record " + record_id)
        if record.arrived_at is not None:
            raise ArchiveError(
                "Record " + record_id + " already has an arrival"
            )

        record.arrived_at = arrived_at
        return record

    def revoke(self, record_id: str, reason: str) -> ArchiveRecord:
        """Revoke an erroneous archive record.

        Arguments:
            record_id: Identifier of the record to revoke.
            reason: Free-form reason for the revocation.

        Raises:
            RecordNotFoundError: If "record_id" is unknown.

        Returns:
            The revoked "ArchiveRecord".
        """

        record = self._records.get(record_id)
        if record is None:
            raise RecordNotFoundError("Unknown record " + record_id)

        record.revoked = True
        record.revoke_reason = reason
        return record

    def get_appendix(self, appendix_id: str) -> dict:
        """Returns the stored original appendix (envelope dict).

        Raises:
            RecordNotFoundError: If "appendix_id" is unknown.
        """

        try:
            return self._appendices[appendix_id]
        except KeyError:
            raise RecordNotFoundError(
                "Unknown appendix " + appendix_id
            ) from None

    def find_by_appendix(
        self, appendix_id: str, include_revoked: bool = False
    ) -> list[ArchiveRecord]:
        """Reverse lookup: records derived from the given appendix."""

        return [
            record
            for record in self._records.values()
            if record.appendix_id == appendix_id
            and (include_revoked or not record.revoked)
        ]

    def records(
        self,
        kind: str | None = None,
        identity: str | None = None,
        business_no: str | None = None,
        include_revoked: bool = False,
    ) -> list[ArchiveRecord]:
        """Returns ledger records filtered by kind, identity or number."""

        return [
            record
            for record in self._records.values()
            if (kind is None or record.kind == kind)
            and (identity is None or record.identity == identity)
            and (business_no is None or record.business_no == business_no)
            and (include_revoked or not record.revoked)
        ]

    def finalize(
        self, business_no: str, package_digest: str | None = None
    ) -> ArchiveRecord:
        """Finalize the archived payload for a business number.

        A payload record can only be finalized if a non-revoked transport
        receipt explicitly names its package digest and a non-revoked
        internal approval exists for the business number.  If several
        payloads share the business number, only the one named by a
        receipt can be finalized.

        Arguments:
            business_no: Business number to finalize.
            package_digest: Package to finalize.  Defaults to the digest
                named by the business number's transport receipt.

        Raises:
            FinalizationError: If the finalization requirements are not
                met.

        Returns:
            The finalized payload "ArchiveRecord".
        """

        receipts = self.records(kind=KIND_RECEIPT, business_no=business_no)
        if package_digest is None:
            named = {receipt.package_digest for receipt in receipts}
            if len(named) != 1:
                raise FinalizationError(
                    "Cannot resolve package for "
                    + business_no
                    + ": receipts name "
                    + repr(sorted(named))
                )
            package_digest = named.pop()
        elif not any(
            receipt.package_digest == package_digest for receipt in receipts
        ):
            raise FinalizationError(
                "No receipt names package "
                + package_digest
                + " for "
                + business_no
            )

        payloads = [
            record
            for record in self.records(
                kind=KIND_PAYLOAD, business_no=business_no
            )
            if record.package_digest == package_digest
        ]
        if not payloads:
            raise FinalizationError(
                "No archived payload matches package "
                + package_digest
                + " for "
                + business_no
            )

        if not self.records(kind=KIND_APPROVAL, business_no=business_no):
            raise FinalizationError(
                "No internal approval for " + business_no
            )

        payload = payloads[0]
        payload.finalized = True
        return payload

    def to_dict(self) -> dict:
        """Returns a JSON-serializable snapshot of the ledger."""

        def record_to_dict(record: ArchiveRecord) -> dict[str, Any]:
            return {
                "record_id": record.record_id,
                "kind": record.kind,
                "identity": record.identity,
                "business_no": record.business_no,
                "arrived_at": record.arrived_at.isoformat()
                if record.arrived_at
                else None,
                "package_digest": record.package_digest,
                "appendix_id": record.appendix_id,
                "revoked": record.revoked,
                "revoke_reason": record.revoke_reason,
                "finalized": record.finalized,
                "created_at": record.created_at.isoformat(),
            }

        return {
            "records": [
                record_to_dict(record) for record in self._records.values()
            ],
            "appendices": self._appendices,
        }

    def dumps(self) -> str:
        """Returns the ledger snapshot as a JSON string."""

        return json.dumps(self.to_dict(), indent=2, sort_keys=True)
