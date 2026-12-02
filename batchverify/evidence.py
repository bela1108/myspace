"""Evidence store and receipts for batch approval verification.

The store is append-only: superseded or rejected evidence stays
viewable after a plan revision. Receipts derived from a record omit
signer identity details unless the viewer holds a detail role.
"""

import datetime as dt
import hashlib
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List

from canonicaljson import encode_canonical_json

from batchverify.context import VerificationReport
from batchverify.model import DETAIL_ROLES, format_instant

STATUS_VALID = "valid"
STATUS_REJECTED = "rejected"
STATUS_SUPERSEDED = "superseded"


@dataclass
class EvidenceRecord:
    """A verified approval kept as long-term evidence."""

    evidence_id: str
    approval: dict
    report: VerificationReport
    status: str
    recorded_at: dt.datetime


class EvidenceStore:
    """Keeps every verification result, including outdated ones."""

    def __init__(self, clock):
        # type: (Callable[[], dt.datetime]) -> None
        self._clock = clock
        self._records = {}  # type: Dict[str, EvidenceRecord]

    def record(self, approval, report):
        # type: (dict, VerificationReport) -> EvidenceRecord
        digest = hashlib.sha256(encode_canonical_json(approval)).hexdigest()
        evidence_id = "ev-%s" % (digest[:16],)
        record = EvidenceRecord(
            evidence_id=evidence_id,
            approval=approval,
            report=report,
            status=STATUS_VALID if report.ok else STATUS_REJECTED,
            recorded_at=self._clock(),
        )
        self._records[evidence_id] = record
        return record

    def get(self, evidence_id):
        # type: (str) -> EvidenceRecord
        """Old evidence stays viewable regardless of its status."""
        return self._records[evidence_id]

    def all(self):
        # type: () -> List[EvidenceRecord]
        return list(self._records.values())

    def for_item(self, batch_id, item_id):
        # type: (str, str) -> List[EvidenceRecord]
        return [
            record
            for record in self._records.values()
            if record.approval.get("batch_id") == batch_id
            and record.approval.get("item_id") == item_id
        ]

    def mark_superseded(self, evidence_ids):
        # type: (Iterable[str]) -> None
        for evidence_id in evidence_ids:
            record = self._records[evidence_id]
            if record.status == STATUS_VALID:
                record.status = STATUS_SUPERSEDED


def build_receipt(record, viewer_roles=()):
    # type: (EvidenceRecord, Iterable[str]) -> dict
    """Build a receipt for a verification record.

    Signer identity details (entity name, key id, check internals) are
    only included for viewers holding a role in DETAIL_ROLES.
    """
    report = record.report
    receipt = {
        "receipt_id": "rcpt-%s" % (record.evidence_id[len("ev-"):],),
        "evidence_id": record.evidence_id,
        "batch_id": report.batch_id,
        "item_id": report.item_id,
        "decision": report.decision,
        "verified": report.ok,
        "status": record.status,
        "checks": {
            check.name: ("pass" if check.passed else "fail")
            for check in report.checks
        },
        "verified_at": format_instant(report.verified_at),
    }
    if DETAIL_ROLES.intersection(viewer_roles):
        receipt["identity"] = {
            "signed_by": report.authenticated_entity,
            "key_id": report.authenticated_key_id,
        }
        receipt["check_details"] = {
            check.name: check.detail for check in report.checks
        }
    return receipt
