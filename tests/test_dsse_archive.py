"""Test cases for the offline DSSE archive ledger."""

import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key

from securesystemslib.dsse import Envelope
from securesystemslib.dsse_archive import (
    KIND_APPROVAL,
    KIND_PAYLOAD,
    KIND_RECEIPT,
    ArchiveError,
    ArchiveLedger,
    FinalizationError,
    RecordNotFoundError,
    envelope_digest,
)
from securesystemslib.exceptions import VerificationError
from securesystemslib.signer import CryptoSigner

PEMS_DIR = Path(__file__).parent / "data" / "pems"

PAYLOAD_TYPE = "application/vnd.archive.package+json"
BUSINESS_NO = "BN-2026-1201"


def make_envelope(signer, business_no, serial):
    """Fixture: a signed DSSE package for the given business number."""
    payload = json.dumps(
        {"business_no": business_no, "serial": serial}
    ).encode("utf-8")
    envelope = Envelope(payload, PAYLOAD_TYPE, {})
    envelope.sign(signer)
    return envelope


class TestArchiveLedger(unittest.TestCase):
    """Test the offline archive accounting ledger."""

    @classmethod
    def setUpClass(cls):
        with open(PEMS_DIR / "ed25519_private.pem", "rb") as f:
            private_key = load_pem_private_key(f.read(), None)
        cls.signer = CryptoSigner(private_key)
        cls.key = cls.signer.public_key

    def setUp(self):
        self.ledger = ArchiveLedger()
        # Fixture: two signed packages carrying the same business number.
        self.envelope_a = make_envelope(self.signer, BUSINESS_NO, "pkg-1")
        self.envelope_b = make_envelope(self.signer, BUSINESS_NO, "pkg-2")
        self.digest_a = envelope_digest(self.envelope_a)
        self.digest_b = envelope_digest(self.envelope_b)
        self.assertNotEqual(self.digest_a, self.digest_b)

    def intake_both(self):
        rec_a = self.ledger.intake_envelope(
            self.envelope_a, [self.key], BUSINESS_NO
        )
        rec_b = self.ledger.intake_envelope(
            self.envelope_b, [self.key], BUSINESS_NO
        )
        return rec_a, rec_b

    def test_intake_verifies_and_records_identity(self):
        rec_a, _ = self.intake_both()

        self.assertEqual(rec_a.kind, KIND_PAYLOAD)
        self.assertEqual(rec_a.identity, self.key.keyid)
        self.assertEqual(rec_a.business_no, BUSINESS_NO)
        self.assertEqual(rec_a.package_digest, self.digest_a)

        payloads = self.ledger.records(kind=KIND_PAYLOAD)
        self.assertEqual(len(payloads), 2)
        by_identity = self.ledger.records(identity=self.key.keyid)
        self.assertEqual(by_identity, payloads)

    def test_intake_rejects_unverifiable_envelope(self):
        envelope = make_envelope(self.signer, BUSINESS_NO, "pkg-x")
        envelope.signatures = {}

        with self.assertRaises(VerificationError):
            self.ledger.intake_envelope(envelope, [self.key], BUSINESS_NO)
        self.assertEqual(self.ledger.records(), [])

    def test_backdated_and_late_arrival(self):
        rec_a, _ = self.intake_both()
        yesterday = datetime.now(timezone.utc) - timedelta(days=1)

        # Receipt arrives the next day but records yesterday's arrival.
        receipt = self.ledger.register_receipt(
            BUSINESS_NO, self.digest_a, courier="courier-north"
        )
        self.assertIsNone(receipt.arrived_at)
        self.ledger.record_arrival(receipt.record_id, yesterday)
        self.assertEqual(receipt.arrived_at, yesterday)

        # Arrival can also be backdated directly at registration.
        approval = self.ledger.register_approval(
            BUSINESS_NO, approver="ops-lead", arrived_at=yesterday
        )
        self.assertEqual(approval.arrived_at, yesterday)

        # Arrival may only be recorded once.
        with self.assertRaises(ArchiveError):
            self.ledger.record_arrival(receipt.record_id, yesterday)
        with self.assertRaises(RecordNotFoundError):
            self.ledger.record_arrival("missing", yesterday)

        self.assertIsNone(rec_a.arrived_at)

    def test_records_are_separated_by_kind_and_identity(self):
        self.intake_both()
        self.ledger.register_receipt(
            BUSINESS_NO, self.digest_a, courier="courier-north"
        )
        self.ledger.register_approval(BUSINESS_NO, approver="ops-lead")

        self.assertEqual(
            len(self.ledger.records(kind=KIND_PAYLOAD)), 2
        )
        self.assertEqual(
            len(self.ledger.records(kind=KIND_RECEIPT)), 1
        )
        self.assertEqual(
            len(self.ledger.records(kind=KIND_APPROVAL)), 1
        )
        self.assertEqual(
            len(self.ledger.records(identity="courier-north")), 1
        )
        self.assertEqual(
            len(self.ledger.records(identity="ops-lead")), 1
        )
        self.assertEqual(
            len(self.ledger.records(business_no=BUSINESS_NO)), 4
        )

    def test_revoke_erroneous_record(self):
        _, rec_b = self.intake_both()
        self.ledger.revoke(rec_b.record_id, "archived to wrong batch")

        self.assertTrue(rec_b.revoked)
        self.assertEqual(rec_b.revoke_reason, "archived to wrong batch")
        self.assertEqual(len(self.ledger.records(kind=KIND_PAYLOAD)), 1)
        self.assertEqual(
            len(self.ledger.records(kind=KIND_PAYLOAD, include_revoked=True)),
            2,
        )

        with self.assertRaises(RecordNotFoundError):
            self.ledger.revoke("missing", "nope")

    def test_appendix_reverse_lookup(self):
        rec_a, _ = self.intake_both()

        found = self.ledger.find_by_appendix(rec_a.appendix_id)
        self.assertEqual(found, [rec_a])

        appendix = self.ledger.get_appendix(rec_a.appendix_id)
        self.assertEqual(appendix, self.envelope_a.to_dict())

        with self.assertRaises(RecordNotFoundError):
            self.ledger.get_appendix("missing")

    def test_finalize_only_receipt_named_package(self):
        rec_a, rec_b = self.intake_both()
        # The receipt explicitly names only the first package.
        self.ledger.register_receipt(
            BUSINESS_NO, self.digest_a, courier="courier-north"
        )
        self.ledger.register_approval(BUSINESS_NO, approver="ops-lead")

        # The package not named by the receipt cannot be finalized.
        with self.assertRaises(FinalizationError):
            self.ledger.finalize(BUSINESS_NO, self.digest_b)
        self.assertFalse(rec_b.finalized)

        # The receipt-named package finalizes, resolved via the receipt.
        finalized = self.ledger.finalize(BUSINESS_NO)
        self.assertEqual(finalized.record_id, rec_a.record_id)
        self.assertTrue(rec_a.finalized)
        self.assertFalse(rec_b.finalized)

    def test_finalize_requires_receipt_and_approval(self):
        self.intake_both()

        with self.assertRaises(FinalizationError):
            self.ledger.finalize(BUSINESS_NO, self.digest_a)

        self.ledger.register_receipt(
            BUSINESS_NO, self.digest_a, courier="courier-north"
        )
        with self.assertRaises(FinalizationError):
            self.ledger.finalize(BUSINESS_NO, self.digest_a)

        self.ledger.register_approval(BUSINESS_NO, approver="ops-lead")
        self.assertTrue(
            self.ledger.finalize(BUSINESS_NO, self.digest_a).finalized
        )

    def test_finalize_ignores_revoked_receipt(self):
        self.intake_both()
        receipt = self.ledger.register_receipt(
            BUSINESS_NO, self.digest_a, courier="courier-north"
        )
        self.ledger.register_approval(BUSINESS_NO, approver="ops-lead")
        self.ledger.revoke(receipt.record_id, "duplicate receipt")

        with self.assertRaises(FinalizationError):
            self.ledger.finalize(BUSINESS_NO, self.digest_a)

    def test_finalize_rejects_unknown_package(self):
        self.intake_both()
        self.ledger.register_approval(BUSINESS_NO, approver="ops-lead")
        self.ledger.register_receipt(
            BUSINESS_NO, "0" * 64, courier="courier-north"
        )

        with self.assertRaises(FinalizationError):
            self.ledger.finalize(BUSINESS_NO)

    def test_snapshot_is_json_serializable(self):
        rec_a, _ = self.intake_both()
        self.ledger.register_receipt(
            BUSINESS_NO, self.digest_a, courier="courier-north"
        )
        self.ledger.register_approval(BUSINESS_NO, approver="ops-lead")
        self.ledger.finalize(BUSINESS_NO)

        snapshot = json.loads(self.ledger.dumps())
        self.assertEqual(len(snapshot["records"]), 4)
        self.assertIn(rec_a.appendix_id, snapshot["appendices"])


if __name__ == "__main__":
    unittest.main()

