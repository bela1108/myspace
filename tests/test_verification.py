"""Tests for replay scope assessment of historical signature records."""

import json
import unittest
from pathlib import Path

from securesystemslib.signer import (
    Capability,
    ReplayStatus,
    VerificationAdapter,
    VerificationCapabilities,
)

DATA_DIR = Path(__file__).parent / "data"
PEMS_DIR = DATA_DIR / "pems"
SHA224_SCHEMES = ("rsassa-pss-sha224", "rsa-pkcs1v15-sha224")


class TestVerificationScope(unittest.TestCase):
    """Replay scope must be based on evidence, not on algorithm names."""

    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads((DATA_DIR / "key_verify_signature.json").read_text())
        cls.capabilities = VerificationCapabilities.detect()

    def _adapter(self, capabilities=None):
        return VerificationAdapter(capabilities or self.capabilities)

    def test_local_vectors_are_classified_from_evidence(self):
        assessments = self._adapter().assess_many(self.vectors, base_dir=PEMS_DIR)
        self.assertEqual(len(assessments), len(self.vectors))

        for vector, assessment in zip(self.vectors, assessments):
            with self.subTest(keytype=vector["keytype"], scheme=vector["scheme"]):
                if vector["scheme"] in SHA224_SCHEMES:
                    self.assertIs(assessment.status, ReplayStatus.HISTORICAL_ONLY)
                    self.assertEqual(assessment.code, "unsupported_pair")
                elif vector.get("requires_mldsa"):
                    if self.capabilities.has(Capability.MLDSA):
                        self.assertIs(assessment.status, ReplayStatus.REPLAYABLE)
                    else:
                        self.assertIs(assessment.status, ReplayStatus.HISTORICAL_ONLY)
                        self.assertEqual(assessment.code, "missing_capability")
                else:
                    self.assertIs(assessment.status, ReplayStatus.REPLAYABLE)
                    self.assertEqual(assessment.sample, "verified")

    def test_duplicate_scheme_keeps_external_testimony(self):
        matrix = self._adapter().matrix(self.vectors, base_dir=PEMS_DIR)
        rows = [
            row
            for row in matrix.rows
            if row.keytype == "rsa" and row.scheme == "rsassa-pss-sha256"
        ]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].records, 2)
        self.assertIn(
            "Test sig with max salt length (briefly available in v0.24.0)",
            rows[0].testimony,
        )
        self.assertIn(
            "Test sig with max salt length (briefly available in v0.24.0)",
            matrix.testimony_by_scheme()["rsassa-pss-sha256"],
        )

    def test_algorithm_and_context_alone_are_not_replayable(self):
        records = [
            {"keytype": "rsa", "scheme": "rsassa-pss-sha256"},
            {"keytype": "rsa", "scheme": "rsassa-pss-sha224"},
            {"keytype": "legacy-rsa", "scheme": "rsa-pss-sha1"},
        ]
        assessments = self._adapter().assess_many(records)

        self.assertIs(assessments[0].status, ReplayStatus.NEEDS_PUBLIC_MATERIAL)
        self.assertEqual(assessments[0].code, "missing_public_material")
        self.assertIs(assessments[1].status, ReplayStatus.HISTORICAL_ONLY)
        self.assertIs(assessments[2].status, ReplayStatus.HISTORICAL_ONLY)
        self.assertFalse(any(item.replayable for item in assessments))

    def test_missing_capability_keeps_historical_conclusion(self):
        capabilities = VerificationCapabilities(
            frozenset({Capability.ED25519}),
            self.capabilities.supported_pairs,
        )
        adapter = self._adapter(capabilities)

        ed25519 = next(
            vector for vector in self.vectors if vector["scheme"] == "ed25519"
        )
        rsa = next(
            vector for vector in self.vectors if vector["scheme"] == "rsassa-pss-sha256"
        )
        mldsa = next(
            vector for vector in self.vectors if vector["scheme"] == "ml-dsa-44/1"
        )

        self.assertIs(adapter.assess(ed25519).status, ReplayStatus.REPLAYABLE)
        rsa_assessment = adapter.assess(rsa)
        self.assertIs(rsa_assessment.status, ReplayStatus.HISTORICAL_ONLY)
        self.assertEqual(rsa_assessment.code, "missing_capability")
        mldsa_assessment = adapter.assess(mldsa)
        self.assertIs(mldsa_assessment.status, ReplayStatus.HISTORICAL_ONLY)
        self.assertEqual(mldsa_assessment.code, "missing_capability")

    def test_explicit_policy_can_enable_sha224_replay(self):
        supported_pairs = self.capabilities.supported_pairs | {
            ("rsa", "rsassa-pss-sha224")
        }
        capabilities = VerificationCapabilities(
            self.capabilities.capabilities, frozenset(supported_pairs)
        )
        vector = next(
            item for item in self.vectors if item["scheme"] == "rsassa-pss-sha224"
        )

        assessment = self._adapter(capabilities).assess(vector)
        self.assertIs(assessment.status, ReplayStatus.REPLAYABLE)
        self.assertEqual(assessment.sample, "verified")
        self.assertIn(
            "not in the default verification registry",
            "\n".join(assessment.notes),
        )

    def test_failed_sample_is_not_replayable(self):
        record = dict(
            next(
                item
                for item in self.vectors
                if item["scheme"] == "rsassa-pss-sha256" and "note" not in item
            )
        )
        record["signature"] = "00"

        assessment = self._adapter().assess(record)
        self.assertIs(assessment.status, ReplayStatus.HISTORICAL_ONLY)
        self.assertEqual(assessment.code, "sample_verification_failed")

    def test_verify_refuses_non_replayable_record(self):
        record = {"keytype": "rsa", "scheme": "rsassa-pss-sha256"}
        with self.assertRaisesRegex(ValueError, "not replayable"):
            self._adapter().verify(record, b"DATA")

    def test_verify_accepts_replayable_record(self):
        record = next(item for item in self.vectors if item["scheme"] == "ed25519")
        self._adapter().verify(record, b"DATA")


if __name__ == "__main__":
    unittest.main()
