"""Test cases for paired release evidence."""

import copy
import json
import unittest

from securesystemslib import exceptions
from securesystemslib.dsse import Envelope
from securesystemslib.release import (
    DEFAULT_PAYLOAD_TYPE,
    ReleaseEvidence,
    ReleaseEvidenceRole,
    ReleaseEvidenceSet,
)
from securesystemslib.signer import CryptoSigner


class TestReleaseEvidence(unittest.TestCase):
    """Tests for build/review release evidence workflows."""

    def setUp(self):
        self.build_signer = CryptoSigner.generate_ed25519()
        self.review_signer = CryptoSigner.generate_ed25519()
        self.replacement_signer = CryptoSigner.generate_ed25519()
        self.candidate_id = "release-candidate-1"

    def test_historical_and_current_evidence_for_same_candidate(self):
        historical_build = ReleaseEvidence.sign(
            ReleaseEvidenceRole.BUILD,
            self.build_signer,
            self.candidate_id,
            "1",
            {"artifact.tar.gz": "sha256:historical"},
            "Initial build",
        )
        historical_review = ReleaseEvidence.sign(
            ReleaseEvidenceRole.REVIEW,
            self.review_signer,
            self.candidate_id,
            "1",
            {"finding": "approved"},
            "Initial review",
        )

        current_build = historical_build.resign(
            self.build_signer,
            "2",
            {"artifact.tar.gz": "sha256:current"},
            "Rebuilt with packaging fix",
        )
        current_review = historical_review.resign(
            self.review_signer,
            "2",
            {"finding": "re-approved"},
            "Re-reviewed packaging fix",
        )
        current_set = ReleaseEvidenceSet(current_build, current_review)

        self.assertEqual(
            current_build.payload()["releaseCandidateId"],
            historical_build.payload()["releaseCandidateId"],
        )
        self.assertEqual(
            current_review.payload()["releaseCandidateId"],
            historical_review.payload()["releaseCandidateId"],
        )
        self.assertEqual(current_build.payload()["version"], "2")
        self.assertEqual(current_review.payload()["version"], "2")

        verified = current_set.verify(
            [self.build_signer.public_key],
            [self.review_signer.public_key],
        )
        self.assertEqual(
            verified[ReleaseEvidenceRole.BUILD],
            {self.build_signer.public_key.keyid: self.build_signer.public_key},
        )
        self.assertEqual(
            verified[ReleaseEvidenceRole.REVIEW],
            {self.review_signer.public_key.keyid: self.review_signer.public_key},
        )

        historical_set = ReleaseEvidenceSet(historical_build, historical_review)
        historical_set.verify(
            [self.build_signer.public_key],
            [self.review_signer.public_key],
        )

    def test_one_side_can_be_resigned_without_changing_other_envelope(self):
        build = ReleaseEvidence.sign(
            ReleaseEvidenceRole.BUILD,
            self.build_signer,
            self.candidate_id,
            "1",
            {"artifact": "sha256:one"},
            "Build",
        )
        review = ReleaseEvidence.sign(
            ReleaseEvidenceRole.REVIEW,
            self.review_signer,
            self.candidate_id,
            "1",
            {"decision": "approved"},
            "Review",
        )
        original_review_envelope = copy.deepcopy(review.envelope)

        updated_build = build.resign(
            self.replacement_signer,
            "2",
            {"artifact": "sha256:two"},
            "Updated build",
        )

        self.assertEqual(review.envelope, original_review_envelope)
        self.assertNotEqual(updated_build.envelope, build.envelope)
        self.assertEqual(
            updated_build.payload()["releaseCandidateId"],
            review.payload()["releaseCandidateId"],
        )

        ReleaseEvidenceSet(updated_build, review).verify(
            [self.replacement_signer.public_key],
            [self.review_signer.public_key],
        )
        review.envelope.verify([self.review_signer.public_key], 1)

    def test_individual_envelope_verification_remains_available(self):
        build = ReleaseEvidence.sign(
            ReleaseEvidenceRole.BUILD,
            self.build_signer,
            self.candidate_id,
            "1",
            {"artifact": "sha256:one"},
            "Build",
        )

        self.assertIsInstance(build.envelope, Envelope)
        build.verify([self.build_signer.public_key])
        build.envelope.verify([self.build_signer.public_key], 1)

        with self.assertRaises(exceptions.UnverifiedSignatureError):
            build.envelope.verify([self.review_signer.public_key], 1)

    def test_pair_requires_same_release_candidate(self):
        build = ReleaseEvidence.sign(
            ReleaseEvidenceRole.BUILD,
            self.build_signer,
            "candidate-a",
            "1",
            {"artifact": "sha256:one"},
            "Build",
        )
        review = ReleaseEvidence.sign(
            ReleaseEvidenceRole.REVIEW,
            self.review_signer,
            "candidate-b",
            "1",
            {"decision": "approved"},
            "Review",
        )

        with self.assertRaisesRegex(
            exceptions.VerificationError,
            "Release candidate mismatch: candidate-a != candidate-b",
        ):
            ReleaseEvidenceSet(build, review).verify(
                [self.build_signer.public_key],
                [self.review_signer.public_key],
            )

    def test_pair_rejects_unauthorized_signer_before_payload_checks(self):
        build = ReleaseEvidence.sign(
            ReleaseEvidenceRole.BUILD,
            self.build_signer,
            self.candidate_id,
            "1",
            {"artifact": "sha256:one"},
            "Build",
        )
        review = ReleaseEvidence.sign(
            ReleaseEvidenceRole.REVIEW,
            self.review_signer,
            self.candidate_id,
            "1",
            {"decision": "approved"},
            "Review",
        )

        with self.assertRaises(exceptions.UnverifiedSignatureError):
            ReleaseEvidenceSet(build, review).verify(
                [self.review_signer.public_key],
                [self.review_signer.public_key],
            )

    def test_pair_requires_signed_materials_and_rationale(self):
        build = ReleaseEvidence.sign(
            ReleaseEvidenceRole.BUILD,
            self.build_signer,
            self.candidate_id,
            "1",
            {"artifact": "sha256:one"},
            "Build",
        )
        review = ReleaseEvidence.sign(
            ReleaseEvidenceRole.REVIEW,
            self.review_signer,
            self.candidate_id,
            "1",
            {"decision": "approved"},
            "Review",
        )
        payload = {
            "role": ReleaseEvidenceRole.REVIEW.value,
            "releaseCandidateId": self.candidate_id,
            "version": "1",
            "rationale": "Review",
        }
        malformed_envelope = Envelope(
            json.dumps(payload).encode(),
            DEFAULT_PAYLOAD_TYPE,
            {},
        )
        malformed_envelope.sign(self.review_signer)
        review = ReleaseEvidence(ReleaseEvidenceRole.REVIEW, malformed_envelope)

        with self.assertRaises(exceptions.FormatError):
            ReleaseEvidenceSet(build, review).verify(
                [self.build_signer.public_key],
                [self.review_signer.public_key],
            )

    def test_pair_requires_signed_rationale(self):
        build = ReleaseEvidence.sign(
            ReleaseEvidenceRole.BUILD,
            self.build_signer,
            self.candidate_id,
            "1",
            {"artifact": "sha256:one"},
            "Build",
        )
        payload = {
            "role": ReleaseEvidenceRole.REVIEW.value,
            "releaseCandidateId": self.candidate_id,
            "version": "1",
            "materials": {"decision": "approved"},
        }
        malformed_envelope = Envelope(
            json.dumps(payload).encode(),
            DEFAULT_PAYLOAD_TYPE,
            {},
        )
        malformed_envelope.sign(self.review_signer)
        review = ReleaseEvidence(ReleaseEvidenceRole.REVIEW, malformed_envelope)

        with self.assertRaises(exceptions.FormatError):
            ReleaseEvidenceSet(build, review).verify(
                [self.build_signer.public_key],
                [self.review_signer.public_key],
            )

    def test_rejects_wrong_role_and_invalid_payload(self):
        evidence = ReleaseEvidence.sign(
            ReleaseEvidenceRole.BUILD,
            self.build_signer,
            self.candidate_id,
            "1",
            {"artifact": "sha256:one"},
            "Build",
        )

        with self.assertRaises(ValueError):
            ReleaseEvidenceSet(evidence, evidence)

        evidence.envelope.payload = b"not-json"
        with self.assertRaises(exceptions.FormatError):
            evidence.payload()

    def test_round_trip_preserves_envelopes_and_versions(self):
        build = ReleaseEvidence.sign(
            ReleaseEvidenceRole.BUILD,
            self.build_signer,
            self.candidate_id,
            "1",
            {"artifact": "sha256:one"},
            "Build",
        )
        review = ReleaseEvidence.sign(
            ReleaseEvidenceRole.REVIEW,
            self.review_signer,
            self.candidate_id,
            "2",
            {"decision": "approved"},
            "Review",
        )
        evidence_set = ReleaseEvidenceSet(build, review)

        decoded = ReleaseEvidenceSet.from_dict(copy.deepcopy(evidence_set.to_dict()))

        self.assertEqual(decoded, evidence_set)
        self.assertEqual(decoded.build.payload()["version"], "1")
        self.assertEqual(decoded.review.payload()["version"], "2")


if __name__ == "__main__":
    unittest.main()
