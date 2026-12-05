"""Unit tests for DSSE-gated package publishing."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from hashlib import sha256
from io import BytesIO

from securesystemslib.dsse import Envelope
from securesystemslib.publisher import (
    DEFAULT_PAYLOAD_TYPE,
    PackagePublisher,
    PublisherError,
)
from securesystemslib.signer import CryptoSigner


class TestPackagePublisher(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(dir=os.getcwd())
        self.root = os.path.join(self.temp_dir, "publisher")
        self.builder = CryptoSigner.generate_ed25519()
        self.verifier = CryptoSigner.generate_ed25519()
        self.publisher = PackagePublisher(
            self.root,
            {
                "builder": self.builder.public_key,
                "verifier": self.verifier.public_key,
            },
        )

    def tearDown(self):
        shutil.rmtree(self.temp_dir)

    def _envelope(self, signer: CryptoSigner, content: bytes, number: int):
        digest = sha256(content).hexdigest()
        role = "builder" if signer is self.builder else "verifier"
        payload = {
            "package": "widget",
            "digest": digest,
            "role": role,
            "attestation_id": f"{role}-{number}",
        }
        envelope = Envelope(
            json.dumps(payload, sort_keys=True).encode("utf-8"),
            DEFAULT_PAYLOAD_TYPE,
            {},
        )
        envelope.sign(signer)
        return envelope

    def test_two_required_roles_promote_candidate(self):
        content = b"widget build 1"
        digest = sha256(content).hexdigest()

        result = self.publisher.publish(
            "widget",
            BytesIO(content),
            [
                self._envelope(self.builder, content, 1),
                self._envelope(self.verifier, content, 1),
            ],
        )

        self.assertTrue(result.promoted)
        self.assertEqual(self.publisher.get_test_digest("widget"), digest)
        self.assertEqual(self.publisher.get_release_digest("widget"), digest)
        with open(os.path.join(self.root, "release-index.json"), encoding="utf-8") as f:
            release_index = json.load(f)
        self.assertEqual(release_index["packages"]["widget"], digest)
        with open(result.test_path, "rb") as stored_package:
            self.assertEqual(stored_package.read(), content)

        reloaded = PackagePublisher(
            self.root,
            {
                "builder": self.builder.public_key,
                "verifier": self.verifier.public_key,
            },
        )
        self.assertEqual(reloaded.get_release_digest("widget"), digest)
        self.assertEqual(
            len(reloaded.get_candidate("widget", digest)["attestations"]),
            2,
        )

    def test_missing_independent_role_keeps_release_on_old_package(self):
        old_content = b"widget build 1"
        old_digest = sha256(old_content).hexdigest()
        self.publisher.publish(
            "widget",
            BytesIO(old_content),
            [
                self._envelope(self.builder, old_content, 1),
                self._envelope(self.verifier, old_content, 1),
            ],
        )

        new_content = b"widget build 2"
        new_digest = sha256(new_content).hexdigest()
        result = self.publisher.publish(
            "widget",
            BytesIO(new_content),
            [self._envelope(self.builder, new_content, 2)],
        )

        self.assertFalse(result.promoted)
        self.assertEqual(self.publisher.get_test_digest("widget"), new_digest)
        self.assertEqual(self.publisher.get_release_digest("widget"), old_digest)
        self.assertEqual(result.missing_roles, frozenset({"verifier"}))
        candidate = self.publisher.get_candidate("widget", new_digest)
        self.assertEqual(set(candidate["roles"]), {"builder"})
        self.assertTrue(
            os.path.exists(candidate["attestations"]["builder-2"]["envelope_path"])
        )

        completed = self.publisher.publish(
            "widget",
            BytesIO(new_content),
            [self._envelope(self.verifier, new_content, 2)],
        )
        self.assertTrue(completed.promoted)
        self.assertEqual(self.publisher.get_release_digest("widget"), new_digest)

    def test_duplicate_role_and_replayed_attestation_do_not_add_role(self):
        content = b"widget build 1"
        digest = sha256(content).hexdigest()
        result = self.publisher.publish(
            "widget",
            BytesIO(content),
            [
                self._envelope(self.builder, content, 1),
                self._envelope(self.builder, content, 2),
            ],
        )

        self.assertFalse(result.promoted)
        self.assertEqual(result.roles, frozenset({"builder"}))
        with self.assertRaises(PublisherError):
            self.publisher.publish(
                "widget",
                BytesIO(content),
                [self._envelope(self.builder, content, 1)],
            )
        candidate = self.publisher.get_candidate("widget", digest)
        self.assertEqual(len(candidate["attestations"]), 2)
        events = self.publisher.get_audit_events("widget", digest)
        self.assertIn(
            "attestation_duplicate_role",
            {event["event"] for event in events},
        )
        rejection = events[-1]
        self.assertEqual(rejection["event"], "attestation_rejected")
        self.assertIn("already been used", rejection["reason"])

    def test_rejected_candidate_is_audited_without_changing_indexes(self):
        content = b"widget build 1"
        envelope = self._envelope(self.builder, content, 1)
        envelope.payload = b'{"tampered": true}'

        with self.assertRaises(PublisherError):
            self.publisher.publish("widget", BytesIO(content), [envelope])

        self.assertIsNone(self.publisher.get_test_digest("widget"))
        self.assertIsNone(self.publisher.get_release_digest("widget"))
        events = self.publisher.get_audit_events("widget")
        self.assertEqual(events[-1]["event"], "attestation_rejected")
        reloaded = PackagePublisher(
            self.root,
            {
                "builder": self.builder.public_key,
                "verifier": self.verifier.public_key,
            },
        )
        self.assertEqual(
            reloaded.get_audit_events("widget")[-1]["event"],
            "attestation_rejected",
        )
        materials_dir = os.path.join(self.root, "materials")
        self.assertTrue(
            not os.path.exists(materials_dir) or not os.listdir(materials_dir),
        )

    def test_payload_identity_and_role_must_match_candidate(self):
        content = b"widget build 1"
        digest = sha256(content).hexdigest()
        wrong_digest = sha256(b"different").hexdigest()
        wrong_identity_payload = {
            "package": "widget",
            "digest": wrong_digest,
            "role": "builder",
            "attestation_id": "wrong-identity",
        }
        wrong_identity = Envelope(
            json.dumps(wrong_identity_payload).encode("utf-8"),
            DEFAULT_PAYLOAD_TYPE,
            {},
        )
        wrong_identity.sign(self.builder)

        with self.assertRaises(PublisherError):
            self.publisher.publish("widget", BytesIO(content), [wrong_identity])

        wrong_role_payload = {
            "package": "widget",
            "digest": digest,
            "role": "verifier",
            "attestation_id": "wrong-role",
        }
        wrong_role = Envelope(
            json.dumps(wrong_role_payload).encode("utf-8"),
            DEFAULT_PAYLOAD_TYPE,
            {},
        )
        wrong_role.sign(self.builder)
        with self.assertRaises(PublisherError):
            self.publisher.publish("widget", BytesIO(content), [wrong_role])

        unknown_signer = CryptoSigner.generate_ed25519()
        with self.assertRaises(PublisherError):
            self.publisher.publish(
                "widget",
                BytesIO(content),
                [self._envelope(unknown_signer, content, 3)],
            )

    def test_same_name_new_build_uses_content_identity(self):
        first_content = b"first"
        first_digest = sha256(first_content).hexdigest()
        second_content = b"second"
        second_digest = sha256(second_content).hexdigest()

        first = self.publisher.publish(
            "widget",
            BytesIO(first_content),
            [self._envelope(self.builder, first_content, 1)],
        )
        second = self.publisher.publish(
            "widget",
            BytesIO(second_content),
            [self._envelope(self.builder, second_content, 2)],
        )

        self.assertNotEqual(first.digest, second.digest)
        self.assertEqual(first.digest, first_digest)
        self.assertEqual(second.digest, second_digest)
        self.assertEqual(
            set(self.publisher.state["candidates"]["widget"]),
            {first_digest, second_digest},
        )

    def test_attestation_id_cannot_be_replayed_for_another_build(self):
        first_content = b"first"
        first_digest = sha256(first_content).hexdigest()
        second_content = b"second"
        second_digest = sha256(second_content).hexdigest()
        self.publisher.publish(
            "widget",
            BytesIO(first_content),
            [self._envelope(self.builder, first_content, 1)],
        )

        replay_payload = {
            "package": "widget",
            "digest": second_digest,
            "role": "builder",
            "attestation_id": "builder-1",
        }
        replay = Envelope(
            json.dumps(replay_payload, sort_keys=True).encode("utf-8"),
            DEFAULT_PAYLOAD_TYPE,
            {},
        )
        replay.sign(self.builder)

        with self.assertRaises(PublisherError):
            self.publisher.publish("widget", BytesIO(second_content), [replay])
        self.assertNotIn(
            second_digest,
            self.publisher.state["candidates"]["widget"],
        )
        self.assertEqual(self.publisher.get_test_digest("widget"), first_digest)


if __name__ == "__main__":
    unittest.main()
