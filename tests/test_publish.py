"""Test cases for post-verification publication checks (publish.py)."""

import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from securesystemslib.dsse import Envelope
from securesystemslib.exceptions import (
    PublishAuthorizationError,
    PublishVerificationError,
    ReceiverUnsubscribedError,
)
from securesystemslib.publish import (
    ChannelDelegation,
    Publisher,
    PublishReport,
    PublishStatus,
    PublishTarget,
    Receiver,
    ReceiverKind,
    ReceiverStatus,
)
from securesystemslib.signer import CryptoSigner

PEMS_DIR = Path(__file__).parent / "data" / "pems"

INTERNAL_CHANNEL = "internal-events"
EXTERNAL_CHANNEL = "external-partners"
EVENT_TYPE = "application/vnd.example.event+json"
METRIC_TYPE = "application/vnd.example.metric+json"


def make_signer() -> CryptoSigner:
    with open(PEMS_DIR / "ed25519_private.pem", "rb") as f:
        private_key = load_pem_private_key(f.read(), None)
    return CryptoSigner(private_key)


def make_generated_signer() -> CryptoSigner:
    return CryptoSigner(Ed25519PrivateKey.generate())


def make_envelope(payload_type: str) -> tuple[Envelope, CryptoSigner]:
    signer = make_signer()
    envelope = Envelope(payload=b"hello world", payload_type=payload_type, signatures={})
    envelope.sign(signer)
    return envelope, signer


class TestPublisher(unittest.TestCase):
    def setUp(self):
        self.publisher = Publisher()

        self.internal = Receiver("internal-1", ReceiverKind.INTERNAL)
        self.external = Receiver(
            "external-1",
            ReceiverKind.EXTERNAL,
            alias="partner-alpha",
            alias_payload_types=frozenset({EVENT_TYPE}),
        )
        self.publisher.register_receiver(self.internal)
        self.publisher.register_receiver(self.external)

        # Independent delegation bindings per channel.
        self.publisher.add_delegation(
            ChannelDelegation(
                INTERNAL_CHANNEL,
                {
                    "internal-1": frozenset({EVENT_TYPE, METRIC_TYPE}),
                    # External receiver gets one payload type on the internal
                    # channel but never on the external channel below.
                    "external-1": frozenset({EVENT_TYPE}),
                },
            )
        )
        self.publisher.add_delegation(
            ChannelDelegation(
                EXTERNAL_CHANNEL,
                {"external-1": frozenset({EVENT_TYPE})},
            )
        )

    def test_verified_but_unauthorized_external_publication_is_located(self):
        """Acceptance: signature verifies, yet external payloadType lacks auth."""

        # The same payload is reused under two different payload types.
        event_envelope, signer = make_envelope(EVENT_TYPE)
        metric_envelope, _ = make_envelope(METRIC_TYPE)
        keys = [signer.public_key]

        targets = [
            PublishTarget(EXTERNAL_CHANNEL, "external-1"),
        ]

        # The authorized payload type is published successfully.
        report = self.publisher.publish_all(event_envelope, targets, keys, 1)
        self.assertEqual(len(report.published), 1)
        self.assertEqual(report.rejected, [])

        # The metric payload type is not part of the external delegation: the
        # envelope itself is correctly signed but publication is rejected.
        report = self.publisher.publish_all(metric_envelope, targets, keys, 1)
        self.assertEqual(report.published, [])
        self.assertEqual(len(report.rejected), 1)

        rejected = report.find_rejection(EXTERNAL_CHANNEL, "external-1", METRIC_TYPE)
        self.assertIsNotNone(rejected)
        assert rejected is not None  # for type checkers
        self.assertIsInstance(rejected.error, PublishAuthorizationError)
        self.assertEqual(rejected.error.channel, EXTERNAL_CHANNEL)
        self.assertEqual(rejected.error.receiver_id, "external-1")
        self.assertEqual(rejected.error.payload_type, METRIC_TYPE)

    def test_same_payload_multiple_types_evaluated_per_envelope(self):
        """Same payload bytes with two payload types are checked independently."""

        event_envelope, signer = make_envelope(EVENT_TYPE)
        metric_envelope, _ = make_envelope(METRIC_TYPE)
        keys = [signer.public_key]
        target = PublishTarget(INTERNAL_CHANNEL, "internal-1")

        # Internal receiver is authorized for both payload types.
        event_report = self.publisher.publish_all(event_envelope, [target], keys, 1)
        metric_report = self.publisher.publish_all(metric_envelope, [target], keys, 1)
        self.assertTrue(event_report.published[0].published)
        self.assertTrue(metric_report.published[0].published)

        # Same payload, but the external receiver only knows the event type.
        external_target = PublishTarget(INTERNAL_CHANNEL, "external-1")
        report = self.publisher.publish_all(metric_envelope, [external_target], keys, 1)
        rejected = report.find_rejection(INTERNAL_CHANNEL, "external-1", METRIC_TYPE)
        self.assertIsNotNone(rejected)
        self.assertIsInstance(rejected.error, PublishAuthorizationError)

    def test_channel_delegations_are_independent(self):
        """Authorization on one channel must not carry over to another."""

        envelope, signer = make_envelope(EVENT_TYPE)
        keys = [signer.public_key]

        # A fresh publisher where external-1 is only bound on the internal
        # channel, not on the external channel.
        publisher = Publisher()
        publisher.register_receiver(self.external)
        publisher.add_delegation(
            ChannelDelegation(INTERNAL_CHANNEL, {"external-1": frozenset({EVENT_TYPE})})
        )
        publisher.add_delegation(ChannelDelegation(EXTERNAL_CHANNEL, {}))

        internal_report = publisher.publish_all(
            envelope,
            [PublishTarget(INTERNAL_CHANNEL, "external-1")],
            keys,
            1,
        )
        self.assertEqual(len(internal_report.published), 1)

        external_report = publisher.publish_all(
            envelope,
            [PublishTarget(EXTERNAL_CHANNEL, "external-1")],
            keys,
            1,
        )
        rejected = external_report.find_rejection(EXTERNAL_CHANNEL, "external-1")
        self.assertIsNotNone(rejected)
        self.assertIsInstance(rejected.error, PublishAuthorizationError)

    def test_explicit_unsubscribe_rejects_publication(self):
        """An unsubscribed receiver is rejected even with a valid signature."""

        envelope, signer = make_envelope(EVENT_TYPE)
        keys = [signer.public_key]
        target = PublishTarget(EXTERNAL_CHANNEL, "external-1")

        self.publisher.unsubscribe(EXTERNAL_CHANNEL, "external-1")
        report = self.publisher.publish_all(envelope, [target], keys, 1)

        rejected = report.find_rejection(EXTERNAL_CHANNEL, "external-1")
        self.assertIsNotNone(rejected)
        self.assertIsInstance(rejected.error, ReceiverUnsubscribedError)

        # The single-target API raises directly.
        with self.assertRaises(ReceiverUnsubscribedError):
            self.publisher.publish(envelope, target, keys, 1)

        # Unsubscribe is channel-specific: the internal channel still works.
        report = self.publisher.publish_all(
            envelope,
            [PublishTarget(INTERNAL_CHANNEL, "external-1")],
            keys,
            1,
        )
        self.assertEqual(len(report.published), 1)

    def test_temporarily_unavailable_security_receiver_defers_publication(self):
        """An unavailable receiver defers instead of failing the publication."""

        envelope, signer = make_envelope(EVENT_TYPE)
        keys = [signer.public_key]
        target = PublishTarget(EXTERNAL_CHANNEL, "external-1")

        self.publisher.set_receiver_status("external-1", ReceiverStatus.UNAVAILABLE)
        report = self.publisher.publish_all(envelope, [target], keys, 1)

        self.assertEqual(report.published, [])
        self.assertEqual(report.rejected, [])
        self.assertEqual(len(report.deferred), 1)
        deferred = report.deferred[0]
        self.assertEqual(deferred.status, PublishStatus.DEFERRED)
        self.assertIsInstance(deferred.error, ConnectionError)

        # Once the receiver recovers, the deferred publication is retried.
        self.publisher.set_receiver_status("external-1", ReceiverStatus.AVAILABLE)
        retried = self.publisher.retry_deferred(envelope, deferred, keys, 1)
        self.assertEqual(retried.status, PublishStatus.PUBLISHED)

    def test_alias_usage_constrained_by_payload_type(self):
        """A code name is allowed only for its bound payload types."""

        event_envelope, signer = make_envelope(EVENT_TYPE)
        metric_envelope, _ = make_envelope(METRIC_TYPE)
        keys = [signer.public_key]

        alias_target = PublishTarget(EXTERNAL_CHANNEL, "external-1", use_alias=True)

        # Alias is permitted for the event payload type.
        report = self.publisher.publish_all(event_envelope, [alias_target], keys, 1)
        self.assertEqual(len(report.published), 1)

        # The metric type is not alias-enabled: rejected despite valid signature.
        report = self.publisher.publish_all(metric_envelope, [alias_target], keys, 1)
        rejected = report.find_rejection(EXTERNAL_CHANNEL, "external-1", METRIC_TYPE)
        self.assertIsNotNone(rejected)
        self.assertIsInstance(rejected.error, PublishAuthorizationError)

    def test_failed_verification_never_reaches_authorization(self):
        """An envelope whose signature does not verify is rejected up front."""

        envelope, signer = make_envelope(EVENT_TYPE)
        other_signer = make_generated_signer()
        target = PublishTarget(EXTERNAL_CHANNEL, "external-1")

        with self.assertRaises(PublishVerificationError) as context:
            self.publisher.publish(envelope, target, [other_signer.public_key], 1)
        self.assertEqual(context.exception.receiver_id, "external-1")
        self.assertEqual(context.exception.payload_type, EVENT_TYPE)

        # Keys used for verification are unrelated to delegation authorization.
        self.assertNotEqual(signer.public_key.keyid, other_signer.public_key.keyid)

    def test_publish_all_continues_after_one_rejection(self):
        """One unauthorized target must not prevent publication to the others."""

        envelope, signer = make_envelope(METRIC_TYPE)
        keys = [signer.public_key]
        targets = [
            PublishTarget(INTERNAL_CHANNEL, "internal-1"),  # authorized
            PublishTarget(EXTERNAL_CHANNEL, "external-1"),  # not authorized
        ]

        report = self.publisher.publish_all(envelope, targets, keys, 1)
        self.assertIsInstance(report, PublishReport)
        self.assertEqual(len(report.published), 1)
        self.assertEqual(len(report.rejected), 1)
        self.assertEqual(report.published[0].target.receiver_id, "internal-1")
        self.assertEqual(report.rejected[0].target.receiver_id, "external-1")
        self.assertIsInstance(
            report.rejected[0].error, PublishAuthorizationError
        )


if __name__ == "__main__":
    unittest.main()
