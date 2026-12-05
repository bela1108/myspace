# -*- coding: utf-8 -*-

# Copyright 2026 The Matrix.org Foundation C.I.C.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import unittest

from signedjson.batch.policy import SigningPolicy, SigningPolicyError
from signedjson.batch.registry import PolicyRegistry
from signedjson.batch.ticket import (
    APPROVED,
    PENDING,
    REASON_SIGNER_REVOKED,
    RejectionReason,
    ReviewTicket,
    ReviewTicketError,
    canonical_representation,
    representation_hash,
    verify_review_bindings,
)


class ReviewTicketTestCase(unittest.TestCase):
    def setUp(self):
        self.policy = SigningPolicy("v1", ["Alice", "Bob"])
        self.document = {"b": 2, "a": 1, "nested": {"z": 0}}

    def test_binds_original_representation_and_policy(self):
        ticket = ReviewTicket("T1", self.document, self.policy)
        expected_bytes = canonical_representation(self.document)
        self.assertEqual(ticket.original_representation, expected_bytes)
        self.assertEqual(
            ticket.representation_digest,
            representation_hash(expected_bytes),
        )
        self.assertEqual(ticket.policy_version, "v1")
        self.assertEqual(ticket.policy_fingerprint, self.policy.fingerprint)
        self.assertEqual(ticket.status, PENDING)

    def test_representation_drift_is_detected(self):
        ticket = ReviewTicket("T1", self.document, self.policy)
        self.assertTrue(ticket.matches_representation(dict(self.document)))
        drifted = dict(self.document)
        drifted["b"] = 999
        self.assertFalse(ticket.matches_representation(drifted))

    def test_rejection_trail_is_append_only(self):
        ticket = ReviewTicket("T1", self.document, self.policy)
        first = ticket.append_rejection("code-a", "first", "night-1")
        second = ticket.append_rejection("code-b", "second", "night-2")
        self.assertEqual((first.sequence, second.sequence), (1, 2))
        self.assertEqual(
            [reason.detail for reason in ticket.rejections],
            ["first", "second"],
        )
        # The exposed trail is a copy and cannot mutate the ticket.
        with self.assertRaises(AttributeError):
            ticket.rejections.append(  # pylint: disable=no-member
                RejectionReason("x", "y")
            )

    def test_review_transitions_and_revocation(self):
        ticket = ReviewTicket("T1", self.document, self.policy)
        self.assertEqual(ticket.mark_reviewed(True), APPROVED)
        ticket.mark_revoked("Bob removed", "night-1")
        self.assertTrue(ticket.is_terminal())
        self.assertEqual(ticket.rejection_codes(), [REASON_SIGNER_REVOKED])
        with self.assertRaises(ReviewTicketError):
            ticket.mark_reviewed(False)

    def test_terminal_tickets_reject_later_transitions(self):
        revoked = ReviewTicket("T1", self.document, self.policy)
        revoked.mark_reviewed(True)
        revoked.mark_revoked("gone")
        with self.assertRaises(ReviewTicketError):
            revoked.mark_revoked("again")
        with self.assertRaises(ReviewTicketError):
            revoked.mark_published({})

        published = ReviewTicket("T2", self.document, self.policy)
        published.mark_reviewed(True)
        published.mark_published({})
        with self.assertRaises(ReviewTicketError):
            published.mark_revoked("gone")

    def test_round_trip_reverifies_bindings(self):
        ticket = ReviewTicket("T1", self.document, self.policy, sensitive=True)
        ticket.mark_reviewed(True)
        ticket.mark_revoked("Bob removed", "night-1")

        restored = ReviewTicket.from_dict(ticket.to_dict(), self.policy)
        self.assertEqual(restored.ticket_id, "T1")
        self.assertEqual(restored.status, ticket.status)
        self.assertEqual(restored.sensitive, True)
        self.assertEqual(restored.rejections, ticket.rejections)
        self.assertEqual(
            restored.original_representation, ticket.original_representation
        )

    def test_round_trip_detects_tampered_representation(self):
        ticket = ReviewTicket("T1", self.document, self.policy)
        payload = ticket.to_dict()
        payload["original_representation"] = '{"a": 1, "b": 3}'
        with self.assertRaises(ReviewTicketError):
            ReviewTicket.from_dict(payload, self.policy)

    def test_round_trip_rejects_wrong_policy(self):
        ticket = ReviewTicket("T1", self.document, self.policy)
        other_policy = SigningPolicy("v2", ["Alice"])
        with self.assertRaises(ReviewTicketError):
            ReviewTicket.from_dict(ticket.to_dict(), other_policy)

    def test_construction_and_helper_error_branches(self):
        with self.assertRaises(ReviewTicketError):
            ReviewTicket("", self.document, self.policy)
        with self.assertRaises(ReviewTicketError):
            canonical_representation(["not", "an", "object"])

        reason = RejectionReason("code", "detail", "batch", 1)
        self.assertIs(reason.__eq__("other"), NotImplemented)
        self.assertIn("code", repr(reason))
        with self.assertRaises(ReviewTicketError):
            RejectionReason.from_dict({"code": "x"})

        ticket = ReviewTicket("T1", self.document, self.policy)
        self.assertFalse(ticket.matches_representation(["bad"]))
        self.assertFalse(ticket.is_terminal())

    def test_from_dict_rejects_malformed_payloads(self):
        ticket = ReviewTicket("T1", self.document, self.policy)
        with self.assertRaises(ReviewTicketError):
            ReviewTicket.from_dict({}, self.policy)
        bad_trail = ticket.to_dict()
        bad_trail["rejections"] = "nope"
        with self.assertRaises(ReviewTicketError):
            ReviewTicket.from_dict(bad_trail, self.policy)

    def test_from_dict_rejects_fingerprint_drift_with_same_version(self):
        ticket = ReviewTicket("T1", self.document, self.policy)
        payload = ticket.to_dict()
        payload["policy_fingerprint"] = "sha256:changed"
        with self.assertRaises(ReviewTicketError):
            ReviewTicket.from_dict(payload, self.policy)

    def test_from_dict_rejects_unknown_status(self):
        ticket = ReviewTicket("T1", self.document, self.policy)
        payload = ticket.to_dict()
        payload["status"] = "mystery"
        with self.assertRaises(ReviewTicketError):
            ReviewTicket.from_dict(payload, self.policy)

    def test_published_document_round_trips(self):
        ticket = ReviewTicket("T1", self.document, self.policy)
        ticket.mark_reviewed(True)
        ticket.mark_published({"doc": 1, "signatures": {}})
        restored = ReviewTicket.from_dict(ticket.to_dict(), self.policy)
        self.assertEqual(
            restored.published_document, {"doc": 1, "signatures": {}}
        )

    def test_iter_open_tickets(self):
        open_ticket = ReviewTicket("T1", self.document, self.policy)
        closed_ticket = ReviewTicket("T2", self.document, self.policy)
        closed_ticket.mark_reviewed(False)
        from signedjson.batch.ticket import iter_open_tickets

        self.assertEqual(
            [
                item.ticket_id
                for item in iter_open_tickets([open_ticket, closed_ticket])
            ],
            ["T1"],
        )


class BindingVerificationTestCase(unittest.TestCase):
    def test_policy_fingerprint_mismatch_is_reported(self):
        policy = SigningPolicy("v1", ["Alice"])
        registry = PolicyRegistry()
        registry.publish(policy)
        ticket = ReviewTicket("T1", {"doc": 1}, policy)

        problems = verify_review_bindings(ticket, {"doc": 1}, registry)
        self.assertEqual(problems, [])

        # Simulate a registry whose stored definition for v1 was replaced.
        replaced = SigningPolicy("v1", ["Alice", "Mallory"])
        registry._policies["v1"] = replaced
        problems = verify_review_bindings(ticket, {"doc": 1}, registry)
        self.assertEqual(len(problems), 1)
        self.assertIn("fingerprint", problems[0])

    def test_unknown_policy_is_reported(self):
        policy = SigningPolicy("v1", ["Alice"])
        registry = PolicyRegistry()
        ticket = ReviewTicket("T1", {"doc": 1}, policy)
        problems = verify_review_bindings(ticket, {"doc": 1}, registry)
        self.assertTrue(problems)
        with self.assertRaises(SigningPolicyError):
            registry.resolve("v1", policy.fingerprint)


if __name__ == "__main__":
    unittest.main()
