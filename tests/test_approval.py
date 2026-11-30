# -*- coding: utf-8 -*-
#
# Copyright 2026 The Matrix.org Foundation C.I.C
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

from signedjson.approval import (
    Requirement,
    SignerRegistry,
    TestimonyArchive,
    body_digest,
    evaluate_approval,
)
from signedjson.key import generate_signing_key, get_verify_key
from signedjson.sign import sign_json


def make_payload(case, statement):
    return {"case": case, "statement": statement, "layer": 1}


class ApprovalTestCase(unittest.TestCase):
    def setUp(self):
        self.registry = SignerRegistry()

        self.alice_key = generate_signing_key("a1")
        self.bob_key = generate_signing_key("b1")
        self.carol_key = generate_signing_key("c1")
        self.registry.add_key("alice", get_verify_key(self.alice_key))
        self.registry.add_key("bob", get_verify_key(self.bob_key))
        self.registry.add_key("carol", get_verify_key(self.carol_key))

        # alice and bob may testify; carol has no testimony permission.
        self.registry.grant_permission("alice", "testify", not_before=0)
        self.registry.grant_permission("bob", "testify", not_before=0)

        self.archive = TestimonyArchive(self.registry)

        self.doc1 = make_payload("C-1", "alice saw it")
        self.doc2 = make_payload("C-1", "bob saw it too")
        sign_json(self.doc1, "alice", self.alice_key)
        sign_json(self.doc2, "bob", self.bob_key)

    def requirements(self):
        return [
            Requirement(body_digest(self.doc1), "alice", "testify"),
            Requirement(body_digest(self.doc2), "bob", "testify"),
        ]

    def test_all_collected_before_snapshot_approves(self):
        self.archive.receive(self.doc1, "alice", received_at=100)
        self.archive.receive(self.doc2, "bob", received_at=120)
        decision = evaluate_approval(
            self.archive, self.requirements(), snapshot_at=150
        )
        self.assertTrue(decision.approved)
        self.assertEqual(decision.signature_valid_but_not_approved(), [])

    def test_late_testimony_not_retroactively_recognised(self):
        self.archive.receive(self.doc1, "alice", received_at=100)
        # bob's testimony arrives after the snapshot: validly signed but late.
        self.archive.receive(self.doc2, "bob", received_at=200)
        decision = evaluate_approval(
            self.archive, self.requirements(), snapshot_at=150
        )
        self.assertFalse(decision.approved)

        # The audit trail shows bob's entry passes signature verification
        # yet does not count towards business approval.
        rejected = decision.signature_valid_but_not_approved()
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0]["entry"]["signer"], "bob")
        self.assertTrue(rejected[0]["signature_valid"])
        self.assertFalse(rejected[0]["in_snapshot"])
        self.assertFalse(rejected[0]["counted"])

        # A later snapshot that explicitly includes bob's testimony approves.
        later = evaluate_approval(
            self.archive, self.requirements(), snapshot_at=250
        )
        self.assertTrue(later.approved)

        # Re-evaluating the original snapshot still fails: late testimony
        # is never retroactively recognised.
        again = evaluate_approval(
            self.archive, self.requirements(), snapshot_at=150
        )
        self.assertFalse(again.approved)

    def test_parallel_testimony_not_recognised(self):
        # carol submits a validly signed testimony in parallel; it is not
        # part of the declared requirement set.
        doc3 = make_payload("C-1", "carol chimes in")
        sign_json(doc3, "carol", self.carol_key)

        self.archive.receive(self.doc1, "alice", received_at=100)
        self.archive.receive(self.doc2, "bob", received_at=120)
        entry3 = self.archive.receive(doc3, "carol", received_at=110)
        self.assertTrue(entry3.signature_valid)

        decision = evaluate_approval(
            self.archive, self.requirements(), snapshot_at=150
        )
        self.assertTrue(decision.approved)
        # carol's parallel testimony is archived but unrecognised.
        self.assertEqual(len(decision.unrecognised), 1)
        self.assertEqual(decision.unrecognised[0]["signer"], "carol")

    def test_missing_permission_not_counted(self):
        # carol is a known signer but lacks the "testify" permission.
        doc3 = make_payload("C-1", "carol claims she saw it")
        sign_json(doc3, "carol", self.carol_key)
        self.archive.receive(doc3, "carol", received_at=100)

        requirements = [Requirement(body_digest(doc3), "carol", "testify")]
        decision = evaluate_approval(
            self.archive, requirements, snapshot_at=150
        )
        self.assertFalse(decision.approved)

        rejected = decision.signature_valid_but_not_approved()
        self.assertEqual(len(rejected), 1)
        self.assertTrue(rejected[0]["signature_valid"])
        self.assertFalse(rejected[0]["permission_ok"])

    def test_permission_snapshot_at_receipt_time(self):
        # dave only gains the permission at t=300; a testimony received
        # before that keeps its receipt-time (empty) permission snapshot.
        dave_key = generate_signing_key("d1")
        self.registry.add_key("dave", get_verify_key(dave_key))
        self.registry.grant_permission("dave", "testify", not_before=300)

        doc = make_payload("C-2", "dave saw it")
        sign_json(doc, "dave", dave_key)
        entry = self.archive.receive(doc, "dave", received_at=100)
        self.assertEqual(entry.permissions, ())

        requirements = [Requirement(body_digest(doc), "dave", "testify")]
        decision = evaluate_approval(
            self.archive, requirements, snapshot_at=400
        )
        self.assertFalse(decision.approved)

    def test_tampered_body_fails_verification(self):
        self.archive.receive(self.doc1, "alice", received_at=100)
        tampered = dict(self.doc1)
        tampered["statement"] = "alice saw nothing"
        entry = self.archive.receive(tampered, "alice", received_at=110)
        self.assertFalse(entry.signature_valid)

        requirements = [Requirement(body_digest(self.doc1), "alice", "testify")]
        decision = evaluate_approval(
            self.archive, requirements, snapshot_at=150
        )
        # The untampered copy still satisfies the requirement...
        self.assertTrue(decision.approved)

        # ...but the tampered body is a different identity and is not
        # recognised as the required testimony.
        requirements = [Requirement(body_digest(tampered), "alice", "testify")]
        decision = evaluate_approval(
            self.archive, requirements, snapshot_at=150
        )
        self.assertFalse(decision.approved)
        candidate = decision.reports[0].candidates[0]
        self.assertFalse(candidate["signature_valid"])
        self.assertFalse(candidate["counted"])

    def test_archive_records_three_attributes_independently(self):
        entry = self.archive.receive(self.doc1, "alice", received_at=100)
        record = entry.as_dict()
        self.assertEqual(record["body_digest"], body_digest(self.doc1))
        self.assertEqual(record["permissions"], ["testify"])
        self.assertEqual(record["received_at"], 100)
        self.assertTrue(record["signature_valid"])

    def test_explain_reports_every_requirement(self):
        self.archive.receive(self.doc1, "alice", received_at=100)
        self.archive.receive(self.doc2, "bob", received_at=200)
        decision = evaluate_approval(
            self.archive, self.requirements(), snapshot_at=150
        )
        explanation = decision.explain()
        self.assertFalse(explanation["approved"])
        self.assertEqual(explanation["snapshot_at"], 150)
        self.assertEqual(len(explanation["requirements"]), 2)
        self.assertTrue(explanation["requirements"][0]["satisfied"])
        self.assertFalse(explanation["requirements"][1]["satisfied"])

