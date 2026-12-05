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

from signedjson.batch import (
    PUBLISHED,
    REJECTED,
    REVOKED,
    BatchProcessingError,
    BatchResult,
    DocumentSigner,
    NightlyBatchProcessor,
    PolicyRegistry,
    ReviewTicket,
    SigningPolicy,
    TicketStore,
)
from signedjson.batch.ticket import (
    REASON_BATCH_FAILED,
    REASON_DOCUMENT_MUTATED,
    REASON_SIGNER_REVOKED,
)
from signedjson.key import generate_signing_key, get_verify_key
from signedjson.sign import verify_signed_json


class ProcessorTestCase(unittest.TestCase):
    def setUp(self):
        self.keys = {
            name: generate_signing_key("key-%s" % name)
            for name in ("Alice", "Bob", "Carol")
        }
        self.registry = PolicyRegistry()
        self.policy_v1 = SigningPolicy("v1", ["Alice", "Bob"])
        self.registry.publish(self.policy_v1)
        self.signer = DocumentSigner(lambda name: self.keys[name])
        self.store = TicketStore()
        self.processor = NightlyBatchProcessor(
            self.registry, self.signer, self.store
        )

    def _reviewed_ticket(self, ticket_id, document, sensitive):
        ticket = ReviewTicket(
            ticket_id=ticket_id,
            document=document,
            policy=self.policy_v1,
            sensitive=sensitive,
        )
        ticket.mark_reviewed(approved=True)
        self.store.add(ticket)
        return ticket

    def test_revocation_blocks_sensitive_but_new_snapshot_confirms_other(self):
        sensitive_doc = {"doc": "secret", "level": 2}
        ordinary_doc = {"doc": "routine", "level": 0}
        sensitive = self._reviewed_ticket("T-sensitive", sensitive_doc, True)
        ordinary = ReviewTicket(
            ticket_id="T-ordinary",
            document=ordinary_doc,
            policy=self.policy_v1,
            sensitive=False,
        )
        ordinary.mark_reviewed(approved=True)

        # Between pre-review and confirmation, Bob loses eligibility.  At the
        # same time a new routine policy version is published.
        self.registry.revoke_signer("Bob", "investigation")
        policy_v2 = SigningPolicy("v2", ["Alice", "Carol"])
        self.registry.publish(policy_v2)

        result = self.processor.run_batch(
            "night-1",
            {"T-sensitive": dict(sensitive_doc)},
        )

        self.assertEqual(
            result.to_dict(),
            {
                "batch_id": "night-1",
                "published": [],
                "rejected": ["T-sensitive"],
                "skipped": [],
                "failures": [],
            },
        )
        self.assertEqual(sensitive.status, REVOKED)
        self.assertEqual(sensitive.rejection_codes(), [REASON_SIGNER_REVOKED])

        # The second document reaches the queue only after the first batch;
        # its approval and its reviewed representation are unchanged.
        self.store.add(ordinary)

        # The reviewed sensitive document cannot be published later, even if
        # an identical document is offered again.
        rerun = self.processor.run_batch(
            "night-2",
            {"T-sensitive": dict(sensitive_doc)},
        )
        self.assertEqual(rerun.skipped, ["T-sensitive"])
        self.assertEqual(rerun.published, [])

        # The other approval is unchanged: its document still matches its
        # original representation, so it can be confirmed from a fresh
        # snapshot without re-running human review.
        signed = self.processor.confirm_with_latest_snapshot(
            ordinary, dict(ordinary_doc)
        )
        self.assertEqual(ordinary.status, PUBLISHED)
        unsigned = signed["unsigned"]["signing_policy"]
        self.assertEqual(unsigned["version"], "v2")
        self.assertEqual(unsigned["fingerprint"], policy_v2.fingerprint)
        # The revoked signer never appears on the newly confirmed document.
        self.assertNotIn("Bob", signed["signatures"])
        for name in ("Alice", "Carol"):
            verify_signed_json(
                signed, name, get_verify_key(self.keys[name])
            )

    def test_policy_republication_does_not_change_reviewed_binding(self):
        document = {"doc": "stable"}
        ticket = self._reviewed_ticket("T1", document, False)
        self.registry.publish(SigningPolicy("v2", ["Alice", "Carol"]))

        result = self.processor.run_batch("night-1", {"T1": dict(document)})
        self.assertEqual(result.published, ["T1"])
        signed = ticket.published_document
        self.assertEqual(
            signed["unsigned"]["signing_policy"]["version"], "v1"
        )
        self.assertEqual(
            set(signed["signatures"].keys()), {"Alice", "Bob"}
        )

    def test_mutated_document_is_rejected_and_keeps_earlier_reasons(self):
        document = {"doc": "original"}
        ticket = self._reviewed_ticket("T1", document, False)
        # An earlier batch failure must remain on the audit trail.
        ticket.append_rejection(
            REASON_BATCH_FAILED, "upstream timeout", batch_id="night-0"
        )

        mutated = {"doc": "tampered"}
        result = self.processor.run_batch("night-1", {"T1": mutated})
        self.assertEqual(result.rejected, ["T1"])
        self.assertEqual(ticket.status, REJECTED)
        self.assertEqual(
            ticket.rejection_codes(),
            [REASON_BATCH_FAILED, REASON_DOCUMENT_MUTATED],
        )
        self.assertEqual(ticket.rejections[0].batch_id, "night-0")
        self.assertEqual(ticket.rejections[1].batch_id, "night-1")

    def test_signer_failure_is_retriable_and_reproducible(self):
        document = {"doc": "needs-signing"}
        ticket = self._reviewed_ticket("T1", document, False)

        def flaky_resolver(name):
            if name == "Bob":
                raise RuntimeError("HSM unavailable")
            return self.keys[name]

        processor = NightlyBatchProcessor(
            self.registry, DocumentSigner(flaky_resolver), self.store
        )
        first = processor.run_batch("night-1", {"T1": dict(document)})
        self.assertEqual(first.failures, ["T1"])
        self.assertFalse(first.succeeded)
        self.assertEqual(ticket.rejection_codes(), [REASON_BATCH_FAILED])
        self.assertIn("HSM unavailable", ticket.rejections[0].detail)
        # A failure does not close the ticket, so the same batch can be retried.
        self.assertFalse(ticket.is_terminal())

        healthy = NightlyBatchProcessor(
            self.registry, self.signer, self.store
        )
        second = healthy.run_batch("night-2", {"T1": dict(document)})
        self.assertEqual(second.published, ["T1"])
        self.assertEqual(second.failures, [])
        # The original failure reason is still retrievable after success.
        self.assertEqual(
            ticket.rejection_codes(), [REASON_BATCH_FAILED]
        )
        self.assertEqual(ticket.status, PUBLISHED)

    def test_missing_document_is_a_batch_failure(self):
        document = {"doc": "x"}
        ticket = self._reviewed_ticket("T1", document, False)
        result = self.processor.run_batch("night-1", {})
        self.assertEqual(result.failures, ["T1"])
        self.assertFalse(ticket.is_terminal())

    def test_terminal_tickets_are_skipped(self):
        document = {"doc": "x"}
        rejected = ReviewTicket("T-rej", document, self.policy_v1)
        rejected.mark_reviewed(approved=False)
        published = self._reviewed_ticket("T-pub", document, False)
        published.mark_published({"doc": "x", "signatures": {}})
        self.store.add(rejected)

        result = self.processor.run_batch(
            "night-1",
            {"T-rej": document, "T-pub": document},
        )
        self.assertEqual(result.published, [])
        self.assertEqual(result.rejected, [])
        self.assertEqual(result.failures, [])
        self.assertEqual(result.skipped, ["T-pub", "T-rej"])

    def test_non_sensitive_ticket_blocked_when_all_signers_revoked(self):
        document = {"doc": "routine"}
        ticket = self._reviewed_ticket("T1", document, False)
        self.registry.revoke_signer("Alice", "left")
        self.registry.revoke_signer("Bob", "left")

        result = self.processor.run_batch("night-1", {"T1": dict(document)})
        self.assertEqual(result.rejected, ["T1"])
        self.assertEqual(ticket.status, REVOKED)

    def test_confirm_with_latest_snapshot_refuses_sensitive_and_revoked(self):
        document = {"doc": "routine"}
        sensitive = self._reviewed_ticket("T-s", document, True)
        with self.assertRaises(BatchProcessingError):
            self.processor.confirm_with_latest_snapshot(
                sensitive, dict(document)
            )

        ordinary = self._reviewed_ticket("T-o", document, False)
        with self.assertRaises(BatchProcessingError):
            self.processor.confirm_with_latest_snapshot(
                ordinary, {"doc": "changed"}
            )

        self.registry.revoke_signer("Alice", "left")
        # A partial revocation only filters the withdrawn signer; the
        # unchanged ordinary document is still confirmed by the rest.
        partially_signed = self.processor.confirm_with_latest_snapshot(
            ordinary, dict(document)
        )
        self.assertEqual(
            set(partially_signed["signatures"].keys()), {"Bob"}
        )

        fully_blocked = self._reviewed_ticket("T-blocked", document, False)
        self.registry.revoke_signer("Bob", "left")
        with self.assertRaises(BatchProcessingError):
            self.processor.confirm_with_latest_snapshot(
                fully_blocked, dict(document)
            )

    def test_ticket_store_and_batch_result_helpers(self):
        saves = []
        ticket = ReviewTicket("T1", {"doc": 1}, self.policy_v1)
        store = TicketStore(tickets=[ticket], save=lambda: saves.append(1))
        with self.assertRaises(BatchProcessingError):
            store.add(ticket)
        self.assertIs(store.get("T1"), ticket)
        with self.assertRaises(BatchProcessingError):
            store.get("missing")
        store.save()
        self.assertEqual(saves, [1])

        result = BatchResult("night-1")
        self.assertTrue(result.succeeded)
        result.failures.append("T1")
        self.assertFalse(result.succeeded)
        self.assertIs(result.__eq__("other"), NotImplemented)
        self.assertIn("night-1", repr(result))

        matching = BatchResult("night-1")
        matching.failures.append("T1")
        self.assertEqual(result, matching)
        processor = NightlyBatchProcessor(
            self.registry, self.signer, store
        )
        self.assertEqual(processor.open_tickets(), [ticket])

    def test_signer_rejects_empty_effective_signers(self):
        ticket = self._reviewed_ticket("T1", {"doc": 1}, False)
        with self.assertRaises(ValueError):
            self.signer.sign_document(
                ticket=ticket,
                document={"doc": 1},
                policy=self.policy_v1,
                effective_signers=[],
                batch_id="night-1",
            )


if __name__ == "__main__":
    unittest.main()
