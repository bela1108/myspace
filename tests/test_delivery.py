# -*- coding: utf-8 -*-

import json
import unittest

from signedjson.delivery import (
    TicketError,
    assess_ticket,
    create_delivery_request,
    export_ticket,
    import_ticket,
    issue_ticket,
    recover_tickets,
    sign_approval_merge,
    verify_ticket,
)
from signedjson.key import generate_signing_key, get_verify_key
from signedjson.sign import sign_json, verify_signed_json


class DeliveryTicketTestCase(unittest.TestCase):
    def setUp(self):
        self.signing_key = generate_signing_key("publisher")
        self.verify_key = get_verify_key(self.signing_key)
        self.material_id = "material-42"
        self.material_digest = "sha256:0123456789abcdef"

    def make_request(self, roles=("legal", "security"), **kwargs):
        return create_delivery_request(
            self.material_id, self.material_digest, roles, **kwargs
        )

    def test_same_material_gets_independent_request_ids(self):
        request_a = self.make_request()
        request_b = self.make_request()

        self.assertEqual(request_a.material_id, request_b.material_id)
        self.assertEqual(request_a.material_digest, request_b.material_digest)
        self.assertNotEqual(request_a.request_id, request_b.request_id)

    def test_offline_round_trip_keeps_signature_valid(self):
        request = self.make_request()
        ticket = issue_ticket(
            request,
            "legal",
            "publisher",
            self.signing_key,
            ticket_id="ticket-legal-1",
        )

        verify_ticket(ticket, "publisher", self.verify_key)
        payload = export_ticket(ticket)
        recovered = import_ticket(payload)
        verify_signed_json(recovered, "publisher", self.verify_key)
        self.assertEqual(recovered, ticket)

    def test_ticket_for_another_request_is_valid_but_not_approved(self):
        request_a = self.make_request()
        request_b = self.make_request(roles=("legal",))
        ticket_b = issue_ticket(
            request_b,
            "legal",
            "publisher",
            self.signing_key,
            ticket_id="ticket-b-legal-1",
        )

        # The issuer signature really is valid, so it passes raw verification.
        verify_ticket(ticket_b, "publisher", self.verify_key)
        verify_signed_json(ticket_b, "publisher", self.verify_key)

        assessment = assess_ticket(
            request_a, ticket_b, "publisher", self.verify_key
        )
        self.assertTrue(assessment.signature_valid)
        self.assertFalse(assessment.request_bound)
        self.assertFalse(assessment.accepted)
        self.assertIn(request_b.request_id, assessment.reason)

        result_a = recover_tickets(
            request_a, [export_ticket(ticket_b)], "publisher", self.verify_key
        )
        self.assertFalse(result_a.approved)
        self.assertEqual(result_a.missing_roles, ("legal", "security"))
        self.assertEqual(result_a.accepted_tickets, ())

        merge_record = sign_approval_merge(
            result_a, request_a, "merger", self.signing_key
        )
        verify_signed_json(merge_record, "merger", self.verify_key)
        self.assertFalse(merge_record["approved"])

        result_b = recover_tickets(
            request_b, [export_ticket(ticket_b)], "publisher", self.verify_key
        )
        self.assertTrue(result_b.approved)

    def test_duplicate_recovery_is_idempotent(self):
        request = self.make_request()
        legal = issue_ticket(
            request,
            "legal",
            "publisher",
            self.signing_key,
            ticket_id="ticket-legal-1",
        )
        security = issue_ticket(
            request,
            "security",
            "publisher",
            self.signing_key,
            ticket_id="ticket-security-1",
        )
        legal_payload = export_ticket(legal)

        result = recover_tickets(
            request,
            [legal_payload, legal_payload, security],
            "publisher",
            self.verify_key,
        )
        self.assertTrue(result.approved)
        self.assertEqual(result.approved_roles, ("legal", "security"))
        self.assertEqual(len(result.accepted_tickets), 2)
        self.assertEqual(len(result.duplicates), 1)

    def test_conflicting_ticket_ids_are_accepted_by_neither(self):
        request = self.make_request()
        legal = issue_ticket(
            request,
            "legal",
            "publisher",
            self.signing_key,
            ticket_id="shared-id",
        )
        security = issue_ticket(
            request,
            "security",
            "publisher",
            self.signing_key,
            ticket_id="shared-id",
        )

        result = recover_tickets(
            request, [legal, security], "publisher", self.verify_key
        )
        self.assertFalse(result.approved)
        self.assertEqual(result.accepted_tickets, ())
        self.assertEqual(result.conflicting_ticket_ids, ("shared-id",))

    def test_tampered_copy_does_not_poison_the_valid_ticket(self):
        request = self.make_request(roles=("legal",))
        valid = issue_ticket(
            request,
            "legal",
            "publisher",
            self.signing_key,
            ticket_id="ticket-legal-1",
        )
        tampered = json.loads(export_ticket(valid))
        tampered["role"] = "security"

        result = recover_tickets(
            request, [tampered, valid], "publisher", self.verify_key
        )
        self.assertTrue(result.approved)
        self.assertEqual(result.conflicting_ticket_ids, ())

    def test_delegated_ticket_satisfies_delegated_role(self):
        request = self.make_request(
            delegations={"security": "qa-lead"}
        )
        legal = issue_ticket(
            request,
            "legal",
            "publisher",
            self.signing_key,
            ticket_id="ticket-legal-1",
        )
        security = issue_ticket(
            request,
            "security",
            "publisher",
            self.signing_key,
            delegated_to="qa-lead",
            ticket_id="ticket-security-1",
        )
        self.assertEqual(security["delegated_to"], "qa-lead")

        result = recover_tickets(
            request,
            [legal, export_ticket(security)],
            "publisher",
            self.verify_key,
        )
        self.assertTrue(result.approved)
        self.assertEqual(result.approved_roles, ("legal", "security"))

        with self.assertRaises(TicketError):
            issue_ticket(
                request,
                "security",
                "publisher",
                self.signing_key,
                delegated_to="not-the-delegate",
            )

    def test_missing_and_malformed_tickets_are_reported(self):
        request = self.make_request()
        legal = issue_ticket(
            request,
            "legal",
            "publisher",
            self.signing_key,
            ticket_id="ticket-legal-1",
        )

        result = recover_tickets(
            request, [legal, "not json"], "publisher", self.verify_key
        )
        self.assertFalse(result.approved)
        self.assertEqual(result.approved_roles, ("legal",))
        self.assertEqual(result.missing_roles, ("security",))
        self.assertIn("ticket is not valid JSON", result.assessments[1].reason)

        empty = recover_tickets(request, [], "publisher", self.verify_key)
        self.assertFalse(empty.approved)
        self.assertEqual(empty.missing_roles, ("legal", "security"))

    def test_legacy_ticket_shape_remains_readable(self):
        request = self.make_request(roles=("legal",))
        legacy_ticket = sign_json(
            {
                "request_id": request.request_id,
                "material_id": request.material_id,
                "material_digest": request.material_digest,
                "role": "legal",
            },
            "publisher",
            self.signing_key,
        )
        self.assertNotIn("type", legacy_ticket)
        self.assertNotIn("version", legacy_ticket)

        verify_signed_json(legacy_ticket, "publisher", self.verify_key)
        recovered = import_ticket(export_ticket(legacy_ticket))
        assessment = assess_ticket(
            request, recovered, "publisher", self.verify_key
        )
        self.assertTrue(assessment.signature_valid)
        self.assertTrue(assessment.structure_valid)
        self.assertTrue(assessment.accepted)

        result = recover_tickets(
            request, [export_ticket(legacy_ticket)], "publisher", self.verify_key
        )
        self.assertTrue(result.approved)

        unbound_legacy = sign_json(
            {"material_id": request.material_id, "role": "legal"},
            "publisher",
            self.signing_key,
        )
        verify_signed_json(unbound_legacy, "publisher", self.verify_key)
        unbound_assessment = assess_ticket(
            request, unbound_legacy, "publisher", self.verify_key
        )
        self.assertTrue(unbound_assessment.signature_valid)
        self.assertFalse(unbound_assessment.request_bound)
        self.assertFalse(unbound_assessment.accepted)


if __name__ == "__main__":
    unittest.main()
