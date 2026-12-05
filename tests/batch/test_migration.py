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
    APPROVED,
    PENDING,
    REJECTED,
    PolicyRegistry,
    SigningPolicy,
    migrate_legacy_records,
)
from signedjson.batch.migration import MigrationError, SCHEMA_VERSION
from signedjson.batch.ticket import REASON_MIGRATION


LEGACY_ROWS = [
    {
        "ticket_id": "L1",
        "document": {"doc": "one"},
        "signers": ["Alice", "Bob"],
        "decision": "approved",
        "sensitive": True,
    },
    {
        "ticket_id": "L2",
        "document": {"doc": "two"},
        "signers": ["Carol"],
        "decision": "rejected",
    },
    {
        "ticket_id": "L3",
        "document": {"doc": "three"},
        "signers": ["Alice"],
        "decision": "pending",
    },
]


class MigrationTestCase(unittest.TestCase):
    def test_migration_is_deterministic_and_binds_snapshots(self):
        first_registry = PolicyRegistry()
        first = migrate_legacy_records(LEGACY_ROWS, first_registry)

        second_registry = PolicyRegistry()
        second = migrate_legacy_records(LEGACY_ROWS, second_registry)

        self.assertEqual(
            [ticket.to_dict() for ticket in first],
            [ticket.to_dict() for ticket in second],
        )
        self.assertEqual(
            [ticket.status for ticket in first],
            [APPROVED, REJECTED, PENDING],
        )
        for ticket in first:
            self.assertEqual(ticket.rejection_codes(), [REASON_MIGRATION])
            self.assertIn(str(SCHEMA_VERSION), ticket.rejections[0].detail)

        # Reconstructed per-row policy snapshots are published and resolvable.
        ticket = first[0]
        policy = first_registry.resolve(
            ticket.policy_version, ticket.policy_fingerprint
        )
        self.assertEqual(policy.version, "legacy-L1")
        self.assertEqual(policy.signers, ("Alice", "Bob"))
        self.assertTrue(ticket.sensitive)

        # Re-migrating into the same registry is idempotent.
        again = migrate_legacy_records(LEGACY_ROWS, first_registry)
        self.assertEqual(
            [item.policy_fingerprint for item in again],
            [item.policy_fingerprint for item in first],
        )

    def test_migration_against_named_policy_version(self):
        registry = PolicyRegistry()
        policy = SigningPolicy("v9", ["Alice", "Bob"])
        registry.publish(policy)
        rows = [
            {
                "ticket_id": "L1",
                "document": {"doc": "one"},
                "signers": ["Alice", "Bob"],
                "decision": "approved",
                "policy_version": "v9",
            }
        ]
        tickets = migrate_legacy_records(rows, registry)
        self.assertEqual(tickets[0].policy_version, "v9")
        self.assertEqual(tickets[0].policy_fingerprint, policy.fingerprint)

    def test_migration_rejects_signer_mismatch(self):
        registry = PolicyRegistry()
        registry.publish(SigningPolicy("v9", ["Alice", "Bob"]))
        rows = [
            {
                "ticket_id": "L1",
                "document": {"doc": "one"},
                "signers": ["Alice"],
                "decision": "approved",
                "policy_version": "v9",
            }
        ]
        with self.assertRaises(MigrationError):
            migrate_legacy_records(rows, registry)

    def test_migration_validates_rows(self):
        registry = PolicyRegistry()
        malformed = [
            {
                "ticket_id": "L1",
                "document": {"doc": "one"},
                "signers": [],
                "decision": "approved",
            },
            {
                "ticket_id": "L2",
                "document": {"doc": "two"},
                "signers": ["Alice"],
                "decision": "maybe",
            },
            {
                "ticket_id": "L3",
                "signers": ["Alice"],
                "decision": "approved",
            },
        ]
        for row in malformed:
            with self.assertRaises(MigrationError):
                migrate_legacy_records([row], registry)

    def test_migration_wraps_invalid_document(self):
        registry = PolicyRegistry()
        row = {
            "ticket_id": "L1",
            "document": ["not", "an", "object"],
            "signers": ["Alice"],
            "decision": "pending",
        }
        with self.assertRaises(MigrationError):
            migrate_legacy_records([row], registry)

    def test_migration_unknown_named_policy(self):
        registry = PolicyRegistry()
        row = {
            "ticket_id": "L1",
            "document": {"doc": 1},
            "signers": ["Alice"],
            "decision": "pending",
            "policy_version": "missing",
        }
        with self.assertRaises(Exception):
            migrate_legacy_records([row], registry)

    def test_migration_falls_back_to_existing_legacy_snapshot(self):
        registry = PolicyRegistry()
        existing = SigningPolicy("legacy-L1", ["Alice", "Bob"])
        registry.publish(existing)
        row = {
            "ticket_id": "L1",
            "document": {"doc": 1},
            "signers": ["Carol"],
            "decision": "pending",
        }
        tickets = migrate_legacy_records([row], registry)
        self.assertEqual(
            tickets[0].policy_fingerprint, existing.fingerprint
        )


if __name__ == "__main__":
    unittest.main()
