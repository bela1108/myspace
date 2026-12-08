#!/usr/bin/env python3
"""Tests for the exact receipt ledger and compact removable index."""

import io
import sys
import tempfile
import unittest
from pathlib import Path

this_dir = Path(__file__).parent
sys.path.insert(0, str(this_dir.parent))

from probables import ReceiptRegistry, ReceiptRegistryError  # noqa: E402
from probables.receipt_registry import ReceiptRegistry as CompatReceiptRegistry  # noqa: E402
from probables.receipts import ReceiptState  # noqa: E402

COLLISION_A = "kmbaudjantlo"
COLLISION_B = "lfjbpyjhzflg"


class TestReceiptRegistry(unittest.TestCase):
    def test_basic_lifecycle_and_compatibility_exports(self):
        self.assertIs(CompatReceiptRegistry, ReceiptRegistry)

        registry = ReceiptRegistry(capacity=8)
        self.assertEqual(ReceiptState.ACTIVE, 1)
        self.assertEqual(ReceiptState.REVOKED, 2)

        self.assertTrue(registry.register("receipt-1"))
        self.assertFalse(registry.register("receipt-1"))
        self.assertIn("receipt-1", registry)
        self.assertTrue(registry.is_valid("receipt-1"))
        self.assertEqual(len(registry), 1)
        self.assertEqual(registry.registered_count, 1)
        self.assertEqual(registry.active_ids(), ["receipt-1"])

        self.assertTrue(registry.revoke("receipt-1"))
        self.assertFalse(registry.revoke("receipt-1"))
        self.assertFalse(registry.is_valid("receipt-1"))
        self.assertTrue(registry.is_revoked("receipt-1"))
        self.assertEqual(registry.state("receipt-1"), ReceiptState.REVOKED)
        self.assertEqual(registry.revoked_ids(), ["receipt-1"])
        self.assertEqual(registry.revoked_count, 1)
        self.assertEqual(registry.revoke_delivery("receipt-1"), "already_revoked")

    def test_unknown_and_duplicate_revocations_do_not_harm_other_receipts(self):
        registry = ReceiptRegistry(capacity=16)
        registry.register(COLLISION_A)
        registry.register(COLLISION_B)
        registry.register("normal-receipt")

        self.assertFalse(registry.revoke("never-registered"))
        self.assertEqual(registry.revoke_delivery("another-unknown"), "unknown")
        self.assertEqual(registry.unknown_revocation_count, 2)

        self.assertTrue(registry.is_valid(COLLISION_A))
        self.assertTrue(registry.is_valid(COLLISION_B))
        self.assertTrue(registry.is_valid("normal-receipt"))
        self.assertEqual(registry.index.check(COLLISION_A), 2)

        self.assertTrue(registry.revoke(COLLISION_A))
        self.assertFalse(registry.is_valid(COLLISION_A))
        self.assertTrue(registry.is_valid(COLLISION_B))
        self.assertTrue(registry.is_valid("normal-receipt"))
        self.assertEqual(registry.index.check(COLLISION_B), 1)

        self.assertFalse(registry.revoke(COLLISION_A))
        self.assertEqual(registry.duplicate_revocation_count, 1)
        self.assertTrue(registry.is_valid(COLLISION_B))
        self.assertTrue(registry.is_valid("normal-receipt"))
        self.assertEqual(registry.index.check(COLLISION_B), 1)

    def test_save_reopen_and_replayed_registration_keeps_revocation(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "receipt-ledger.json"
            registry = ReceiptRegistry(capacity=16)
            registry.register(COLLISION_A)
            registry.register(COLLISION_B)
            registry.register(b"binary-receipt")
            registry.revoke(COLLISION_A)
            registry.revoke("ghost")

            registry.save(path)
            reopened = ReceiptRegistry.load(path)

            self.assertTrue(reopened.is_revoked(COLLISION_A))
            self.assertFalse(reopened.is_valid(COLLISION_A))
            self.assertTrue(reopened.is_valid(COLLISION_B))
            self.assertTrue(reopened.is_valid(b"binary-receipt"))
            self.assertEqual(reopened.unknown_revocation_count, 1)

            self.assertFalse(reopened.register(COLLISION_A))
            self.assertFalse(reopened.is_valid(COLLISION_A))
            self.assertTrue(reopened.is_valid(COLLISION_B))

            restored_from_json = ReceiptRegistry.from_json(registry.to_json())
            self.assertTrue(restored_from_json.is_revoked(COLLISION_A))
            self.assertTrue(restored_from_json.is_valid(COLLISION_B))

            stream_restored = ReceiptRegistry.load(io.StringIO(registry.to_json()))
            self.assertTrue(stream_restored.is_valid(COLLISION_B))

    def test_event_replay_and_window_advance_are_bounded(self):
        registry = ReceiptRegistry(capacity=16)
        registry.replay(
            [
                ("register", "a"),
                ("add", "b"),
                {"type": "register", "id": "c"},
                {"op": "revoke", "receipt_id": "a"},
                ("revoke", "a"),
                {"type": "revoke", "id": "missing"},
            ]
        )

        self.assertFalse(registry.is_valid("a"))
        self.assertTrue(registry.is_valid("b"))
        self.assertTrue(registry.is_valid("c"))
        self.assertEqual(registry.duplicate_revocation_count, 1)
        self.assertEqual(registry.unknown_revocation_count, 1)

        for window_id in range(32):
            self.assertEqual(registry.advance_window(window_id), window_id)
        self.assertEqual(registry.window, 31)
        self.assertEqual(registry.prune_history(), 31)
        self.assertEqual(registry.active_count, 2)

        with self.assertRaises(ReceiptRegistryError):
            registry.replay([("unknown-operation", "a")])

    def test_revocation_churn_compacts_index_within_budget(self):
        count = 10_000
        registry = ReceiptRegistry(capacity=count)
        for receipt_id in range(count):
            registry.register(receipt_id)

        revoked_count = count - 100
        for receipt_id in range(revoked_count):
            self.assertTrue(registry.revoke(receipt_id))

        self.assertEqual(registry.active_count, 100)
        self.assertLessEqual(registry.bytes_per_active_receipt(), 32.0)
        for receipt_id in range(revoked_count):
            self.assertTrue(registry.is_revoked(receipt_id))
        for receipt_id in range(revoked_count, count):
            self.assertTrue(registry.is_valid(receipt_id))

    def test_100000_fictional_ids_match_exact_ledger_and_memory_budget(self):
        count = 100_000
        registry = ReceiptRegistry(capacity=count)
        expected_active = set()

        for receipt_id in range(count):
            self.assertTrue(registry.register(receipt_id))
            expected_active.add(receipt_id)

        for fictional_id in range(count, count * 2):
            self.assertFalse(registry.revoke(fictional_id))

        self.assertEqual(registry.unknown_revocation_count, count)
        self.assertEqual(registry.registered_count, count)
        self.assertEqual(len(registry._ledger), count)
        self.assertEqual(set(registry.active_ids()), expected_active)

        stats = registry.stats()
        self.assertLessEqual(stats["memory_bytes"], 32 * count)
        self.assertLess(stats["bytes_per_active_receipt"], 32.0)
        self.assertEqual(stats["index_quotient"], 17)

        for window_id in range(1_000):
            registry.advance_window(window_id)
        self.assertEqual(registry.window, 999)
        self.assertEqual(registry.registered_count, count)
        self.assertEqual(registry.active_count, count)


if __name__ == "__main__":
    unittest.main()
