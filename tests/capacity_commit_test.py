#!/usr/bin/env python3
"""Tests for capacity-edge confirmation ledger and deterministic replay."""

import os
import random
import subprocess
import sys
import unittest
from pathlib import Path

THIS_DIR = Path(__file__).resolve().parent
REPO_ROOT = THIS_DIR.parent
sys.path.insert(0, str(THIS_DIR))
sys.path.insert(0, str(REPO_ROOT))

from probables import (  # noqa: E402
    CapacityCommitError,
    CapacityCommitRegistry,
    ConfirmationLedger,
    CountingCuckooFilter,
)
from probables.cuckoo.commit import (  # noqa: E402
    AUTO_EXPAND,
    CONFIRMED,
    DUPLICATE,
    FIXED_REJECT,
    REJECTED,
    InvalidCapacityModeError,
)
from probables.cuckoo.cuckoo import CuckooFilter  # noqa: E402


class FaultInjectingCuckoo(CuckooFilter):
    """Cuckoo filter that fails one relocation inside an explicit expansion."""

    def __init__(self, *args, fail_on_relocation: int = 1, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.fail_on_relocation = fail_on_relocation
        self.relocation_calls = 0
        self.fault_armed = False
        self.fault_enabled = True

    def _expand_logic(self, extra_fingerprint):
        self.fault_armed = True
        try:
            return super()._expand_logic(extra_fingerprint)
        finally:
            self.fault_armed = False

    def _insert_fingerprint(self, fingerprint, idx_1, idx_2):
        if self.fault_armed and self.fault_enabled:
            self.relocation_calls += 1
            if self.relocation_calls == self.fail_on_relocation:
                raise MemoryError("injected expansion relocation failure")
        return super()._insert_fingerprint(fingerprint, idx_1, idx_2)


class TestCapacityCommitRegistry(unittest.TestCase):
    """Capacity commitment invariants."""

    def seed_random(self, seed: int) -> None:
        self.addCleanup(random.setstate, random.getstate())
        random.seed(seed)

    def test_deferred_registration_flushes_after_mode_switch(self) -> None:
        self.seed_random(13)
        registry = CapacityCommitRegistry(
            capacity=8,
            bucket_size=1,
            max_swaps=4,
            mode=FIXED_REJECT,
        )
        accepted = []
        rejected = None
        for index in range(32):
            receipt = registry.register(f"normal-{index}")
            if receipt.accepted:
                accepted.append(receipt.key)
            elif receipt.status == REJECTED:
                rejected = receipt
                break
            else:
                self.fail(f"unexpected receipt status: {receipt.status}")

        self.assertEqual(8, len(accepted))
        self.assertIsNotNone(rejected)
        self.assertEqual("normal-8", rejected.key)
        self.assertEqual(8, rejected.confirmed_before)
        self.assertEqual(8, rejected.confirmed_after)

        deferred = registry.defer("edge-deferred")
        self.assertEqual("deferred", deferred.status)
        self.assertEqual(1, registry.deferred_count)
        self.assertFalse(registry.is_confirmed("edge-deferred"))

        mode_event = registry.set_mode(AUTO_EXPAND)
        self.assertIsNotNone(mode_event)
        self.assertEqual("mode_changed", mode_event.kind)
        self.assertEqual(FIXED_REJECT, mode_event.mode_before)
        self.assertEqual(AUTO_EXPAND, mode_event.mode_after)

        flushed = registry.flush_deferred()
        self.assertEqual(1, len(flushed))
        self.assertEqual(CONFIRMED, flushed[0].status)
        self.assertEqual(8, flushed[0].capacity_before)
        self.assertEqual(16, flushed[0].capacity_after)
        self.assertEqual(0, registry.deferred_count)

        adjacent = []
        for key in ("adjacent-0", "adjacent-1"):
            receipt = registry.register(key)
            self.assertEqual(CONFIRMED, receipt.status)
            adjacent.append(key)

        expected = set(accepted) | {"edge-deferred", *adjacent}
        report = registry.reconcile(expected)
        self.assertTrue(report.ok, report)
        self.assertEqual(11, registry.confirmed_count)

        duplicate = registry.register(accepted[0])
        self.assertEqual(DUPLICATE, duplicate.status)
        self.assertEqual(11, duplicate.confirmed_after)

        registry.set_mode(FIXED_REJECT)
        registry.set_mode(AUTO_EXPAND)
        self.assertTrue(registry.reconcile(expected).ok)

    def test_later_rejection_never_revokes_confirmed_members(self) -> None:
        self.seed_random(0)
        registry = CapacityCommitRegistry(
            capacity=4,
            bucket_size=1,
            max_swaps=1,
            mode=FIXED_REJECT,
        )
        keys = ["k24", "k26", "k2", "k16"]
        for key in keys:
            self.assertEqual(CONFIRMED, registry.register(key).status)

        rejected = registry.register("k32")
        self.assertEqual(REJECTED, rejected.status)
        self.assertEqual("CuckooFilterFullError", rejected.error_type)
        self.assertEqual(4, rejected.confirmed_before)
        self.assertEqual(4, rejected.confirmed_after)
        self.assertEqual(4, registry.confirmed_count)

        report = registry.reconcile(keys)
        self.assertTrue(report.ok, report)
        for key in keys:
            self.assertTrue(registry.is_confirmed(key))
            self.assertTrue(registry.check_candidate(key))

        registry.set_mode(AUTO_EXPAND)
        self.assertEqual(4, registry.confirmed_count)
        self.assertTrue(registry.reconcile(keys).ok)

    def test_failed_expansion_rolls_back_and_keeps_ledger(self) -> None:
        fault = FaultInjectingCuckoo(
            capacity=8,
            bucket_size=1,
            max_swaps=2,
            auto_expand=True,
            fail_on_relocation=1,
        )
        ledger = ConfirmationLedger()
        registry = CapacityCommitRegistry(cuckoo_filter=fault, ledger=ledger, mode=AUTO_EXPAND)
        keys = [f"seed-{index}" for index in range(4)]
        for key in keys:
            self.assertEqual(CONFIRMED, registry.register(key).status)

        with self.assertRaises(CapacityCommitError) as context:
            registry.expand()
        self.assertIsInstance(context.exception.__cause__, MemoryError)
        self.assertEqual(8, fault.capacity)
        self.assertEqual(4, fault.elements_added)
        self.assertEqual(4, registry.confirmed_count)

        failure_event = registry.events[-1]
        self.assertEqual("expansion_failed", failure_event.kind)
        self.assertEqual("MemoryError", failure_event.error_type)
        self.assertTrue(registry.reconcile(keys).ok)

        fault.fault_enabled = False
        event = registry.expand()
        self.assertEqual("expanded", event.kind)
        self.assertEqual(8, event.capacity_before)
        self.assertEqual(16, event.capacity_after)
        self.assertTrue(registry.reconcile(keys).ok)

        recovered = registry.register("after-recovery")
        self.assertEqual(CONFIRMED, recovered.status)
        self.assertTrue(registry.reconcile([*keys, "after-recovery"]).ok)

    def test_scalable_ladder_reaches_32768_without_history_loss(self) -> None:
        self.seed_random(20261209)
        registry = CapacityCommitRegistry(
            capacity=64,
            bucket_size=2,
            max_swaps=16,
            mode=AUTO_EXPAND,
        )
        keys = [f"ladder-member-{index:05d}" for index in range(32768)]
        for index, key in enumerate(keys):
            receipt = registry.register(key)
            self.assertEqual(
                CONFIRMED,
                receipt.status,
                f"key={key} index={index} status={receipt.status} error={receipt.error_message}",
            )

        expansion_rungs = [event.capacity_after for event in registry.events if event.kind == "expanded"]
        self.assertEqual(
            [128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768],
            expansion_rungs,
        )
        self.assertEqual(32768, registry.capacity)
        self.assertEqual(set(keys), set(registry.confirmed_keys()))

        report = registry.reconcile(keys)
        self.assertTrue(report.ok, report)
        for index in range(0, len(keys), 997):
            self.assertTrue(registry.check_candidate(keys[index]))

        registry.set_mode(FIXED_REJECT)
        self.assertTrue(registry.reconcile(keys).ok)
        registry.set_mode(AUTO_EXPAND)
        self.assertTrue(registry.reconcile(keys).ok)

    def test_counting_cuckoo_backend_is_supported(self) -> None:
        counting = CountingCuckooFilter(capacity=16, bucket_size=2, max_swaps=15, auto_expand=False)
        registry = CapacityCommitRegistry(cuckoo_filter=counting, mode=FIXED_REJECT)
        keys = [f"count-{index}" for index in range(12)]
        for key in keys:
            self.assertEqual(CONFIRMED, registry.register(key).status)
        self.assertEqual(12, counting.unique_elements)
        self.assertTrue(registry.reconcile(keys).ok)

    def test_invalid_mode_is_rejected(self) -> None:
        registry = CapacityCommitRegistry(mode=AUTO_EXPAND)
        with self.assertRaises(InvalidCapacityModeError):
            registry.set_mode("capacity-of-no-return")

    def test_replay_script_end_to_end(self) -> None:
        script = REPO_ROOT / "scripts" / "capacity_commit_replay.py"
        env = os.environ.copy()
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [sys.executable, str(script)],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("CAPACITY_COMMIT_REPLAY_OK", result.stdout)


if __name__ == "__main__":
    unittest.main()
