#!/usr/bin/env python3
"""Acceptance tests for explainable per-key counting-Bloom diagnostics."""

import random
import sys
import tempfile
import time
import unittest
from pathlib import Path

this_dir = Path(__file__).parent
sys.path.insert(0, str(this_dir))
sys.path.insert(0, str(this_dir.parent))

from probables import CountingBloomFilter, KeyFrequencyDiagnosis, diagnose_key_frequency  # noqa: E402
from probables.constants import UINT32_T_MAX  # noqa: E402


def controlled_hash(patterns, fallback_start=900):
    """Build a deterministic hash with explicitly controlled index patterns."""

    def hash_function(key, depth):
        if key in patterns:
            values = list(patterns[key])
            if len(values) < depth:
                values.extend([values[-1]] * (depth - len(values)))
            return values[:depth]
        return [fallback_start + index for index in range(depth)]

    return hash_function


class TestKeyFrequencyDiagnostic(unittest.TestCase):
    """Controlled short samples and the 10,000-query property acceptance run."""

    def test_controlled_all_slots_coincide_recovers_seven(self):
        """Seven writes at four coincident slots make the old report read 28."""
        cbf = CountingBloomFilter(10, 0.05, hash_function=controlled_hash({"target": [10] * 4}))
        self.assertEqual(4, cbf.number_hashes)
        self.assertEqual(63, cbf.number_bits)

        self.assertEqual(28, cbf.add("target", 7))  # old add()/check() report the inflated reading
        self.assertEqual(28, cbf.check("target"))

        diagnosis = cbf.diagnose("target")
        self.assertIsInstance(diagnosis, KeyFrequencyDiagnosis)
        self.assertEqual((28, 28, 28, 28), diagnosis.raw_readings)
        self.assertEqual(28, diagnosis.legacy_reading)
        self.assertEqual(1, len(diagnosis.buckets))
        bucket = diagnosis.buckets[0]
        self.assertEqual(10, bucket.index)
        self.assertEqual((0, 1, 2, 3), bucket.hash_slots)
        self.assertEqual(4, bucket.multiplicity)
        self.assertEqual(28, bucket.raw_count)
        self.assertEqual(7, bucket.upper_bound)
        self.assertEqual(7, bucket.quotient)
        self.assertEqual(0, bucket.remainder)
        self.assertTrue(diagnosis.exact_pattern)
        self.assertEqual(7, diagnosis.recovered_count)
        self.assertEqual(7, diagnosis.upper_bound)
        self.assertEqual(0, diagnosis.lower_bound)
        self.assertIn("Exact zero-collision reconstruction: 7 write(s)", diagnosis.explain())

        self.assertEqual(diagnosis.to_dict(), cbf.diagnose_frequency("target").to_dict())
        self.assertEqual(diagnosis.upper_bound, cbf.frequency_diagnosis("target").upper_bound)
        self.assertEqual(diagnosis.upper_bound, cbf.key_frequency_diagnosis("target").upper_bound)
        alt_diagnosis = cbf.diagnose_alt(cbf.hashes("target"))
        self.assertEqual(diagnosis.to_dict(), alt_diagnosis.to_dict() | {"key": "target"})
        self.assertEqual(
            diagnosis.upper_bound,
            diagnose_key_frequency(cbf, key="target").upper_bound,
        )

    def test_controlled_partial_overlap_groups_multiplicity(self):
        """Different repetition factors produce one shared integer upper bound."""
        patterns = {"target": [10, 10, 10, 20]}
        cbf = CountingBloomFilter(10, 0.05, hash_function=controlled_hash(patterns))
        cbf.add("target", 7)

        diagnosis = cbf.diagnose("target")
        self.assertEqual((21, 21, 21, 7), diagnosis.raw_readings)
        self.assertEqual(7, diagnosis.legacy_reading)
        self.assertEqual(
            [(10, 3, 21, 7, 0), (20, 1, 7, 7, 0)],
            [
                (
                    bucket.index,
                    bucket.multiplicity,
                    bucket.raw_count,
                    bucket.upper_bound,
                    bucket.remainder,
                )
                for bucket in diagnosis.buckets
            ],
        )
        self.assertTrue(diagnosis.exact_pattern)
        self.assertEqual(7, diagnosis.recovered_count)
        self.assertEqual((0, 7), diagnosis.range)

    def test_collision_makes_fixed_multiplier_unsupported_and_range_explicit(self):
        """A colliding key changes the bucket without changing the target's seven writes."""
        patterns = {
            "target": [10, 10, 10, 10],
            "collider": [10, 30, 31, 32],
        }
        cbf = CountingBloomFilter(10, 0.05, hash_function=controlled_hash(patterns))
        cbf.add("target", 7)
        cbf.add("collider", 5)  # one of its four slots collides at bucket 10

        raw_bucket = cbf.bloom[10]
        self.assertEqual(33, raw_bucket)  # 4 * 7 + 1 * 5
        self.assertEqual(8, raw_bucket // 4)  # the fixed multiplier correction is already wrong
        self.assertEqual(33, cbf.check("target"))

        diagnosis = cbf.diagnose("target")
        self.assertEqual((33, 33, 33, 33), diagnosis.raw_readings)
        self.assertEqual(8, diagnosis.upper_bound)
        self.assertEqual(0, diagnosis.lower_bound)
        self.assertIsNone(diagnosis.recovered_count)
        self.assertFalse(diagnosis.exact_pattern)
        self.assertFalse(diagnosis.has_saturated_bucket)
        self.assertLessEqual(diagnosis.lower_bound, 7)
        self.assertGreaterEqual(diagnosis.upper_bound, 7)
        self.assertEqual((0, 8), diagnosis.range)
        self.assertIn("Collision excess", diagnosis.explain())

        evidence = diagnosis.buckets[0]
        self.assertEqual(8, evidence.upper_bound)
        self.assertEqual(1, evidence.remainder)
        alt_diagnosis = diagnose_key_frequency(cbf, hashes=cbf.hashes("target"))
        self.assertEqual(diagnosis.to_dict(), alt_diagnosis.to_dict() | {"key": "target"})

    def test_multiple_collision_positions_keep_true_count_in_range(self):
        """Each ordinary bucket contributes an independent integer upper constraint."""
        patterns = {
            "target": [10, 10, 10, 20],
            "repeat_collider": [20, 20, 20, 20],
            "single_collider": [10, 30, 31, 32],
        }
        cbf = CountingBloomFilter(10, 0.05, hash_function=controlled_hash(patterns))
        cbf.add("target", 7)
        cbf.add("repeat_collider", 1)  # adds four to bucket 20
        cbf.add("single_collider", 3)  # adds three to bucket 10

        diagnosis = cbf.diagnose("target")
        self.assertEqual(24, cbf.bloom[10])  # 3 * 7 + 3
        self.assertEqual(11, cbf.bloom[20])  # 1 * 7 + 4
        self.assertEqual(8, diagnosis.buckets[0].upper_bound)  # floor(24 / 3)
        self.assertEqual(11, diagnosis.buckets[1].upper_bound)  # floor(11 / 1)
        self.assertEqual(8, diagnosis.upper_bound)
        self.assertFalse(diagnosis.exact_pattern)
        self.assertIsNone(diagnosis.recovered_count)
        self.assertTrue(diagnosis.lower_bound <= 7 <= diagnosis.upper_bound)

    def test_saturated_bucket_has_no_finite_upper_bound(self):
        """Saturation is reported separately; ordinary positions still constrain the range."""
        saturated_only = CountingBloomFilter(10, 0.05, hash_function=controlled_hash({"target": [10] * 4}))
        saturated_only.bloom[10] = UINT32_T_MAX - 2
        saturated_only.add("target", 7)
        diagnosis = saturated_only.diagnose("target")

        self.assertEqual(UINT32_T_MAX, saturated_only.bloom[10])
        self.assertTrue(diagnosis.has_saturated_bucket)
        self.assertTrue(diagnosis.buckets[0].saturated)
        self.assertIsNone(diagnosis.buckets[0].upper_bound)
        self.assertIsNone(diagnosis.upper_bound)
        self.assertEqual((0, None), diagnosis.range)
        self.assertIn("no finite upper bound", diagnosis.explain())

        mixed = CountingBloomFilter(10, 0.05, hash_function=controlled_hash({"target": [10, 10, 10, 20]}))
        mixed.bloom[10] = UINT32_T_MAX - 1
        mixed.add("target", 7)
        mixed_diagnosis = mixed.diagnose("target")
        self.assertTrue(mixed_diagnosis.has_saturated_bucket)
        self.assertEqual(7, mixed_diagnosis.upper_bound)
        self.assertTrue(mixed_diagnosis.lower_bound <= 7 <= mixed_diagnosis.upper_bound)

    def test_reopen_serialized_summary_uses_same_diagnosis(self):
        """The diagnosis is derived from persisted raw buckets and needs no new format state."""
        patterns = {
            "target": [10, 10, 10, 10],
            "collider": [10, 30, 31, 32],
        }
        hash_function = controlled_hash(patterns)
        cbf = CountingBloomFilter(10, 0.05, hash_function=hash_function)
        cbf.add("target", 7)
        cbf.add("collider", 5)
        expected = cbf.diagnose("target").to_dict()

        from_bytes = CountingBloomFilter.frombytes(bytes(cbf), hash_function=hash_function)
        self.assertEqual(bytes(cbf), bytes(from_bytes))
        self.assertEqual(expected, from_bytes.diagnose("target").to_dict())

        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "frequency-summary.cbf"
            cbf.export(path)
            from_file = CountingBloomFilter(filepath=path, hash_function=hash_function)
            self.assertEqual(expected, from_file.diagnose("target").to_dict())
            self.assertEqual(8, from_file.diagnose("target").upper_bound)

        default_cbf = CountingBloomFilter(100, 0.01)
        default_cbf.add("target", 7)
        default_cbf.add("collider", 2)
        default_loaded = CountingBloomFilter.frombytes(bytes(default_cbf))
        self.assertEqual(
            default_cbf.diagnose("target").to_dict(),
            default_loaded.diagnose("target").to_dict(),
        )

    def test_ten_thousand_queries_always_keep_actual_count_in_range(self):
        """Run 10,000 diagnostic queries over randomized colliding insertions."""
        rng = random.Random(20261212)
        cbf = CountingBloomFilter(est_elements=500, false_positive_rate=0.05)
        keys = [f"diagnostic-key-{index}" for index in range(300)]
        actual_counts = {key: 0 for key in keys}
        for key in keys:
            count = rng.randint(1, 12)
            cbf.add(key, count)
            actual_counts[key] += count

        query_count = 0
        collision_bucket_checks = 0
        started = time.perf_counter()
        for query_index in range(10_000):
            if query_index % 7 == 0:
                key = f"unseen-key-{query_index}"
                actual = 0
            else:
                key = rng.choice(keys)
                actual = actual_counts[key]

            diagnosis = cbf.diagnose(key)
            query_count += 1

            hashes = cbf.hashes(key)
            indexes = [hash_value % cbf.number_bits for hash_value in hashes[: cbf.number_hashes]]
            self.assertEqual(tuple(cbf.bloom[index] for index in indexes), diagnosis.raw_readings)
            self.assertEqual(cbf.check(key), diagnosis.legacy_reading)
            self.assertEqual(0, diagnosis.lower_bound)

            finite_bounds = [bucket.upper_bound for bucket in diagnosis.buckets if bucket.upper_bound is not None]
            expected_upper = min(finite_bounds) if finite_bounds else None
            self.assertEqual(expected_upper, diagnosis.upper_bound)

            if diagnosis.upper_bound is not None:
                self.assertLessEqual(actual, diagnosis.upper_bound)

            for bucket in diagnosis.buckets:
                if not bucket.saturated:
                    self.assertGreaterEqual(bucket.raw_count, bucket.multiplicity * actual)
                if actual > 0 and bucket.raw_count > bucket.multiplicity * actual:
                    collision_bucket_checks += 1

        elapsed = time.perf_counter() - started
        self.assertEqual(10_000, query_count)
        self.assertGreater(collision_bucket_checks, 0)
        self.assertLess(elapsed, 15.0)
        print(f"10,000 diagnoses completed in {elapsed:.3f}s; collision bucket checks={collision_bucket_checks}")


if __name__ == "__main__":
    unittest.main()
