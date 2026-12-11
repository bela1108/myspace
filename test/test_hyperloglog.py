import math
import pickle
import struct
import unittest
import warnings
from unittest.mock import patch

import numpy as np

from datasketch.hyperloglog import (
    HyperLogLog,
    HyperLogLogEstimate,
    HyperLogLogPlusPlus,
    HyperLogLogStatus,
)
from test.utils import fake_hash_func


class TestHyperLogLog(unittest.TestCase):
    _class = HyperLogLog

    def test_init(self):
        h = self._class(4, hashfunc=fake_hash_func)
        self.assertEqual(h.m, 1 << 4)
        self.assertEqual(len(h.reg), h.m)
        self.assertTrue(all(i == 0 for i in h.reg))

    def test_init_from_reg(self):
        reg = np.array([1 for _ in range(1 << 4)], dtype=np.int8)
        h = self._class(reg=reg, hashfunc=fake_hash_func)
        self.assertEqual(h.p, 4)
        h2 = self._class(p=4, hashfunc=fake_hash_func)
        self.assertEqual(h.p, h2.p)

    def test_count_from_unsigned_reg(self):
        original = self._class(p=10)
        for value in range(10000):
            original.update(str(value).encode())

        reg = np.frombuffer(original.digest().tobytes(), dtype=np.uint8)
        restored = self._class(reg=reg)

        self.assertEqual(restored.count(), original.count())
        self.assertEqual(reg.dtype, np.uint8)
        np.testing.assert_array_equal(reg, original.reg)

    def test_is_empty(self):
        h = self._class()
        self.assertTrue(h.is_empty())

    def test_update(self):
        h = self._class(4, hashfunc=fake_hash_func)
        h.update(0b00011111)
        self.assertEqual(h.reg[0b1111], self._class._hash_range_bit - 4)
        h.update(0xFFFFFFF1)
        self.assertEqual(h.reg[1], 1)
        h.update(0x000000F5)
        self.assertEqual(h.reg[5], self._class._hash_range_bit - 4 - 3)

    def test_merge(self):
        h1 = self._class(4, hashfunc=fake_hash_func)
        h2 = self._class(4, hashfunc=fake_hash_func)
        h1.update(0b00011111)
        h2.update(0xFFFFFFF1)
        h1.merge(h2)
        self.assertEqual(h1.reg[0b1111], self._class._hash_range_bit - 4)
        self.assertEqual(h1.reg[1], 1)

    def test_count(self):
        h = self._class(4, hashfunc=fake_hash_func)
        h.update(0b00011111)
        h.update(0xFFFFFFF1)
        h.update(0xFFFFFFF5)
        # We can't really verify the correctness here, just to make sure
        # no syntax error
        # See benchmarks for the accuracy of the cardinality estimation.
        h.count()

    def test_serialize(self):
        h = self._class(4, hashfunc=fake_hash_func)
        buf = bytearray(h.bytesize())
        h.serialize(buf)
        self.assertEqual(h.p, struct.unpack_from("B", bytes(buf), 0)[0])

    def test_deserialize(self):
        h = self._class(4, hashfunc=fake_hash_func)
        h.update(123)
        h.update(33)
        h.update(12)
        h.update(0xFFFFFFF1)
        buf = bytearray(h.bytesize())
        h.serialize(buf)
        hd = self._class.deserialize(buf)
        self.assertEqual(hd.p, h.p)
        self.assertEqual(hd.m, h.m)
        self.assertTrue(all(i == j for i, j in zip(h.reg, hd.reg)))

    def test_pickle(self):
        h = self._class(4, hashfunc=fake_hash_func)
        h.update(123)
        h.update(33)
        h.update(12)
        h.update(0xFFFFFF1)
        p = pickle.loads(pickle.dumps(h))
        self.assertEqual(p.m, h.m)
        self.assertEqual(p.p, h.p)
        self.assertTrue(np.array_equal(p.reg, h.reg))

    def test_union(self):
        h1 = self._class(4, hashfunc=fake_hash_func)
        h2 = self._class(4, hashfunc=fake_hash_func)
        h3 = self._class(4, hashfunc=fake_hash_func)
        h1.update(0b00011111)
        h2.update(0xFFFFFFF1)
        h3.update(0x000000F5)
        h = self._class.union(h1, h2, h3)
        self.assertEqual(h.reg[0b1111], self._class._hash_range_bit - 4)
        self.assertEqual(h.reg[1], 1)
        self.assertEqual(h.reg[5], self._class._hash_range_bit - 4 - 3)
        self.assertIs(h.hashfunc, fake_hash_func)
        h.update(0x000000A7)

    def test_eq(self):
        h1 = self._class(4, hashfunc=fake_hash_func)
        h2 = self._class(4, hashfunc=fake_hash_func)
        h3 = self._class(4, hashfunc=fake_hash_func)
        h4 = self._class(8, hashfunc=fake_hash_func)
        h1.update(0b00011111)
        h2.update(0xFFFFFFF1)
        h3.update(0b00011111)
        h4.update(0b00011111)
        self.assertNotEqual(h1, h2)
        self.assertEqual(h1, h3)
        self.assertNotEqual(h1, h4)

    def test_copy(self):
        h1 = self._class(4, hashfunc=fake_hash_func)
        h1.update(0b00011111)
        h2 = h1.copy()
        self.assertEqual(h1, h2)
        self.assertEqual(h1.hashfunc, h2.hashfunc)


class TestHyperLogLogSpecific(unittest.TestCase):
    def test_hyperloglog_large_card_est(self):
        reg = np.array([27 for i in range(1 << 4)], dtype=np.int8)
        with patch.object(HyperLogLog, "_largerange_correction") as mock_method:
            mock_method.return_value = 0
            h = HyperLogLog(reg=reg)
            h.count()
        self.assertTrue(mock_method.called)

    def test_hyperloglog_small_card_est(self):
        # Linear counting is only used when at least one register is zero.
        reg = np.array([1 for i in range(1 << 4)], dtype=np.int8)
        reg[0] = 0
        with patch.object(HyperLogLog, "_linearcounting") as mock_method:
            mock_method.return_value = 0
            h = HyperLogLog(reg=reg)
            h.count()
        self.assertTrue(mock_method.called)

    def test_hyperloglog_small_range_no_zero_register(self):
        # The raw estimate is at or below 2.5 * m but no register is zero, so
        # linear counting must be skipped and the raw estimate returned.
        reg = np.ones(1 << 4, dtype=np.int8)
        h = HyperLogLog(reg=reg)
        raw = h.alpha * float(h.m**2) / np.sum(2.0 ** (-h.reg))
        self.assertLessEqual(raw, 2.5 * h.m)
        with patch.object(HyperLogLog, "_linearcounting") as mock_method:
            result = h.count()
        self.assertFalse(mock_method.called)
        self.assertAlmostEqual(result, raw)

    def test_hyperloglog_small_range_no_zero_register_natural_data(self):
        # With p=4 and 34 distinct items (default hash function) every register
        # is non-zero while the raw estimate is below 2.5 * m.
        h = HyperLogLog(p=4)
        for i in range(34):
            h.update(("4-59-%d" % i).encode())
        self.assertEqual(np.count_nonzero(h.reg), h.m)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            result = h.count()
        self.assertGreater(result, 0)
        self.assertLessEqual(result, 2.5 * h.m)


class TestHyperLogLogStatus(unittest.TestCase):
    p = 15
    m = 1 << p
    bound = 1 << 32
    boundary_below_rank17_count = 14502
    boundary_above_rank17_count = 14501

    def _registers_near_boundary(self, rank17_count):
        reg = np.full(self.m, 18, dtype=np.int8)
        reg[:rank17_count] = 17
        return reg

    def test_uninitialized_register_snapshot_without_raw_elements(self):
        h = HyperLogLog(p=self.p)
        reading = h.count_with_status()

        self.assertIsInstance(reading, HyperLogLogEstimate)
        self.assertIs(reading.status, HyperLogLogStatus.UNINITIALIZED)
        self.assertTrue(reading.is_uninitialized)
        self.assertEqual(reading.estimate, 0.0)
        self.assertEqual(reading.value, reading.estimate)
        self.assertEqual(reading.zero_registers, self.m)
        self.assertEqual(reading.saturation_bound, self.bound)
        self.assertEqual(h.count(), 0.0)
        self.assertIs(h.get_status(), HyperLogLogStatus.UNINITIALIZED)

        status, estimate = reading
        self.assertIs(status, reading.status)
        self.assertEqual(estimate, reading.estimate)

    def test_small_register_snapshot_uses_linear_count(self):
        reg = np.zeros(self.m, dtype=np.int8)
        reg[0] = 1
        h = HyperLogLog(p=self.p, reg=reg)
        reading = h.count_with_status()
        expected = h._linearcounting(self.m - 1)

        self.assertIs(reading.status, HyperLogLogStatus.NORMAL)
        self.assertTrue(reading.is_normal)
        self.assertEqual(reading.zero_registers, self.m - 1)
        self.assertAlmostEqual(reading.estimate, expected)
        self.assertAlmostEqual(float(reading), expected)
        self.assertEqual(reading.raw_estimate, h._raw_estimate())

    def test_32bit_boundary_sides_and_64bit_control(self):
        below_reg = self._registers_near_boundary(self.boundary_below_rank17_count)
        above_reg = self._registers_near_boundary(self.boundary_above_rank17_count)
        below = HyperLogLog(p=self.p, reg=below_reg)
        above = HyperLogLog(p=self.p, reg=above_reg)
        below_reading = below.count_with_status()
        above_reading = above.count_with_status()

        self.assertLess(below_reading.raw_estimate, self.bound)
        self.assertGreater(above_reading.raw_estimate, self.bound)
        self.assertIs(below_reading.status, HyperLogLogStatus.NEAR_SATURATION)
        self.assertTrue(below_reading.is_near_saturated)
        self.assertTrue(math.isfinite(below_reading.estimate))
        self.assertGreater(below_reading.estimate, self.bound)

        self.assertIs(above_reading.status, HyperLogLogStatus.SATURATED)
        self.assertTrue(above_reading.is_saturated)
        self.assertTrue(math.isinf(above_reading.estimate))
        self.assertFalse(math.isnan(above.count()))
        self.assertTrue(math.isinf(above.count()))

        control_below = HyperLogLogPlusPlus(p=self.p, reg=below_reg.copy())
        control_above = HyperLogLogPlusPlus(p=self.p, reg=above_reg.copy())
        self.assertTrue(math.isfinite(control_below.count()))
        self.assertTrue(math.isfinite(control_above.count()))
        self.assertEqual(control_below.count(), below_reading.raw_estimate)
        self.assertEqual(control_above.count(), above_reading.raw_estimate)
        control_below_reading = control_below.count_with_status()
        control_above_reading = control_above.count_with_status()
        self.assertIs(control_below_reading.status, HyperLogLogStatus.NORMAL)
        self.assertIs(control_above_reading.status, HyperLogLogStatus.NORMAL)
        self.assertEqual(control_above_reading.estimate, control_above.count())

    def test_archive_roundtrip_and_sixteen_merge_replay(self):
        reg = self._registers_near_boundary(self.boundary_above_rank17_count)
        source = HyperLogLog(p=self.p, reg=reg)
        before = source.count_with_status()
        archive = bytearray(source.bytesize())
        source.serialize(archive)

        self.assertEqual(len(archive), 1 + self.m)
        restored = HyperLogLog.deserialize(bytes(archive))
        self.assertEqual(restored.p, self.p)
        self.assertEqual(restored.bytesize(), len(archive))
        np.testing.assert_array_equal(restored.reg, reg)

        after = restored.count_with_status()
        self.assertEqual(after.status, before.status)
        self.assertEqual(after.estimate, before.estimate)
        self.assertEqual(after.raw_estimate, before.raw_estimate)
        self.assertEqual(after.saturation_ratio, before.saturation_ratio)

        merged = HyperLogLog(p=self.p)
        for _ in range(16):
            batch = HyperLogLog.deserialize(bytes(archive))
            self.assertIs(batch.count_with_status().status, HyperLogLogStatus.SATURATED)
            merged.merge(batch)

        replay = merged.count_with_status()
        self.assertIs(replay.status, HyperLogLogStatus.SATURATED)
        self.assertEqual(replay.raw_estimate, before.raw_estimate)
        np.testing.assert_array_equal(merged.reg, reg)

        roundtrip = bytearray(merged.bytesize())
        merged.serialize(roundtrip)
        self.assertEqual(bytes(roundtrip), bytes(archive))

        pickled = pickle.loads(pickle.dumps(source))
        self.assertIs(pickled.count_with_status().status, HyperLogLogStatus.SATURATED)

    def test_sixteen_batch_merges_cross_32bit_boundary(self):
        final_reg = self._registers_near_boundary(self.boundary_above_rank17_count)
        batches = []
        indices = np.arange(self.m)

        for batch_index in range(16):
            batch_reg = np.zeros(self.m, dtype=np.int8)
            selected = indices % 16 == batch_index
            batch_reg[selected] = final_reg[selected]
            batch = HyperLogLog(p=self.p, reg=batch_reg)

            batch_reading = batch.count_with_status()
            self.assertIs(batch_reading.status, HyperLogLogStatus.NORMAL)
            self.assertGreater(batch_reading.zero_registers, 0)

            archive = bytearray(batch.bytesize())
            batch.serialize(archive)
            restored = HyperLogLog.deserialize(bytes(archive))
            np.testing.assert_array_equal(restored.reg, batch_reg)
            batches.append(restored)

        merged = HyperLogLog(p=self.p)
        for batch in batches:
            merged.merge(batch)

        reading = merged.count_with_status()
        expected_raw = HyperLogLog(p=self.p, reg=final_reg)._raw_estimate()
        self.assertIs(reading.status, HyperLogLogStatus.SATURATED)
        self.assertEqual(reading.raw_estimate, expected_raw)
        np.testing.assert_array_equal(merged.reg, final_reg)
        self.assertFalse(math.isnan(merged.count()))
        self.assertTrue(math.isinf(merged.count()))

    def test_status_aliases_and_threshold_validation(self):
        h = HyperLogLog(p=self.p, reg=self._registers_near_boundary(self.boundary_below_rank17_count))
        reading = h.count_with_status()

        for method_name in (
            "count_with_status",
            "estimate",
            "estimate_with_status",
            "get_count_status",
            "read_estimate",
            "inspect",
        ):
            aliased = getattr(h, method_name)()
            self.assertEqual(aliased.status, reading.status)
            self.assertEqual(aliased.raw_estimate, reading.raw_estimate)

        self.assertEqual(h.count_with_status(0.999999).status, HyperLogLogStatus.NORMAL)
        with self.assertRaises(ValueError):
            h.count_with_status(0.0)
        with self.assertRaises(ValueError):
            h.count_with_status(1.1)

        self.assertEqual(
            HyperLogLogStatus("near_saturated"),
            HyperLogLogStatus.NEAR_SATURATION,
        )
        self.assertEqual(HyperLogLogStatus.NEAR_SATURATED, HyperLogLogStatus.NEAR_SATURATION)


class TestHyperLogLogPlusPlus(TestHyperLogLog):
    _class = HyperLogLogPlusPlus

    def test_update(self):
        h = self._class(4, hashfunc=fake_hash_func)
        h.update(0b00011111)
        self.assertEqual(h.reg[0b1111], self._class._hash_range_bit - 4)
        h.update(0xFFFFFFFFFFFFFFF1)
        self.assertEqual(h.reg[1], 1)
        h.update(0x000000F5)
        self.assertEqual(h.reg[5], self._class._hash_range_bit - 4 - 3)

    def test_merge(self):
        h1 = self._class(4, hashfunc=fake_hash_func)
        h2 = self._class(4, hashfunc=fake_hash_func)
        h1.update(0b00011111)
        h2.update(0xFFFFFFFFFFFFFFF1)
        h1.merge(h2)
        self.assertEqual(h1.reg[0b1111], self._class._hash_range_bit - 4)
        self.assertEqual(h1.reg[1], 1)

    def test_union(self):
        h1 = self._class(4, hashfunc=fake_hash_func)
        h2 = self._class(4, hashfunc=fake_hash_func)
        h3 = self._class(4, hashfunc=fake_hash_func)
        h1.update(0b00011111)
        h2.update(0xFFFFFFFFFFFFFFF1)
        h3.update(0x000000F5)
        h = self._class.union(h1, h2, h3)
        self.assertEqual(h.reg[0b1111], self._class._hash_range_bit - 4)
        self.assertEqual(h.reg[1], 1)
        self.assertEqual(h.reg[5], self._class._hash_range_bit - 4 - 3)
        self.assertIs(h.hashfunc, fake_hash_func)
        h.update(0x000000A7)


if __name__ == "__main__":
    unittest.main()
