#!/usr/bin/env python3
"""Unittest class for the time based Sliding Window Bloom Filter"""

import sys
import unittest
from pathlib import Path

this_dir = Path(__file__).parent
sys.path.insert(0, str(this_dir))
sys.path.insert(0, str(this_dir.parent))

from probables import SegmentStatus, SlidingWindowBloomFilter  # noqa: E402
from probables.exceptions import InitializationError  # noqa: E402
from tests.utilities import different_hash  # noqa: E402


class TestSlidingWindowBloomFilter(unittest.TestCase):
    """Test SlidingWindowBloomFilter"""

    def test_init_defaults_to_sixteen_fixed_segments(self):
        """the window is a fixed ring of 16 segments"""
        blm = SlidingWindowBloomFilter(est_elements=1600, false_positive_rate=0.05)
        self.assertEqual(16, blm.max_segments)
        self.assertEqual(1, blm.segment_duration)
        self.assertEqual(0, blm.current_segment_id)
        self.assertEqual(0, blm.oldest_segment_id)
        self.assertEqual(16, len(blm._segments))
        self.assertEqual(SegmentStatus.OPEN, blm.segment_status(0))

    def test_invalid_construction_arguments(self):
        """structural parameters must be positive"""
        with self.assertRaises(InitializationError):
            SlidingWindowBloomFilter(est_elements=0, false_positive_rate=0.05)
        with self.assertRaises(InitializationError):
            SlidingWindowBloomFilter(est_elements=100, false_positive_rate=0.05, max_segments=0)
        with self.assertRaises(InitializationError):
            SlidingWindowBloomFilter(est_elements=100, false_positive_rate=0.05, segment_duration=0)

    def test_rotation_is_time_based_not_fill_based(self):
        """a full segment keeps its evidence until its time range expires"""
        blm = SlidingWindowBloomFilter(est_elements=160, false_positive_rate=0.05, max_segments=4, segment_duration=10)
        # segment 0 receives far more than its per-segment estimate, yet never rotates
        for i in range(200):
            blm.add(f"a-{i}", timestamp=0)
        self.assertEqual(0, blm.current_segment_id)
        self.assertEqual(200, blm.segment_elements(0))
        self.assertTrue(blm.check("a-199", timestamp=0))

        # a later observation in the same time range still lands in segment 0
        blm.add("late-arrival", timestamp=9)
        self.assertEqual(0, blm.current_segment_id)
        self.assertEqual(201, blm.segment_elements(0))

        # crossing the time boundary opens the next segment without dropping segment 0
        blm.add("b-0", timestamp=10)
        self.assertEqual(1, blm.current_segment_id)
        self.assertEqual(SegmentStatus.CONFIRMED, blm.segment_status(0))
        self.assertEqual(SegmentStatus.OPEN, blm.segment_status(1))
        self.assertTrue(blm.check("a-199", timestamp=0))
        self.assertTrue(blm.check("a-199"))

    def test_expired_evidence_leaves_window_and_is_not_current(self):
        """after the cutoff, a member must not be treated as current evidence"""
        blm = SlidingWindowBloomFilter(est_elements=160, false_positive_rate=0.05, max_segments=4, segment_duration=1)
        blm.add("first", timestamp=0)
        for segment in range(1, 4):
            blm.add(f"seg-{segment}", timestamp=segment)
        # segment 0 is still the oldest valid segment
        self.assertEqual(0, blm.oldest_segment_id)
        self.assertTrue(blm.check("first"))

        blm.add("seg-4", timestamp=4)
        self.assertEqual(1, blm.oldest_segment_id)
        self.assertFalse(blm.check("first", timestamp=0))
        self.assertFalse(blm.check("first"))
        # the expired segment id is reported as outside the window, not as live evidence
        self.assertEqual(SegmentStatus.UNUSED, blm.segment_status(0))
        self.assertEqual(0, blm.segment_elements(0))

    def test_ring_reuses_cleared_slots_without_growth(self):
        """rolling many windows keeps exactly the fixed segment capacity"""
        blm = SlidingWindowBloomFilter(est_elements=160, false_positive_rate=0.05, max_segments=4, segment_duration=1)
        initial_blooms = blm._segments
        initial_arrays = [bloom.bloom for bloom in initial_blooms]

        for segment in range(40):
            for item in range(50):
                blm.add(f"s{segment}-{item}", timestamp=segment)

        self.assertEqual(39, blm.current_segment_id)
        self.assertEqual(36, blm.oldest_segment_id)
        self.assertEqual(4, len(blm._segments))
        self.assertIs(initial_blooms, blm._segments)
        # the byte arrays are cleared in place rather than replaced, bounding memory
        self.assertEqual(initial_arrays, [bloom.bloom for bloom in blm._segments])
        self.assertTrue(all(blm.segment_status(segment) == SegmentStatus.CONFIRMED for segment in range(36, 39)))
        self.assertEqual(SegmentStatus.OPEN, blm.segment_status(39))
        # every surviving member remains identifiable; every expired one is gone
        for segment in range(36, 40):
            self.assertTrue(blm.check(f"s{segment}-0"))
        for segment in range(0, 36):
            self.assertFalse(blm.check(f"s{segment}-0", timestamp=segment))

    def test_retention_memory_under_twice_structural_budget(self):
        """append retention stays below twice the fixed structural capacity budget"""
        blm = SlidingWindowBloomFilter(est_elements=160, false_positive_rate=0.05, max_segments=16, segment_duration=1)
        budget = sum(len(bloom.bloom) for bloom in blm._segments)
        baseline_arrays = [bloom.bloom for bloom in blm._segments]

        # interleave densities from 5 to 10,000 observations per segment
        densities = [5, 10000, 25, 8000, 50, 6000, 100, 4000] * 2
        for segment, density in enumerate(densities):
            for item in range(density):
                blm.add(f"s{segment}-{item}", timestamp=segment)

        retained = sum(len(bloom.bloom) for bloom in blm._segments)
        # no slot grew a new backing array while the dense workload rotated through
        self.assertEqual(baseline_arrays, [bloom.bloom for bloom in blm._segments])
        # the retained append memory never exceeds twice the structural capacity budget
        self.assertLessEqual(retained, 2 * budget)

    def test_health_check_does_not_traverse_historical_windows(self):
        """membership only ever scans the 16 live ring slots"""
        blm = SlidingWindowBloomFilter(est_elements=160, false_positive_rate=0.05, max_segments=16, segment_duration=1)
        scanned = []
        original = type(blm._segments[0]).check_alt

        def counting_check_alt(self, hashes):  # noqa: N805
            scanned.append(id(self))
            return original(self, hashes)

        for segment in range(100):
            blm.add(f"s{segment}", timestamp=segment)
        type(blm._segments[0]).check_alt = counting_check_alt
        try:
            blm.check("s99")
        finally:
            type(blm._segments[0]).check_alt = original

        self.assertLessEqual(len(scanned), blm.max_segments)

    def test_arrival_rate_and_order_do_not_affect_membership(self):
        """confirmed members are identifiable before the cutoff regardless of ordering"""
        blm = SlidingWindowBloomFilter(
            est_elements=1600, false_positive_rate=0.01, max_segments=4, segment_duration=100
        )
        # dense, sparse, and out-of-order arrivals all belong to the same open segment
        events = [(f"k-{i}", (i * 37) % 100) for i in range(500)]
        events.reverse()
        for key, timestamp in events:
            blm.add(key, timestamp)
        events.sort(key=lambda event: event[1])
        for key, timestamp in events:
            self.assertTrue(blm.check(key, timestamp))
            self.assertTrue(blm.check(key))
        self.assertEqual(0, blm.current_segment_id)
        self.assertEqual(500, blm.segment_elements(0))

    def test_unconfirmed_short_segments_have_explicit_state(self):
        """empty closed segments are explicitly unconfirmed rather than ambiguous"""
        blm = SlidingWindowBloomFilter(est_elements=160, false_positive_rate=0.05, max_segments=4, segment_duration=1)
        blm.add("only-here", timestamp=0)
        blm.add("jump", timestamp=3)  # segments 1 and 2 close empty

        self.assertEqual(SegmentStatus.CONFIRMED, blm.segment_status(0))
        self.assertEqual(SegmentStatus.UNCONFIRMED, blm.segment_status(1))
        self.assertEqual(SegmentStatus.UNCONFIRMED, blm.segment_status(2))
        self.assertEqual(SegmentStatus.OPEN, blm.segment_status(3))
        self.assertEqual(0, blm.segment_elements(1))
        self.assertEqual(1, blm.segment_elements(3))

        # an observation arriving late confirms its previously empty segment
        blm.add("fill-two", timestamp=2)
        self.assertEqual(SegmentStatus.CONFIRMED, blm.segment_status(2))

    def test_add_without_timestamp_uses_open_segment(self):
        """timestamp free calls keep working like the other bloom filters"""
        blm = SlidingWindowBloomFilter(est_elements=160, false_positive_rate=0.05, max_segments=4, segment_duration=1)
        blm.add("now")
        self.assertTrue("now" in blm)
        self.assertEqual(1, blm.segment_elements(0))
        self.assertEqual(1, blm.elements_added)

    def test_late_observations_below_cutoff_are_rejected(self):
        """observations for an expired time range can never re-enter the window"""
        blm = SlidingWindowBloomFilter(est_elements=160, false_positive_rate=0.05, max_segments=4, segment_duration=1)
        blm.add("old", timestamp=0)
        blm.add("current", timestamp=8)
        before = blm.elements_added
        blm.add("too-late", timestamp=0)
        self.assertEqual(before, blm.elements_added)
        self.assertFalse(blm.check("too-late"))
        with self.assertRaises(InitializationError):
            blm.check("anything", timestamp=-1)

    def test_alternate_hash_function_and_hashes(self):
        """the custom hash function and alt API are supported"""
        blm = SlidingWindowBloomFilter(
            est_elements=160,
            false_positive_rate=0.05,
            max_segments=4,
            segment_duration=1,
            hash_function=different_hash,
        )
        hashes = blm._segments[0].hashes("alt-key")
        blm.add_alt(hashes, timestamp=0)
        self.assertTrue(blm.check_alt(hashes, timestamp=0))
        self.assertTrue(blm.check_alt(hashes))


if __name__ == "__main__":
    unittest.main()
