#!/usr/bin/env python
# -*- coding: utf-8 -*-

from __future__ import unicode_literals

import io
import os
import sys
import inspect
import random
import unittest
from bisect import bisect_left
from collections import Counter

currentdir = os.path.dirname(os.path.abspath(inspect.getfile(inspect.currentframe())))
parentdir = os.path.dirname(currentdir)
sys.path.insert(0, parentdir)

from learn_bpe import learn_bpe, learn_bpe_from_vocab
from streaming_merge import IntervalSet, VocabBuilder, ProductMerger, learn_codes


def learn_codes_string(vocab, num_symbols=50):
    out = io.StringIO()
    learn_codes(vocab, out, num_symbols)
    return out.getvalue()


class TestIntervalSet(unittest.TestCase):

    def test_add_and_contains(self):
        s = IntervalSet()
        for gid in [5, 6, 7, 1, 3, 2, 4, 9, 8]:
            self.assertTrue(s.add(gid))
        for gid in range(1, 10):
            self.assertIn(gid, s)
        self.assertNotIn(0, s)
        self.assertNotIn(10, s)
        self.assertEqual(len(s), 1)  # everything merged into one interval

    def test_duplicate_add(self):
        s = IntervalSet()
        s.add(3)
        s.add(5)
        self.assertFalse(s.add(3))
        self.assertFalse(s.add(5))
        self.assertTrue(s.add(4))
        self.assertEqual(len(s), 1)


class TestVocabBuilder(unittest.TestCase):

    def setUp(self):
        rng = random.Random(1234)
        alphabet = 'abcdefg'
        self.universe = [''.join(rng.choice(alphabet) for _ in range(rng.randint(2, 5)))
                         for _ in range(200)]
        self.words = [rng.choice(self.universe) for _ in range(5000)]

    def test_exactly_once_under_duplicates_and_resharding(self):
        ref = Counter(self.words)

        builder = VocabBuilder()
        # shard A: [0, 2000), shard B: [2000, 5000), delivered interleaved
        it_a = iter((i, self.words[i]) for i in range(0, 2000))
        it_b = iter((i, self.words[i]) for i in range(2000, 5000))
        while True:
            got = False
            for it in (it_a, it_b):
                try:
                    builder.ingest(*next(it))
                    got = True
                except StopIteration:
                    pass
            if not got:
                break
        # duplicate re-delivery of a prefix and of scattered records
        builder.ingest_stream((i, self.words[i]) for i in range(0, 500))
        rng = random.Random(7)
        builder.ingest_stream((i, self.words[i]) for i in rng.sample(range(5000), 1000))
        # different shard boundaries over the same corpus
        builder.ingest_stream((i, self.words[i]) for i in range(1500, 3500))

        self.assertEqual(builder.vocab, ref)
        self.assertEqual(builder.duplicates_dropped, 500 + 1000 + 2000)

    def test_checkpoint_restore(self):
        ref = Counter(self.words)

        builder = VocabBuilder()
        builder.ingest_stream((i, self.words[i]) for i in range(3000))
        state = builder.checkpoint()

        # crash; resume from checkpoint; source re-delivers from record 2500
        resumed = VocabBuilder.restore(state)
        resumed.ingest_stream((i, self.words[i]) for i in range(2500, 5000))

        self.assertEqual(resumed.vocab, ref)
        self.assertEqual(resumed.duplicates_dropped, 500)


class TestProductMerger(unittest.TestCase):

    def test_idempotent_and_order_invariant(self):
        expected = Counter({'ab': 4, 'cd': 1, 'ef': 4})

        merger = ProductMerger()
        # stale and duplicate deliveries must be ignored
        self.assertTrue(merger.apply('node-a', 1, Counter({'ab': 1})))
        self.assertTrue(merger.apply('node-a', 2, Counter({'ab': 3, 'cd': 1})))
        self.assertFalse(merger.apply('node-a', 2, Counter({'ab': 3, 'cd': 1})))
        self.assertFalse(merger.apply('node-a', 1, Counter({'ab': 1})))
        self.assertTrue(merger.apply('node-b', 5, Counter({'ab': 1, 'ef': 4})))
        self.assertFalse(merger.apply('node-b', 5, Counter({'ab': 1, 'ef': 4})))
        self.assertEqual(merger.vocab(), expected)

        # arrival order does not matter; checkpoint/restore preserves state
        merger2 = ProductMerger.restore(merger.checkpoint())
        merger2.apply('node-a', 2, Counter({'ab': 3, 'cd': 1}))
        self.assertEqual(merger2.vocab(), expected)


class TestDistributedEquivalence(unittest.TestCase):
    """Distributed aggregation must reproduce one-shot training exactly."""

    def setUp(self):
        rng = random.Random(20261210)
        alphabet = 'abcdefghij'
        self.universe = [''.join(rng.choice(alphabet) for _ in range(rng.randint(2, 6)))
                         for _ in range(300)]
        weights = [1.0 / (rank + 1) for rank in range(len(self.universe))]
        total = sum(weights)
        self.cum = []
        acc = 0.0
        for w in weights:
            acc += w / total
            self.cum.append(acc)
        self.words = [self._draw(random.Random(17000 + gid)) for gid in range(8000)]

    def _draw(self, rng):
        return self.universe[bisect_left(self.cum, rng.random())]

    def test_merged_rules_match_one_shot(self):
        # one-shot training on the full corpus
        infile = io.StringIO('\n'.join(self.words) + '\n')
        ref_out = io.StringIO()
        learn_bpe(infile, ref_out, 60)
        ref_codes = ref_out.getvalue()

        # distributed: 4 shards, random interleaving, duplicates, resume
        rng = random.Random(99)
        shards = [(0, 1000), (1000, 2600), (2600, 5000), (5000, 8000)]
        records = []
        for start, end in shards:
            records.extend((gid, self.words[gid]) for gid in range(start, end))
        rng.shuffle(records)  # arbitrary arrival order across shards
        dup = rng.sample(records, 1500)

        builder = VocabBuilder()
        half = len(records) // 2
        builder.ingest_stream(records[:half])
        state = builder.checkpoint()  # simulate crash + resume
        builder = VocabBuilder.restore(state)
        builder.ingest_stream(records[half // 2:])  # re-delivery of a prefix
        builder.ingest_stream(dup)

        out = io.StringIO()
        learn_codes(builder.vocab, out, 60)
        self.assertEqual(out.getvalue(), ref_codes)

        # product-level merge of the same shards agrees as well
        merger = ProductMerger()
        for node_id, (start, end) in enumerate(shards):
            merger.apply(node_id, 1, Counter(self.words[start:end]))
            merger.apply(node_id, 1, Counter(self.words[start:end]))  # duplicate
        out2 = io.StringIO()
        learn_codes(merger.vocab(), out2, 60)
        self.assertEqual(out2.getvalue(), ref_codes)


if __name__ == '__main__':
    unittest.main()
