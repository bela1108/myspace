#!/usr/bin/env python
# -*- coding: utf-8 -*-

from __future__ import unicode_literals

import io
import itertools
import os
import sys
import tracemalloc
import unittest
from concurrent.futures import ThreadPoolExecutor

currentdir = os.path.dirname(os.path.abspath(__file__))
parentdir = os.path.dirname(currentdir)
sys.path.insert(0, parentdir)

from apply_bpe import (
    BPE,
    BoundedSemanticCache,
    SegmentationRequest,
    VersionedBPEWorker,
    VocabularySnapshot,
)


RULES = """#version: 0.2
a b
ab c
abc d</w>
b c
bc d</w>
c d</w>
a a
aa a</w>
"""

OLD_VOCAB = {"abcd", "ab@@", "c@@", "d", "a@@", "b@@"}
NEW_VOCAB = set(OLD_VOCAB)
NEW_VOCAB.remove("abcd")

EXPECTED_OLD = "abcd"
EXPECTED_NEW = "ab@@ c@@ d"
MIB = 1024 * 1024


class CacheScopeTests(unittest.TestCase):

    def make_bpe(self, vocabulary=None, cache=None, **kwargs):
        vocabulary = OLD_VOCAB if vocabulary is None else vocabulary
        return BPE(
            io.StringIO(RULES),
            vocab=set(vocabulary),
            cache=cache,
            **kwargs)

    def test_deleted_word_is_not_served_from_old_cache(self):
        bpe = self.make_bpe()

        self.assertEqual(bpe.segment("abcd"), EXPECTED_OLD)
        for index in range(128):
            bpe.segment("abcd{0}".format(index))

        bpe.vocab.remove("abcd")

        self.assertEqual(bpe.vocab.revision, 1)
        self.assertEqual(bpe.segment("abcd"), EXPECTED_NEW)
        reference = BPE(io.StringIO(RULES), vocab=set(NEW_VOCAB))
        self.assertEqual(bpe.segment("abcd"), reference.segment("abcd"))

    def test_snapshot_keeps_request_vocabulary_at_submission_time(self):
        source_vocabulary = set(OLD_VOCAB)
        snapshot = VocabularySnapshot(source_vocabulary, version="vocab-v1")
        bpe = BPE(io.StringIO(RULES))

        self.assertEqual(
            bpe.segment("abcd", vocabulary=snapshot), EXPECTED_OLD)
        source_vocabulary.remove("abcd")

        self.assertEqual(snapshot.words, frozenset(OLD_VOCAB))
        self.assertEqual(
            bpe.segment("abcd", vocabulary=snapshot), EXPECTED_OLD)

        new_snapshot = VocabularySnapshot(
            source_vocabulary, version="vocab-v2")
        self.assertEqual(
            bpe.segment("abcd", vocabulary=new_snapshot), EXPECTED_NEW)

    def test_worker_versions_match_standalone_instances(self):
        worker = VersionedBPEWorker(cold_max_entries=64)
        old_model = worker.register_model(
            "model-old", io.StringIO(RULES), vocab=set(OLD_VOCAB))
        new_model = worker.register_model(
            "model-new", io.StringIO(RULES), vocab=set(NEW_VOCAB))
        old_reference = BPE(io.StringIO(RULES), vocab=set(OLD_VOCAB))
        new_reference = BPE(io.StringIO(RULES), vocab=set(NEW_VOCAB))

        self.assertEqual(old_model.segment("abcd"), EXPECTED_OLD)
        self.assertEqual(new_model.segment("abcd"), EXPECTED_NEW)

        samples = [
            "abcd", "abca", "dcba", "aaaa", "abcd123",
            "rare-token-42", "iron cement", "  abcd  ",
        ]
        for index in range(160):
            sample = samples[index % len(samples)]
            model_version = "model-old" if index % 2 == 0 else "model-new"
            request = SegmentationRequest(
                text=sample, model_version=model_version)
            actual = worker.process(request)
            if model_version == "model-old":
                expected = old_reference.process_line(sample)
            else:
                expected = new_reference.process_line(sample)
            self.assertEqual(actual, expected, (index, model_version, sample))

    def test_batch_request_snapshots_vocabulary_before_later_update(self):
        source_vocabulary = set(OLD_VOCAB)
        in_flight = SegmentationRequest(
            text="abcd",
            model_version="model-m",
            vocabulary=source_vocabulary,
            vocabulary_version="submitted-version")
        source_vocabulary.remove("abcd")

        worker = VersionedBPEWorker()
        worker.register_model("model-m", io.StringIO(RULES))

        self.assertEqual(worker.process(in_flight), EXPECTED_OLD)
        next_request = SegmentationRequest(
            text="abcd",
            model_version="model-m",
            vocabulary=source_vocabulary,
            vocabulary_version="current-version")
        self.assertEqual(worker.process(next_request), EXPECTED_NEW)

    def test_rare_workload_is_bounded_and_protects_warm_words(self):
        cache = BoundedSemanticCache(
            max_entries=4096,
            max_bytes=3 * MIB,
            cold_max_entries=512)
        bpe = self.make_bpe(cache=cache)
        hot_words = [
            "".join(chars)
            for chars in itertools.islice(itertools.product("abcd", repeat=4), 32)
        ]
        bpe.warm(hot_words)

        tracemalloc.start()
        try:
            for index in range(39000):
                bpe.segment("one-time-{0}".format(index))
            peak_memory = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

        reference = BPE(io.StringIO(RULES), vocab=set(OLD_VOCAB))
        self.assertLess(peak_memory, 5 * MIB)
        self.assertLessEqual(len(cache), 4096)
        self.assertLess(cache.memory_usage(), 5 * MIB)
        self.assertGreater(cache.stats()["evictions"], 30000)
        self.assertEqual(cache.stats()["hot_entries"], len(hot_words))

        for word in hot_words:
            self.assertEqual(bpe.segment(word), reference.segment(word))

    def test_plain_mapping_cache_remains_supported(self):
        plain_cache = {}
        bpe = self.make_bpe(cache=plain_cache)

        self.assertEqual(bpe.segment("abcd"), EXPECTED_OLD)
        self.assertIn("abcd", plain_cache)
        self.assertEqual(bpe.segment("abcd"), EXPECTED_OLD)

    def test_concurrent_version_access_returns_reference_outputs(self):
        cache = BoundedSemanticCache(cold_max_entries=128)
        old_bpe = self.make_bpe(model_version="concurrent-old", cache=cache)
        new_bpe = BPE(
            io.StringIO(RULES), vocab=set(NEW_VOCAB),
            model_version="concurrent-new", cache=cache)
        old_reference = BPE(io.StringIO(RULES), vocab=set(OLD_VOCAB))
        new_reference = BPE(io.StringIO(RULES), vocab=set(NEW_VOCAB))

        def check(index):
            use_old = index % 2 == 0
            word = "abcd" if index % 5 == 0 else "concurrent-{0}".format(index)
            if use_old:
                return old_bpe.process_line(word), old_reference.process_line(word)
            return new_bpe.process_line(word), new_reference.process_line(word)

        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(check, range(400)))

        for actual, expected in results:
            self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
