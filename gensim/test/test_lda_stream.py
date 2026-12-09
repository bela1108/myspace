#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Tests for logical training streams in :class:`gensim.models.ldamodel.LdaModel`.

A logical training stream (opened via `LdaModel.begin_stream`) composes several document
batches into a single training pass that is equivalent to one continuous `LdaModel.update`
call over their concatenation, no matter how the batches are sized, whether the model is
saved and reloaded mid-stream, or whether the input is a one-shot iterable.
"""

import logging
import os
import unittest

import numpy as np

from gensim.models.ldamodel import LdaModel
from gensim.test.utils import common_corpus, datapath, get_tmpfile

NUM_DOCS = 420
NUM_TERMS = 60
SPLITS = [150, 120, 90, 60]  # uneven batch sizes, summing to NUM_DOCS


def make_corpus(num_docs=NUM_DOCS, num_terms=NUM_TERMS, seed=12345):
    rng = np.random.RandomState(seed)
    corpus = []
    for _ in range(num_docs):
        n = rng.randint(5, 20)
        ids = rng.choice(num_terms, size=n, replace=False)
        corpus.append([(int(i), int(c)) for i, c in zip(sorted(ids), rng.randint(1, 5, size=n))])
    return corpus


CORPUS = make_corpus()
ID2WORD = {i: str(i) for i in range(NUM_TERMS)}


def make_model(**overrides):
    params = dict(
        corpus=None, id2word=ID2WORD, num_topics=8, chunksize=100, passes=1,
        update_every=1, eval_every=10, decay=0.5, offset=1.0, random_state=42,
    )
    params.update(overrides)
    return LdaModel(**params)


def split_corpus(corpus, sizes):
    parts, start = [], 0
    for size in sizes:
        parts.append(corpus[start:start + size])
        start += size
    assert start == len(corpus)
    return parts


class TestLogicalStream(unittest.TestCase):
    def assert_aligned(self, model, reference):
        """Topic matrix and counters of a streamed model must match continuous training."""
        self.assertEqual(model.num_updates, reference.num_updates)
        self.assertEqual(model.state.numdocs, reference.state.numdocs)
        np.testing.assert_allclose(model.expElogbeta, reference.expElogbeta, atol=2e-6, rtol=0)
        np.testing.assert_allclose(model.state.get_lambda(), reference.state.get_lambda(), atol=2e-6, rtol=0)
        np.testing.assert_allclose(model.alpha, reference.alpha, atol=2e-6, rtol=0)

    def train_streamed(self, model, parts, total=NUM_DOCS):
        with model.begin_stream(total=total) as stream:
            for part in parts:
                stream.update(iter(part))  # one-shot iterables on purpose
        return model

    def test_single_batch_stream_matches_continuous(self):
        reference = make_model()
        reference.update(CORPUS)
        model = self.train_streamed(make_model(), [CORPUS])
        self.assert_aligned(model, reference)

    def test_split_submission_matches_continuous(self):
        reference = make_model()
        reference.update(CORPUS)
        model = self.train_streamed(make_model(), split_corpus(CORPUS, SPLITS))
        self.assert_aligned(model, reference)

    def test_split_submission_with_perplexity_eval(self):
        reference = make_model(eval_every=1)
        reference.update(CORPUS)
        model = self.train_streamed(make_model(eval_every=1), split_corpus(CORPUS, SPLITS))
        self.assert_aligned(model, reference)

    def test_split_submission_with_alpha_optimization(self):
        reference = make_model(alpha='auto')
        reference.update(CORPUS)
        model = self.train_streamed(make_model(alpha='auto'), split_corpus(CORPUS, SPLITS))
        self.assert_aligned(model, reference)

    def test_split_submission_update_every_two(self):
        reference = make_model(update_every=2)
        reference.update(CORPUS)
        model = self.train_streamed(make_model(update_every=2), split_corpus(CORPUS, SPLITS))
        self.assert_aligned(model, reference)

    def test_split_submission_without_total(self):
        reference = make_model()
        reference.update(CORPUS)
        model = make_model()
        with model.begin_stream() as stream:
            for part in split_corpus(CORPUS, SPLITS):
                stream.update(iter(part))
        # without a declared total the document count is tracked as documents arrive
        self.assertEqual(model.num_updates, reference.num_updates)
        self.assertEqual(model.state.numdocs, reference.state.numdocs)

    def test_input_traversed_exactly_once(self):
        class CountingCorpus:
            def __init__(self, docs):
                self.docs = docs
                self.iterations = 0

            def __iter__(self):
                self.iterations += 1
                return iter(self.docs)

        reference = make_model()
        reference.update(CORPUS)

        parts = [CountingCorpus(part) for part in split_corpus(CORPUS, SPLITS)]
        model = make_model()
        with model.begin_stream(total=NUM_DOCS) as stream:
            for part in parts:
                stream.update(part)
        self.assertTrue(all(part.iterations == 1 for part in parts))
        self.assert_aligned(model, reference)

    def test_save_load_mid_stream(self):
        reference = make_model()
        reference.update(CORPUS)

        parts = split_corpus(CORPUS, SPLITS)
        model = make_model()
        stream = model.begin_stream(total=NUM_DOCS)
        stream.update(iter(parts[0]))  # 150 docs with chunksize 100: stops mid update boundary

        fname = get_tmpfile('lda_stream.model')
        try:
            model.save(fname)
            loaded = LdaModel.load(fname)
        finally:
            for ext in ('', '.state', '.id2word', '.expElogbeta.npy'):
                try:
                    os.remove(fname + ext)
                except OSError:
                    pass

        resumed = loaded.begin_stream()  # resumes the open stream restored from disk
        for part in parts[1:]:
            resumed.update(iter(part))
        resumed.finish()

        self.assert_aligned(loaded, reference)

    def test_begin_stream_resumes_open_stream(self):
        reference = make_model()
        reference.update(CORPUS)

        parts = split_corpus(CORPUS, SPLITS)
        model = make_model()
        model.begin_stream(total=NUM_DOCS).update(iter(parts[0]))
        stream = model.begin_stream()  # must resume, not restart, the open stream
        for part in parts[1:]:
            stream.update(iter(part))
        stream.finish()
        self.assert_aligned(model, reference)

    def test_total_mismatch_raises(self):
        model = make_model()
        stream = model.begin_stream(total=NUM_DOCS + 1)
        stream.update(iter(CORPUS))
        self.assertRaises(RuntimeError, stream.finish)

    def test_old_model_still_trains(self):
        model = LdaModel.load(datapath('lda_3_0_1_model'))
        # models saved before logical training streams existed carry no stream state
        self.assertIsNone(model._stream_state)
        num_updates = model.num_updates
        model.update(common_corpus)  # original entry point keeps working
        self.assertGreater(model.num_updates, num_updates)
        # and such a model can open a logical training stream as well
        with model.begin_stream(total=len(common_corpus)) as stream:
            stream.update(iter(common_corpus))


if __name__ == '__main__':
    logging.basicConfig(
        format='%(asctime)s : %(levelname)s : %(message)s', level=logging.DEBUG
    )
    unittest.main()
