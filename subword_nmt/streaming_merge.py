#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Exactly-once, order-invariant vocabulary aggregation for distributed BPE training.

When the training corpus is spread over several data nodes (or non-seekable
streams), each record is assigned a stable global id (gid) that does not
depend on how the corpus is sharded. VocabBuilder counts every gid exactly
once, so re-sharding, duplicate delivery and crash/resume cycles cannot
double-count word frequencies. Alternatively, nodes may ship cumulative
per-node vocabulary snapshots tagged with monotonically increasing epochs;
ProductMerger keeps only the newest epoch per node, which makes product
re-delivery and reordering harmless.

In both cases the merged vocabulary is fed to
subword_nmt.learn_bpe.learn_bpe_from_vocab(), the same deterministic core
used by one-shot training, so the resulting merge rules are byte-identical
to one-shot training on the concatenated corpus, including tie-breaking.
"""

from __future__ import unicode_literals

import pickle
from bisect import bisect_right
from collections import Counter

try:
    from subword_nmt.learn_bpe import learn_bpe_from_vocab
except ImportError:
    from learn_bpe import learn_bpe_from_vocab


class IntervalSet(object):
    """Set of non-negative integers stored as sorted disjoint half-open
    intervals [start, end).

    Membership test is O(log n); adding a point merges adjacent intervals,
    so mostly-contiguous arrival (per-shard streams, chunked re-sharding)
    keeps the structure tiny. Memory is O(number of intervals), not
    O(number of records).
    """

    __slots__ = ('starts', 'ends')

    def __init__(self, starts=None, ends=None):
        self.starts = list(starts) if starts else []
        self.ends = list(ends) if ends else []

    def __contains__(self, gid):
        i = bisect_right(self.starts, gid) - 1
        return i >= 0 and gid < self.ends[i]

    def __len__(self):
        return len(self.starts)

    def add(self, gid):
        """Add a single id. Returns True if it was not already present."""
        i = bisect_right(self.starts, gid) - 1
        if i >= 0 and gid < self.ends[i]:
            return False
        merge_left = i >= 0 and self.ends[i] == gid
        j = i + 1
        merge_right = j < len(self.starts) and self.starts[j] == gid + 1
        if merge_left and merge_right:
            self.ends[i] = self.ends[j]
            del self.starts[j]
            del self.ends[j]
        elif merge_left:
            self.ends[i] = gid + 1
        elif merge_right:
            self.starts[j] = gid
        else:
            self.starts.insert(j, gid)
            self.ends.insert(j, gid + 1)
        return True


class VocabBuilder(object):
    """Record-level exactly-once vocabulary aggregation.

    Records are (gid, word) pairs; gid is a stable global record id that is
    independent of sharding. Re-delivered, re-ordered or re-sharded records
    are counted exactly once. State can be checkpointed at any point and
    restored to resume after an interruption; sources simply re-deliver
    from an earlier position and the duplicates are dropped.
    """

    def __init__(self):
        self.vocab = Counter()
        self.processed = IntervalSet()
        self.records_seen = 0
        self.duplicates_dropped = 0

    def ingest(self, gid, word):
        """Ingest one record. Returns True if the record was new."""
        self.records_seen += 1
        if self.processed.add(gid):
            self.vocab[word] += 1
            return True
        self.duplicates_dropped += 1
        return False

    def ingest_stream(self, records):
        """Ingest an iterable of (gid, word) pairs (e.g. a non-seekable
        source). Returns the number of new records counted."""
        new = 0
        for gid, word in records:
            if self.ingest(gid, word):
                new += 1
        return new

    def checkpoint(self):
        """Serialize the full state; restore() continues exactly-once
        semantics across process restarts."""
        return pickle.dumps(
            (self.vocab, self.processed.starts, self.processed.ends,
             self.records_seen, self.duplicates_dropped),
            protocol=4)

    @classmethod
    def restore(cls, data):
        vocab, starts, ends, records_seen, duplicates_dropped = pickle.loads(data)
        builder = cls()
        builder.vocab = Counter(vocab)
        builder.processed = IntervalSet(starts, ends)
        builder.records_seen = records_seen
        builder.duplicates_dropped = duplicates_dropped
        return builder


class ProductMerger(object):
    """Idempotent merge of per-node vocabulary products.

    Each node ships cumulative vocabulary snapshots tagged with a
    monotonically increasing epoch. Only the newest epoch per node is
    retained, so duplicate or stale deliveries are ignored and arrival
    order does not affect the merged vocabulary.
    """

    def __init__(self):
        self._epochs = {}
        self._partials = {}

    def apply(self, node_id, epoch, vocab_snapshot):
        """Apply a node product. Returns True if it was newer than the
        product currently held for this node."""
        if node_id in self._epochs and epoch <= self._epochs[node_id]:
            return False
        self._epochs[node_id] = epoch
        self._partials[node_id] = Counter(vocab_snapshot)
        return True

    def vocab(self):
        """Merged vocabulary over the newest product of every node."""
        total = Counter()
        for partial in self._partials.values():
            total.update(partial)
        return total

    def checkpoint(self):
        return pickle.dumps((self._epochs, self._partials), protocol=4)

    @classmethod
    def restore(cls, data):
        epochs, partials = pickle.loads(data)
        merger = cls()
        merger._epochs = dict(epochs)
        merger._partials = {node_id: Counter(part) for node_id, part in partials.items()}
        return merger


def learn_codes(vocab, outfile, num_symbols, min_frequency=2, verbose=False,
                is_bytes=False, total_symbols=False):
    """Learn BPE merge rules from an aggregated vocabulary.

    Thin wrapper around learn_bpe_from_vocab() so distributed training uses
    literally the same deterministic core as one-shot training.
    """
    return learn_bpe_from_vocab(vocab, outfile, num_symbols, min_frequency,
                                verbose, is_bytes, total_symbols)
