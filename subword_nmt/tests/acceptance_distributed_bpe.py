#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Acceptance test: distributed BPE training over non-seekable sources.

300,000 short-word records are scattered over several non-seekable sources
(generators). The distributed pipeline (subword_nmt.streaming_merge) must
reproduce, entry for entry, the merge-rule table of one-shot training on the
concatenated corpus - including frequency ties - while:

  * shard boundaries may change (records carry stable global ids),
  * duplicate delivery must not double-count word frequencies,
  * interruption + resume from checkpoint must not double-count either,
  * resident extra memory of the pipeline stays below 12 MiB.

The script prints the first 12 merge rules and verifies actual segmentation
with the learned codes. Run:

    python acceptance_distributed_bpe.py            # full acceptance
    python acceptance_distributed_bpe.py --baseline DIR   # internal: one-shot reference
"""

from __future__ import unicode_literals

import gc
import io
import os
import pickle
import random
import re
import sys
import tempfile
from bisect import bisect_left
from collections import Counter

currentdir = os.path.dirname(os.path.abspath(__file__))
parentdir = os.path.dirname(currentdir)
sys.path.insert(0, parentdir)

import codecs
from learn_bpe import learn_bpe, get_vocabulary
from apply_bpe import BPE
from streaming_merge import VocabBuilder, ProductMerger, learn_codes

NUM_RECORDS = 300000
NUM_SYMBOLS = 500
UNIVERSE_SIZE = 8000
MEMORY_LIMIT_MIB = 12
SEED_UNIVERSE = 20261210
SEED_RECORD = 17000

# ---------------------------------------------------------------------------
# deterministic corpus: record content depends only on its global id, so any
# sharding/delivery order sees exactly the same 300k records
# ---------------------------------------------------------------------------

def build_universe():
    rng = random.Random(SEED_UNIVERSE)
    alphabet = 'abcdefghij'
    words = set()
    while len(words) < UNIVERSE_SIZE:
        words.add(''.join(rng.choice(alphabet) for _ in range(rng.randint(2, 6))))
    words = sorted(words)
    cum = []
    acc = 0.0
    for rank in range(len(words)):
        acc += 1.0 / (rank + 1)
        cum.append(acc)
    return words, [x / acc for x in cum]


WORDS, CUM = build_universe()


def record_word(gid):
    return WORDS[bisect_left(CUM, random.Random(SEED_RECORD + gid).random())]


def stream_range(start, end):
    """A non-seekable source: forward-only generator of (gid, word)."""
    for gid in range(start, end):
        yield gid, record_word(gid)


def round_robin(streams):
    its = [iter(s) for s in streams]
    while its:
        nxt = []
        for it in its:
            try:
                yield next(it)
                nxt.append(it)
            except StopIteration:
                pass
        its = nxt


# ---------------------------------------------------------------------------
# one-shot reference (runs in a subprocess so its memory does not pollute the
# measurement of the distributed pipeline)
# ---------------------------------------------------------------------------

def run_baseline(workdir):
    corpus_path = os.path.join(workdir, 'corpus.txt')
    with codecs.open(corpus_path, 'w', encoding='utf-8') as f:
        for _, word in stream_range(0, NUM_RECORDS):
            f.write(word + '\n')
    with codecs.open(corpus_path, encoding='utf-8') as infile:
        vocab = get_vocabulary(infile)
    with open(os.path.join(workdir, 'ref_vocab.pkl'), 'wb') as f:
        pickle.dump(vocab, f, protocol=4)
    with codecs.open(corpus_path, encoding='utf-8') as infile, \
         codecs.open(os.path.join(workdir, 'ref_codes.txt'), 'w', encoding='utf-8') as outfile:
        learn_bpe(infile, outfile, NUM_SYMBOLS)
    print('baseline written to {0}'.format(workdir), file=sys.stderr)


# ---------------------------------------------------------------------------
# distributed scenarios: each must yield exactly the reference vocabulary
# ---------------------------------------------------------------------------

def scenario_multi_source():
    """5 non-seekable sources, records interleaved round-robin."""
    bounds = [(i * NUM_RECORDS // 5, (i + 1) * NUM_RECORDS // 5) for i in range(5)]
    builder = VocabBuilder()
    builder.ingest_stream(round_robin([stream_range(a, b) for a, b in bounds]))
    return builder


def scenario_reshard():
    """Random contiguous chunks in random order; 3 chunks delivered twice."""
    rng = random.Random(555)
    chunks = []
    pos = 0
    while pos < NUM_RECORDS:
        end = min(NUM_RECORDS, pos + rng.randint(5000, 20000))
        chunks.append((pos, end))
        pos = end
    rng.shuffle(chunks)
    chunks += rng.sample(chunks, 3)  # re-sharded overlap / duplicate delivery
    builder = VocabBuilder()
    for a, b in chunks:
        builder.ingest_stream(stream_range(a, b))
    return builder


def scenario_duplicates():
    """Every record delivered twice, plus 5% random extra duplicates."""
    rng = random.Random(777)
    builder = VocabBuilder()
    for gid, word in stream_range(0, NUM_RECORDS):
        builder.ingest(gid, word)
        builder.ingest(gid, word)  # immediate retransmission
    for _ in range(NUM_RECORDS // 20):
        gid = rng.randrange(NUM_RECORDS)
        builder.ingest(gid, record_word(gid))
    return builder


def scenario_resume(workdir):
    """Crash at 60%, restore from checkpoint, source re-delivers from 50%."""
    builder = VocabBuilder()
    builder.ingest_stream(stream_range(0, 180000))
    ckpt_path = os.path.join(workdir, 'builder.ckpt')
    with open(ckpt_path, 'wb') as f:
        f.write(builder.checkpoint())
    del builder  # simulate crash
    gc.collect()
    with open(ckpt_path, 'rb') as f:
        builder = VocabBuilder.restore(f.read())
    builder.ingest_stream(stream_range(150000, NUM_RECORDS))  # at-least-once replay
    assert builder.duplicates_dropped == 30000, builder.duplicates_dropped
    return builder


def scenario_products():
    """Nodes ship cumulative vocabulary snapshots; duplicates/stale ignored."""
    rng = random.Random(888)
    bounds = [(i * NUM_RECORDS // 6, (i + 1) * NUM_RECORDS // 6) for i in range(6)]
    deliveries = []
    for node_id, (a, b) in enumerate(bounds):
        mid = (a + b) // 2
        partial = Counter(record_word(g) for g in range(a, mid))
        final = Counter(record_word(g) for g in range(a, b))
        deliveries.append((node_id, 1, partial))
        deliveries.append((node_id, 2, final))
    deliveries += [d for d in deliveries if rng.random() < 0.5]  # duplicates
    rng.shuffle(deliveries)

    merger = ProductMerger()
    half = len(deliveries) // 2
    for node_id, epoch, snapshot in deliveries[:half]:
        merger.apply(node_id, epoch, snapshot)
    merger = ProductMerger.restore(merger.checkpoint())  # crash + resume
    for node_id, epoch, snapshot in deliveries[half:]:
        merger.apply(node_id, epoch, snapshot)
    return merger.vocab()


# ---------------------------------------------------------------------------

def mib(nbytes):
    return nbytes / 1048576.0


def check_tokenization(ref_codes, dist_codes):
    """Actually segment text with both code tables and compare."""
    rng = random.Random(4242)
    lines = []
    for _ in range(200):
        n = rng.randint(3, 10)
        lines.append(' '.join(record_word(rng.randrange(NUM_RECORDS)) for _ in range(n)) + '\n')
    bpe_ref = BPE(io.StringIO(ref_codes))
    bpe_dist = BPE(io.StringIO(dist_codes))
    samples = []
    for line in lines:
        seg_ref = bpe_ref.process_line(line)
        seg_dist = bpe_dist.process_line(line)
        assert seg_ref == seg_dist, (line, seg_ref, seg_dist)
        restored = re.sub(r'(@@ )|(@@ ?$)', '', seg_ref)
        assert restored == line, (line, seg_ref, restored)
        samples.append((line, seg_ref))
    return samples


def main():
    workdir = tempfile.mkdtemp(prefix='bpe_accept_')

    # one-shot reference, computed in a subprocess (memory isolation)
    import subprocess
    subprocess.check_call([sys.executable, os.path.abspath(__file__),
                           '--baseline', workdir])
    with open(os.path.join(workdir, 'ref_vocab.pkl'), 'rb') as f:
        ref_vocab = pickle.load(f)
    with codecs.open(os.path.join(workdir, 'ref_codes.txt'), encoding='utf-8') as f:
        ref_codes = f.read()
    assert sum(ref_vocab.values()) == NUM_RECORDS

    import psutil
    rss = lambda: psutil.Process().memory_info().rss
    gc.collect()
    rss_start = rss()

    # -- scenario 1 is the memory-measured canonical run ---------------------
    builder = scenario_multi_source()
    gc.collect()
    rss_aggregated = rss()
    assert builder.vocab == ref_vocab, 'multi-source vocabulary mismatch'

    out = io.StringIO()
    learn_codes(builder.vocab, out, NUM_SYMBOLS)
    dist_codes = out.getvalue()
    gc.collect()
    rss_learned = rss()
    assert dist_codes == ref_codes, 'multi-source merge rules differ from one-shot'

    # -- remaining scenarios: same vocabulary, byte-identical rules ----------
    checks = []
    for name, build in [('reshard', scenario_reshard),
                        ('duplicates', scenario_duplicates),
                        ('resume', lambda: scenario_resume(workdir))]:
        b = build()
        assert b.vocab == ref_vocab, '{0}: vocabulary mismatch'.format(name)
        buf = io.StringIO()
        learn_codes(b.vocab, buf, NUM_SYMBOLS)
        assert buf.getvalue() == ref_codes, '{0}: merge rules differ'.format(name)
        checks.append(name)

    prod_vocab = scenario_products()
    assert prod_vocab == ref_vocab, 'products: vocabulary mismatch'
    buf = io.StringIO()
    learn_codes(prod_vocab, buf, NUM_SYMBOLS)
    assert buf.getvalue() == ref_codes, 'products: merge rules differ'
    checks.append('products')

    # -- report --------------------------------------------------------------
    rules = ref_codes.splitlines()
    print('=== first 12 merge rules (of {0}) ==='.format(len(rules) - 1))
    for i, rule in enumerate(rules[1:13], 1):
        print('{0:2d}. {1}'.format(i, rule))

    samples = check_tokenization(ref_codes, dist_codes)
    print()
    print('=== segmentation check (200 lines, distributed codes == one-shot codes) ===')
    for line, seg in samples[:3]:
        print('  src: {0}  bpe: {1}'.format(line.rstrip(), seg.rstrip()))

    print()
    print('=== memory (resident, distributed pipeline) ===')
    print('  start:            {0:8.2f} MiB'.format(mib(rss_start)))
    print('  after aggregation:{0:8.2f} MiB  (+{1:.2f} MiB)'.format(
        mib(rss_aggregated), mib(rss_aggregated - rss_start)))
    print('  after learning:   {0:8.2f} MiB  (+{1:.2f} MiB)'.format(
        mib(rss_learned), mib(rss_learned - rss_start)))
    extra = rss_learned - rss_start
    assert extra < MEMORY_LIMIT_MIB * 1048576, \
        'resident extra memory {0:.2f} MiB exceeds {1} MiB'.format(
            mib(extra), MEMORY_LIMIT_MIB)

    print()
    print('scenarios verified: multi-source, {0}'.format(', '.join(checks)))
    print('ALL CHECKS PASSED: {0} records, {1} unique words, '
          '{2} rules byte-identical to one-shot training, '
          'resident extra memory {3:.2f} MiB < {4} MiB'.format(
              NUM_RECORDS, len(ref_vocab), len(rules) - 1,
              mib(extra), MEMORY_LIMIT_MIB))
    print('artifacts: {0}'.format(workdir))


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--baseline':
        run_baseline(sys.argv[2])
    else:
        main()
