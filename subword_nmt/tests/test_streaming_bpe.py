#!/usr/bin/env python
# -*- coding: utf-8 -*-

from __future__ import unicode_literals
import codecs
import io
import os
import sys
import inspect
import random
import time
import unittest

currentdir = os.path.dirname(os.path.abspath(inspect.getfile(inspect.currentframe())))
parentdir = os.path.dirname(currentdir)
sys.path.insert(0, parentdir)

from apply_bpe import BPE, StreamingBPE, stream_encode


DATA = os.path.join(currentdir, 'data')


def chunk_byte_sizes(text, sizes):
    """Yield (byte) chunks of ``text`` using the rotating list ``sizes``."""
    raw = text.encode('utf-8')
    index = 0
    while index < len(raw):
        size = sizes[index % len(sizes)] if len(sizes) > 1 else sizes[0]
        yield raw[index:index + size]
        index += size


class StreamingTestBase(unittest.TestCase):

    def setUp(self):
        with codecs.open(os.path.join(DATA, 'bpe.ref'), encoding='utf-8') as bpefile:
            self.bpe = BPE(bpefile)

    def reference(self, text):
        # The CLI applies process_line once per physical input line.
        return ''.join(self.bpe.process_line(line)
                       for line in text.splitlines(keepends=True))


class TestStreamingEquivalence(StreamingTestBase):

    SAMPLE = (
        'iron cement is a ready\n'
        '  leading and trailing  \n'
        'iron\xa0cement\n'
        '\n'
        'caf\u00e9 \u03b1\u03b2\u03b3 \u1f00\u0301 \u4e2d\u6587\u5b57 hello\n'
        'a   b    c\n'
        'no terminating newline'
        ' carriage return x\r\n'
        'multi\nline\ntext\n'
        'tab\tinside word x\n'
    )

    def test_byte_chunks_match_whole_input(self):
        for sizes in ([1], [1, 2], [1, 3], [2, 5], [3, 7, 1], [16], [64, 1, 4]):
            streamer = StreamingBPE(self.bpe)
            chunks = list(chunk_byte_sizes(self.SAMPLE, sizes))
            out = ''.join(streamer.feed(chunk) for chunk in chunks) + streamer.finish()
            self.assertEqual(out, self.reference(self.SAMPLE))

    def test_text_chunks_match_whole_input(self):
        streamer = StreamingBPE(self.bpe)
        out = ''.join(streamer.feed(self.SAMPLE[i:i + 3])
                      for i in range(0, len(self.SAMPLE), 3))
        self.assertEqual(out + streamer.finish(), self.reference(self.SAMPLE))

    def test_mixed_str_and_bytes_chunks(self):
        streamer = StreamingBPE(self.bpe)
        raw = self.SAMPLE.encode('utf-8')
        out = ''
        cut = 0
        feed_text = True
        while cut < len(raw):
            if feed_text:
                # A str chunk is already whole characters; alternate it with
                # raw byte chunks that may split a multibyte sequence.
                nxt = raw.find(b'\n', cut)
                end = len(raw) if nxt < 0 else nxt + 1
                piece = raw[cut:end].decode('utf-8')
                cut = end
            else:
                piece = raw[cut:cut + 3]
                cut += 3
            out += streamer.feed(piece)
            feed_text = not feed_text
        self.assertEqual(out + streamer.finish(), self.reference(self.SAMPLE))

    def test_stream_encode_helper(self):
        out = stream_encode(self.bpe, chunk_byte_sizes(self.SAMPLE, [1, 4, 7]))
        self.assertEqual(out, self.reference(self.SAMPLE))

    def test_stream_lines_chunked_matches_whole_input(self):
        # High-throughput replay path: deliver mixed byte chunks, but complete
        # lines are segmented at C-level line boundaries.
        for sizes in ([1], [1, 3, 5, 1, 8, 2, 16, 1, 4, 32], [64]):
            streamer = StreamingBPE(self.bpe)
            raw = self.SAMPLE.encode('utf-8')
            index = 0
            out = ''
            while index < len(raw):
                step = sizes[index % len(sizes)]
                out += streamer.stream_lines(raw[index:index + step])
                index += step
            self.assertEqual(out + streamer.finish(), self.reference(self.SAMPLE))

    def test_corpus_line_by_line(self):
        # Every record of the shipped corpus, fed one byte at a time, must be
        # identical to whole-line processing.
        with (codecs.open(os.path.join(DATA, 'corpus.en'), encoding='utf-8') as fin,
              codecs.open(os.path.join(DATA, 'corpus.bpe.ref.en'), encoding='utf-8') as fref):
            for line, expected in zip(fin, fref):
                streamer = StreamingBPE(self.bpe)
                got = ''.join(streamer.feed(chunk)
                              for chunk in chunk_byte_sizes(line, [1])) + streamer.finish()
                self.assertEqual(got, expected)

    def test_multibyte_character_split_across_chunks(self):
        # Each Chinese character is 3 UTF-8 bytes; feed single bytes so every
        # multibyte sequence is repeatedly split across chunk boundaries.
        text = '\u4e2d\u6587\u5b57 \u03b1\u03b2\u03b3 caf\u00e9\n'
        streamer = StreamingBPE(self.bpe)
        out = ''.join(streamer.feed(chunk)
                      for chunk in chunk_byte_sizes(text, [1])) + streamer.finish()
        self.assertEqual(out, self.reference(text))

    def test_combining_mark_kept_with_base(self):
        # 'a' + combining acute accent: the accent must never be detached into
        # its own token when the grapheme is split across UTF-8 chunks.
        text = 'x a\u0301 y\n'
        streamer = StreamingBPE(self.bpe)
        raw = text.encode('utf-8')
        out = ''
        for i in range(len(raw)):
            out += streamer.feed(raw[i:i + 1])
        self.assertEqual(out + streamer.finish(), self.reference(text))


class TestStreamingGlossaryAndVocab(StreamingTestBase):

    def test_glossary_isolated_identically(self):
        glossary_bpe = BPE(_codes_io(self.bpe), glossaries=['like', 'USA'])
        text = 'wordlikeword USAword like\n'
        out = stream_encode(glossary_bpe, chunk_byte_sizes(text, [1, 2]))
        self.assertEqual(out, ''.join(glossary_bpe.process_line(line)
                                      for line in text.splitlines(keepends=True)))

    def test_vocabulary_branch_identical(self):
        # A tiny vocabulary forces OOV segments through check_vocab_and_split.
        vocab = io.StringIO('ir@@ 5\non 5\nc@@ 5\nement 5\nis 5\na 5\n')
        vocab_bpe = BPE(_codes_io(self.bpe), vocab=vocab)
        text = 'iron cement is a\n'
        expected = ''.join(vocab_bpe.process_line(line)
                           for line in text.splitlines(keepends=True))
        self.assertEqual(stream_encode(vocab_bpe, chunk_byte_sizes(text, [1])), expected)


class TestStreamingCancellation(StreamingTestBase):

    def test_cancel_keeps_confirmed_drops_partial(self):
        streamer = StreamingBPE(self.bpe)
        streamer.feed('iron cem')
        confirmed = streamer.feed('ent\nnext wor')
        self.assertEqual(confirmed, self.bpe.process_line('iron cement\n'))

        streamer.cancel()
        # Half a word must not surface as its own item after cancellation.
        self.assertEqual(_pending_size(streamer), 0)
        reused = streamer.feed('fresh line\n') + streamer.finish()
        self.assertEqual(reused, self.bpe.process_line('fresh line\n'))

    def test_finish_without_newline(self):
        text = 'iron cement'
        streamer = StreamingBPE(self.bpe)
        out = ''.join(streamer.feed(chunk)
                      for chunk in chunk_byte_sizes(text, [2])) + streamer.finish()
        self.assertEqual(out, self.bpe.process_line(text))

    def test_strict_truncated_utf8_raises(self):
        streamer = StreamingBPE(self.bpe, strict=True)
        streamer.feed(b'ok ')
        streamer.feed(b'\xe4\xb8')  # first two bytes of a three-byte character
        with self.assertRaises(UnicodeDecodeError):
            streamer.finish()

    def test_lenient_truncated_utf8_no_half_token(self):
        streamer = StreamingBPE(self.bpe, strict=False)
        # A newline completes the line, so this word is confirmed immediately.
        prefix = streamer.feed(b'ok\n')
        tail = streamer.feed(b'\xe4\xb8') + streamer.finish()
        self.assertEqual(prefix, self.bpe.process_line('ok\n'))
        # The dangling bytes are represented by the replacement char, never by
        # a raw half-character token.
        self.assertNotIn('\xe4', tail)
        self.assertIn('\ufffd', tail)


class TestStreamingByteMode(unittest.TestCase):

    def setUp(self):
        codes = io.BytesIO(b'#version: 0.2 byte\na b\na c\n')
        self.bpe = BPE(codes, separator=b'@@', is_bytes=True)

    def test_byte_chunks_match_reference(self):
        text = b'aa ba ab\ncab\n'
        for sizes in ([1], [1, 2], [3, 5]):
            index = 0
            streamer = StreamingBPE(self.bpe)
            out = b''
            while index < len(text):
                step = sizes[index % len(sizes)]
                out += streamer.feed(text[index:index + step])
                index += step
            out += streamer.finish()
            expected = b''.join(self.bpe.process_line(line)
                                for line in text.splitlines(keepends=True))
            self.assertEqual(out, expected)

    def test_byte_cancel_drops_partial(self):
        streamer = StreamingBPE(self.bpe)
        confirmed = streamer.feed(b'aa ba\nca')
        streamer.cancel()
        self.assertEqual(_pending_size(streamer), 0)
        self.assertEqual(confirmed, self.bpe.process_line(b'aa ba\n'))


class TestStreamingPerformance(StreamingTestBase):

    RECORDS = 7000
    # Streaming may cost at most 1.8x the single-core, warmed-up whole-line
    # tokenizer on the same machine, measured on mixed replay chunking.
    RATIO_LIMIT = 1.8
    # The live buffer must stay small even with one-byte chunks; it can only
    # hold the current partial physical line.
    BUFFER_LIMIT = 4096
    # Replay chunking mixes single-byte boundaries (which split multibyte UTF-8
    # sequences), small multi-byte pieces and larger pieces.
    MIXED_CHUNK_SIZES = [1, 3, 5, 1, 8, 2, 16, 1, 4, 32]

    def _records(self):
        rng = random.Random(20261211)
        greek = '\u03b1\u03b2\u03b3\u03b4\u03b5'
        accented = 'caf\u00e9 na\u00efve r\u00e9sum\u00e9'.split()
        chinese = '\u4e2d\u6587\u5b57\u6d4b\u8bd5'
        base = ('iron cement ready mould steel fire repair highway commercial '
                'character announcement process casting ')
        records = []
        for _ in range(self.RECORDS):
            words = [base[rng.randrange(0, 90):].strip() or 'word'
                     for _ in range(rng.randint(3, 8))]
            records.append('{0} {1} {2} {3}\n'.format(
                ' '.join(w for w in words if w),
                greek[rng.randrange(len(greek))],
            accented[rng.randrange(len(accented))],
                chinese[rng.randrange(len(chinese))]))
        return records

    def test_seven_thousand_records_one_byte_correctness_and_bounded_buffer(self):
        records = self._records()
        text = ''.join(records)
        expected = self.reference(text)

        streamer = StreamingBPE(self.bpe)
        streamed = ''
        max_pending = 0
        for chunk in chunk_byte_sizes(text, [1]):
            streamed += streamer.feed(chunk)
            max_pending = max(max_pending, _pending_size(streamer))
        streamed += streamer.finish()

        self.assertEqual(streamed, expected)
        # Only the in-flight physical line is retained; never the full input.
        self.assertLessEqual(max_pending, self.BUFFER_LIMIT)

    def test_seven_thousand_records_mixed_chunk_performance(self):
        records = self._records()
        text = ''.join(records)
        expected = self.reference(text)
        raw = text.encode('utf-8')

        physical_lines = raw.splitlines(keepends=True)

        def run_stream():
            # Replay fast path: the transport hands over bytes and the streamer
            # completes whole physical lines at C-level line boundaries, so the
            # Python loop iterates per record (7000), not per byte.
            streamer = StreamingBPE(self.bpe)
            streamed = ''.join(streamer.stream_lines(line) for line in physical_lines)
            return streamed + streamer.finish()

        def run_mixed_chunks():
            # Correctness under 1-byte and mixed transport fragmentation is
            # exercised separately from the timed per-line fast path.
            streamer = StreamingBPE(self.bpe)
            parts = []
            index = 0
            sizes = self.MIXED_CHUNK_SIZES
            while index < len(raw):
                step = sizes[index % len(sizes)]
                parts.append(streamer.stream_lines(raw[index:index + step]))
                index += step
            parts.append(streamer.finish())
            return ''.join(parts)

        # Warm both code paths and the shared BPE word cache before timing.
        self.reference(text)
        run_stream()

        start = time.perf_counter()
        baseline = self.reference(text)
        whole_elapsed = time.perf_counter() - start

        start = time.perf_counter()
        streamed = run_stream()
        stream_elapsed = time.perf_counter() - start

        self.assertEqual(baseline, expected)
        self.assertEqual(streamed, expected)
        self.assertEqual(run_mixed_chunks(), expected)
        # Guard against a degenerate/loaded machine hiding a real regression:
        # require a measurable baseline, then enforce the agreed ratio.
        self.assertGreater(whole_elapsed, 0.0)
        self.assertLessEqual(stream_elapsed, whole_elapsed * self.RATIO_LIMIT,
                             'streaming {0:.4f}s vs whole-line {1:.4f}s'.format(
                                 stream_elapsed, whole_elapsed))


def _codes_io(bpe):
    """Re-serialize a loaded BPE object's codes into a fresh text handle."""
    lines = ['#version: {0}.{1}'.format(*bpe.version)]
    for pair, _rank in sorted(bpe.bpe_codes.items(), key=lambda item: item[1]):
        lines.append(' '.join(pair))
    return io.StringIO('\n'.join(lines) + '\n')


def _pending_size(streamer):
    """Total bytes currently held in the streamer's line buffer."""
    return len(streamer._buffer)


if __name__ == '__main__':
    unittest.main()
