#!/usr/bin/env python
# -*- coding: utf-8 -*-

from __future__ import unicode_literals

import codecs
import os
import sys
import unittest
from dataclasses import astuple

currentdir = os.path.dirname(os.path.abspath(__file__))
parentdir = os.path.dirname(currentdir)
sys.path.insert(0, parentdir)

from apply_bpe import BPE
from streaming import StreamingBPE, StreamingTokenizer, tokenize_text


MIXED_TEXT = (
    "  iron\xa0cement\tword  \r\n"
    "line1  taxi\r\n"
    "café\xa0x\t y\n"
    "lasté"
)


def offline_output(bpe, text):
    parts = text.split("\n")
    lines = [part + "\n" for part in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return "".join(bpe.process_line(line) for line in lines)


def token_keys(tokens):
    return [astuple(token) for token in tokens]


def collect_char_cuts(bpe, text, cut):
    tokenizer = StreamingTokenizer(bpe)
    events = tokenizer.feed(text[:cut])
    events.extend(tokenizer.feed(text[cut:]))
    events.extend(tokenizer.finish())
    return events


def collect_byte_cuts(bpe, data, cut):
    tokenizer = StreamingTokenizer(bpe)
    events = tokenizer.feed_bytes(data[:cut])
    events.extend(tokenizer.feed_bytes(data[cut:]))
    events.extend(tokenizer.finish())
    return events


class TestStreamingTokenizer(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        codes_path = os.path.join(currentdir, "data", "bpe.ref")
        with codecs.open(codes_path, encoding="utf-8") as codes_file:
            cls.bpe = BPE(codes_file)
        cls.expected_output = offline_output(cls.bpe, MIXED_TEXT)
        cls.expected_tokens = tokenize_text(cls.bpe, MIXED_TEXT).tokens

    def test_one_shot_stream_matches_offline_import(self):
        result = tokenize_text(self.bpe, MIXED_TEXT)
        self.assertEqual(result.text, self.expected_output)

        encoder = StreamingBPE(self.bpe)
        output = encoder.feed(MIXED_TEXT) + encoder.finish()
        self.assertEqual(output, self.expected_output)

    def test_every_character_cut_preserves_tokens_and_coordinates(self):
        expected = token_keys(self.expected_tokens)
        for cut in range(len(MIXED_TEXT) + 1):
            events = collect_char_cuts(self.bpe, MIXED_TEXT, cut)
            self.assertEqual(
                token_keys(events), expected,
                msg="character cut at {0}".format(cut),
            )

    def test_every_utf8_byte_cut_preserves_tokens_and_coordinates(self):
        data = MIXED_TEXT.encode("utf-8")
        expected = token_keys(self.expected_tokens)
        for cut in range(len(data) + 1):
            events = collect_byte_cuts(self.bpe, data, cut)
            self.assertEqual(
                token_keys(events), expected,
                msg="byte cut at {0}".format(cut),
            )

    def test_many_fixed_size_byte_chunks_match(self):
        data = MIXED_TEXT.encode("utf-8")
        for chunk_size in (1, 2, 3, 5, 8, 13, 64):
            encoder = StreamingBPE(self.bpe)
            output = []
            for start in range(0, len(data), chunk_size):
                output.append(encoder.feed(data[start:start + chunk_size]))
            output.append(encoder.finish())
            self.assertEqual("".join(output), self.expected_output)

    def test_crlf_split_between_cr_and_lf(self):
        text = "iron\r\ncement"
        cut = text.index("\r") + 1
        tokenizer = StreamingTokenizer(self.bpe)
        before_lf = tokenizer.feed(text[:cut])
        after_cut = tokenizer.feed(text[cut:])
        events = before_lf + after_cut + tokenizer.finish()

        self.assertTrue(any(
            token.kind == "subword" and token.word_index == 0
            for token in before_lf
        ))

        breaks = [token for token in events if token.kind == "line_break"]
        self.assertEqual(len(breaks), 1)
        break_token = breaks[0]
        self.assertEqual(break_token.text, "\r\n")
        self.assertEqual((break_token.start, break_token.end), (4, 6))
        self.assertEqual((break_token.byte_start, break_token.byte_end), (4, 6))
        self.assertEqual((break_token.line, break_token.column), (1, 4))

        cement = next(
            token for token in events
            if token.kind == "subword" and token.start == 6
            and token.source and token.source.startswith("c")
        )
        self.assertEqual((cement.line, cement.column), (2, 0))
        self.assertEqual(
            "".join(token.text for token in events),
            offline_output(self.bpe, text),
        )
        self.assertFalse(any(
            token.kind == "subword" and ("\r" in token.text or "\n" in token.text)
            for token in events
        ))

    def test_utf8_sequence_split_keeps_coordinates(self):
        text = "café"
        data = text.encode("utf-8")
        cut = data.index("é".encode("utf-8")) + 1
        events = collect_byte_cuts(self.bpe, data, cut)
        accent = next(
            token for token in events
            if token.kind == "subword" and token.source == "é"
        )
        self.assertEqual((accent.start, accent.end), (3, 4))
        self.assertEqual((accent.byte_start, accent.byte_end), (3, 5))
        self.assertEqual((accent.line, accent.column), (1, 3))
        self.assertEqual(
            "".join(token.text for token in events),
            self.bpe.process_line(text),
        )

    def test_nbsp_and_tab_follow_existing_word_convention(self):
        nbsp_text = "iron\xa0cement\n"
        result = tokenize_text(self.bpe, nbsp_text)
        self.assertEqual(result.text, "ir@@ on@@ \xa0@@ c@@ ement\n")
        nbsp = next(
            token for token in result.subword_tokens if token.source == "\xa0"
        )
        self.assertEqual((nbsp.start, nbsp.end), (4, 5))
        self.assertEqual((nbsp.byte_start, nbsp.byte_end), (4, 6))

        tab_text = "a\tb\n"
        tab_result = tokenize_text(self.bpe, tab_text)
        self.assertEqual(tab_result.text, self.bpe.process_line(tab_text))
        tab = next(
            token for token in tab_result.subword_tokens if token.source == "\t"
        )
        self.assertEqual((tab.start, tab.end), (1, 2))


    def test_trailing_whitespace_and_final_word_without_newline(self):
        cases = (
            "iron cement  ",
            "iron ",
            "lastword",
            "iron\t",
            "trailing\xa0",
            "  leading and trailing  ",
        )
        for text in cases:
            with self.subTest(text=repr(text)):
                result = tokenize_text(self.bpe, text)
                self.assertEqual(result.text, self.bpe.process_line(text))

    def test_complete_word_is_emitted_before_finish(self):
        tokenizer = StreamingTokenizer(self.bpe)
        events = tokenizer.feed("iron ")
        self.assertTrue(any(token.kind == "subword" for token in events))
        self.assertEqual(tokenizer.pending_word, "")
        self.assertEqual(tokenizer.finish(), [])

    def test_incomplete_word_cache_is_bounded_to_current_word(self):
        tokenizer = StreamingTokenizer(self.bpe)
        tokenizer.feed("abcdef")
        self.assertEqual(tokenizer.pending_word, "abcdef")
        self.assertLessEqual(tokenizer.pending_buffer_size, 7)
        tokenizer.feed(" ")
        self.assertEqual(tokenizer.pending_word, "")
        tokenizer.finish()

    def test_finish_is_idempotent(self):
        tokenizer = StreamingTokenizer(self.bpe)
        tokenizer.feed("iron")
        first = tokenizer.finish()
        second = tokenizer.finish()
        self.assertTrue(first)
        self.assertEqual(second, [])


    def test_output_encoder_every_cut_matches_offline(self):
        for cut in range(len(MIXED_TEXT) + 1):
            encoder = StreamingBPE(self.bpe)
            output = (
                encoder.feed(MIXED_TEXT[:cut])
                + encoder.feed(MIXED_TEXT[cut:])
                + encoder.finish()
            )
            self.assertEqual(output, self.expected_output, msg="char cut {0}".format(cut))

        data = MIXED_TEXT.encode("utf-8")
        for cut in range(len(data) + 1):
            encoder = StreamingBPE(self.bpe)
            output = (
                encoder.feed(data[:cut])
                + encoder.feed(data[cut:])
                + encoder.finish()
            )
            self.assertEqual(output, self.expected_output, msg="byte cut {0}".format(cut))


if __name__ == "__main__":
    unittest.main()
