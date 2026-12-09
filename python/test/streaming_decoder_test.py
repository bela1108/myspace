import random
import unittest
from pathlib import Path

import sentencepiece as spm


HERE = Path(__file__).resolve().parent
DATA_DIR = HERE.parent.parent / "data"
BYTE_MODEL = DATA_DIR / "wagahaiwa_nekodearu_ja_bpe_byte_2000.model"
ENGLISH_MODEL = HERE / "botchan_en_unigram_1000.model"


class StreamingDecoderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.byte_sp = spm.SentencePieceProcessor(model_file=str(BYTE_MODEL))
        cls.english_sp = spm.SentencePieceProcessor(model_file=str(ENGLISH_MODEL))

    def _feed_partitions(self, sp, ids, partitions, seed=0):
        decoder = spm.StreamingDecoder(sp, max_pending_pieces=64)
        chunks = []
        max_pending = 0
        for batch in partitions:
            produced = decoder.add_ids(batch)
            chunks.extend(produced)
            max_pending = max(max_pending, decoder.pending_piece_count)
        chunks.extend(decoder.finish())
        return decoder, chunks, max_pending

    def _assert_matches_one_shot(self, sp, ids, partitions):
        decoder, chunks, max_pending = self._feed_partitions(sp, ids, partitions)
        actual_text = "".join(str(chunk) for chunk in chunks)
        expected_text = sp.decode(ids)
        expected_mapping = sp.decode(ids, return_type="offset_mapping")
        actual_mapping = decoder.offset_mapping()
        self.assertEqual(actual_text, expected_text)
        self.assertEqual(actual_mapping, expected_mapping)
        self.assertLessEqual(max_pending, 64)
        self.assertEqual(decoder.consumed_input_count, len(ids))
        return decoder, chunks, max_pending

    def test_owl_byte_pieces_reassembled_one_id_at_a_time(self):
        ids = self.byte_sp.encode("🦉", out_type=int)
        self.assertEqual(
            [self.byte_sp.IdToPiece(i) for i in ids[1:]],
            ["<0xF0>", "<0x9F>", "<0xA6>", "<0x89>"],
        )

        decoder, chunks, max_pending = self._assert_matches_one_shot(
            self.byte_sp, ids, [[token_id] for token_id in ids]
        )

        self.assertEqual([str(chunk) for chunk in chunks], ["🦉"])
        owl = chunks[0]
        self.assertEqual(owl.kind, "byte_fallback")
        self.assertEqual(owl.ids, tuple(ids[1:]))
        self.assertEqual((owl.id_start, owl.id_end), (1, len(ids)))
        self.assertEqual((owl.start, owl.end), (0, 1))
        self.assertEqual(owl.piece_offsets, ((0, 0), (0, 0), (0, 0), (0, 1)))
        self.assertLessEqual(max_pending, 64)
        self.assertEqual(decoder.pending_ids, ())

    def test_trailing_incomplete_byte_run_matches_finish_rules(self):
        f0 = self.byte_sp.PieceToId("<0xF0>")
        nine_f = self.byte_sp.PieceToId("<0x9F>")
        a6 = self.byte_sp.PieceToId("<0xA6>")
        eight_nine = self.byte_sp.PieceToId("<0x89>")

        incomplete = [f0, nine_f, a6]
        decoder = spm.StreamingDecoder(self.byte_sp)
        first = decoder.add_ids([f0])
        second = decoder.add_ids([nine_f, a6])
        self.assertEqual([chunk.text for chunk in first + second], [])
        self.assertEqual(decoder.text, "")
        self.assertGreater(decoder.pending_piece_count, 0)
        final_chunks = decoder.finish(detailed=True)
        actual = decoder.text
        expected = self.byte_sp.decode(incomplete)
        self.assertEqual(actual, expected)
        self.assertEqual(
            decoder.offset_mapping(),
            self.byte_sp.decode(incomplete, return_type="offset_mapping"),
        )
        self.assertEqual(len(final_chunks), 3)
        self.assertTrue(all(str(chunk) == "�" for chunk in final_chunks))

        coalesced = spm.StreamingDecoder(self.byte_sp)
        coalesced.add_ids([f0])
        coalesced.add_ids([nine_f, a6])
        coalesced_final = coalesced.finish()
        self.assertEqual(len(coalesced_final), 1)
        self.assertEqual(str(coalesced_final[0]), expected)
        self.assertEqual(coalesced_final[0].ids, tuple(incomplete))

        complete = [f0, nine_f, a6, eight_nine]
        decoder, chunks, _ = self._assert_matches_one_shot(
            self.byte_sp, complete, [[f0], [nine_f], [a6], [eight_nine]]
        )
        self.assertEqual("".join(str(chunk) for chunk in chunks), "🦉")
        self.assertEqual(len(chunks), 1)

    def test_controls_leading_space_and_arbitrary_cuts(self):
        text = "🦉 a 🦉 Hello 猫头鹰"
        ids = self.byte_sp.encode(text, out_type=int)
        dummy_space = self.byte_sp.PieceToId("▁")
        bos = self.byte_sp.bos_id()
        eos = self.byte_sp.eos_id()
        self.assertGreaterEqual(dummy_space, 0)
        self.assertEqual((bos, eos), (1, 2))

        partitions = [
            [bos],
            [dummy_space],
            ids[1:5],
            [dummy_space, ids[6]],
            ids[7:12],
            ids[12:18],
            ids[18:],
            [eos],
        ]
        expanded = [part for part in partitions if part]
        ordered = [token_id for batch in expanded for token_id in batch]
        self.assertEqual(ordered, [bos] + ids + [eos])
        decoder, chunks, _ = self._assert_matches_one_shot(
            self.byte_sp, [bos] + ids + [eos], expanded
        )
        self.assertEqual(decoder.text, self.byte_sp.decode([bos] + ids + [eos]))

        rng = random.Random(130099)
        for _ in range(100):
            cuts = sorted(
                rng.randrange(1, len(ids))
                for _ in range(rng.randrange(1, min(8, len(ids))))
            )
            cuts = list(dict.fromkeys(cuts))
            partitions = []
            previous = 0
            for cut in cuts + [len(ids)]:
                partitions.append(ids[previous:cut])
                previous = cut
            self._assert_matches_one_shot(self.byte_sp, ids, partitions)

    def test_random_byte_and_control_sequences(self):
        rng = random.Random(8500)
        size = self.byte_sp.GetPieceSize()
        byte_ids = [i for i in range(size) if self.byte_sp.IsByte(i)]
        control_ids = [i for i in range(size) if self.byte_sp.IsControl(i)]
        texts = [
            "🦉",
            " a 🦉",
            "Hello 🦉 world",
            "猫头鹰と🦉",
            "Unicode: café € 🎉",
        ]

        for trial in range(300):
            if trial < len(texts) * 20:
                ids = self.byte_sp.encode(texts[trial % len(texts)], out_type=int)
            else:
                ids = []
                for _ in range(rng.randrange(0, 90)):
                    choice = rng.random()
                    if choice < 0.45:
                        ids.append(rng.choice(byte_ids))
                    elif choice < 0.60:
                        ids.append(rng.choice(control_ids))
                    else:
                        ids.append(rng.randrange(size))

            if rng.random() < 0.25:
                partitions = [[token_id] for token_id in ids]
            else:
                partitions = []
                position = 0
                while position < len(ids):
                    width = rng.randrange(1, 9)
                    partitions.append(ids[position : position + width])
                    position += width

            self._assert_matches_one_shot(self.byte_sp, ids, partitions)

    def test_english_model_without_byte_fallback(self):
        rng = random.Random(1300)
        size = self.english_sp.GetPieceSize()
        texts = ["Hello world.", "This is a test.", " leading space", "trailing "]
        for trial in range(120):
            if trial < len(texts) * 10:
                ids = self.english_sp.encode(texts[trial % len(texts)], out_type=int)
            else:
                ids = [rng.randrange(size) for _ in range(rng.randrange(0, 60))]
            partitions = []
            position = 0
            while position < len(ids):
                width = rng.randrange(1, 5)
                partitions.append(ids[position : position + width])
                position += width
            self._assert_matches_one_shot(self.english_sp, ids, partitions)

    def test_first_deliverable_does_not_wait_for_finish(self):
        ids = self.byte_sp.encode("Hello", out_type=int)
        decoder = spm.StreamingDecoder(self.byte_sp)
        first = decoder.add_ids([ids[0], self.byte_sp.PieceToId("<0x48>")])
        self.assertEqual(first.text, "H")
        self.assertTrue(first[0].start == 0 and first[0].end == 1)
        decoder.add_ids(ids[2:])
        decoder.finish()
        self.assertEqual(decoder.text, "Hello")
        self.assertEqual(decoder.text, self.byte_sp.decode(ids))

    def test_api_aliases_generator_and_context(self):
        self.assertIs(spm.StreamDecoder, spm.StreamingDecoder)
        self.assertIs(spm.IncrementalDecoder, spm.StreamingDecoder)
        self.assertIs(spm.StreamingDetokenizer, spm.StreamingDecoder)

        ids = self.byte_sp.encode("🦉", out_type=int)
        decoder = self.byte_sp.StreamingDecoder()
        self.assertIsInstance(decoder, spm.StreamingDecoder)
        self.assertIsInstance(self.byte_sp.streaming_decoder(), spm.StreamingDecoder)
        self.assertIsInstance(self.byte_sp.StreamDecoder(), spm.StreamingDecoder)

        batches = [ids[:2], ids[2:4], ids[4:]]
        generated = list(spm.stream_decode(self.byte_sp, batches))
        self.assertEqual("".join(str(chunk) for chunk in generated), "🦉")
        self.assertEqual(spm.stream_decode_text(self.byte_sp, [ids]), "🦉")

        with spm.StreamingDecoder(self.byte_sp) as context_decoder:
            context_decoder.add_ids(ids)
        self.assertTrue(context_decoder.finished)
        self.assertEqual(context_decoder.text, self.byte_sp.decode(ids))

        chunk = generated[0]
        self.assertIsInstance(chunk, str)
        self.assertIn("id_start", chunk.to_dict())
        self.assertIn("offsets", context_decoder.offset_mapping())

    def test_pending_cache_is_bounded(self):
        byte_ids = [
            token_id
            for token_id in range(self.byte_sp.GetPieceSize())
            if self.byte_sp.IsByte(token_id)
        ]
        decoder = spm.StreamingDecoder(self.byte_sp, max_pending_pieces=64)
        ids = [byte_ids[index % len(byte_ids)] for index in range(1000)]

        for start in range(0, len(ids), 37):
            decoder.add_ids(ids[start : start + 37])
            self.assertLessEqual(decoder.pending_piece_count, 64)

        decoder.finish()
        self.assertEqual(decoder.text, self.byte_sp.decode(ids))
        self.assertEqual(decoder.pending_piece_count, 0)

    def test_invalid_id_reset_finish_and_reuse(self):
        decoder = spm.StreamingDecoder(self.english_sp)
        with self.assertRaises(IndexError):
            decoder.add_ids([10000])
        self.assertEqual(decoder.consumed_input_count, 0)
        self.assertEqual(decoder.text, "")

        ids = self.english_sp.encode("Hello", out_type=int)
        decoder.add_ids(ids[:2])
        final = decoder.finish()
        self.assertEqual(final, [])
        self.assertTrue(decoder.finished)
        self.assertEqual(decoder.finish(), spm.StreamingChunkList())
        with self.assertRaises(RuntimeError):
            decoder.add_ids(ids[2:])

        decoder.reset()
        self.assertFalse(decoder.finished)
        decoder.add_ids(ids)
        decoder.finish()
        self.assertEqual(decoder.text, self.english_sp.decode(ids))


if __name__ == "__main__":
    unittest.main()
