import random
import unittest

import webrtcvad

from vadstream import FrameDecision, VadStreamer


SAMPLE_RATE = 16000
FRAME_MS = 30
FRAME_SAMPLES = SAMPLE_RATE * FRAME_MS // 1000
FRAME_BYTES = FRAME_SAMPLES * 2
NUM_FRAMES = 16200


def make_audio(num_frames, seed=1234):
    return random.Random(seed).randbytes(num_frames * FRAME_BYTES)


def reference_decisions(data, mode, frame_samples=FRAME_SAMPLES):
    vad = webrtcvad.Vad(mode)
    frame_bytes = frame_samples * 2
    return [
        vad.is_speech(data[offset:offset + frame_bytes], SAMPLE_RATE)
        for offset in range(0, len(data) - frame_bytes + 1, frame_bytes)
    ]


def expected_intervals(num_frames, frame_samples=FRAME_SAMPLES):
    return [(i * frame_samples, (i + 1) * frame_samples)
            for i in range(num_frames)]


class VadStreamerTests(unittest.TestCase):
    def test_empty_input_completes_nothing(self):
        streamer = VadStreamer(SAMPLE_RATE, FRAME_MS, 1)
        self.assertEqual([], streamer.feed(b''))
        self.assertEqual([], streamer.feed(bytearray()))
        self.assertEqual(0, streamer.buffered_bytes)
        self.assertEqual(0, streamer.next_sample)
        self.assertIsNone(streamer.flush())

    def test_first_complete_frame_yields_result_immediately(self):
        data = make_audio(1)
        streamer = VadStreamer(SAMPLE_RATE, FRAME_MS, 1)
        self.assertEqual([], streamer.feed(data[:FRAME_BYTES - 1]))
        decisions = streamer.feed(data[FRAME_BYTES - 1:])
        self.assertEqual(1, len(decisions))
        decision = decisions[0]
        self.assertEqual((0, FRAME_SAMPLES),
                         (decision.start_sample, decision.end_sample))
        self.assertEqual(FRAME_SAMPLES, decision.samples)
        self.assertFalse(decision.padded)
        self.assertFalse(decision.dropped)
        self.assertEqual(
            webrtcvad.Vad(1).is_speech(data, SAMPLE_RATE),
            decision.is_speech)

    def test_split_at_every_byte_boundary(self):
        data = make_audio(4, seed=7)
        expected = reference_decisions(data, 2)
        for split in range(len(data) + 1):
            streamer = VadStreamer(SAMPLE_RATE, FRAME_MS, 2)
            decisions = streamer.feed(data[:split])
            decisions += streamer.feed(data[split:])
            self.assertEqual(expected, [d.is_speech for d in decisions],
                             'split at byte %d' % split)
            self.assertEqual(expected_intervals(4),
                             [(d.start_sample, d.end_sample)
                              for d in decisions])

    def test_replay_16200_frames_with_empty_chunks_and_cancel(self):
        data = make_audio(NUM_FRAMES)
        for mode in (0, 3):
            expected = reference_decisions(data, mode)
            streamer = VadStreamer(SAMPLE_RATE, FRAME_MS, mode)
            rng = random.Random(99)
            decisions = []
            offset = 0
            cancelled = False
            while offset < len(data):
                if not cancelled and offset > len(data) // 2:
                    # Mid-stream cancel: rewind and replay from zero.
                    streamer.reset()
                    decisions = []
                    offset = 0
                    cancelled = True
                    continue
                size = rng.choice(
                    [0, 1, 3, 17, 100, 481, 959, 960, 961, 2500, 7777])
                size = min(size, len(data) - offset)
                decisions.extend(streamer.feed(data[offset:offset + size]))
                # The input buffer may never exceed two frames.
                self.assertLessEqual(streamer.buffered_bytes,
                                     2 * FRAME_BYTES)
                offset += size
            self.assertTrue(cancelled)
            self.assertEqual(NUM_FRAMES, len(decisions))
            self.assertEqual(expected, [d.is_speech for d in decisions])
            self.assertEqual(expected_intervals(NUM_FRAMES),
                             [(d.start_sample, d.end_sample)
                              for d in decisions])
            self.assertIsNone(streamer.flush())

    def test_full_buffer_feed_matches_frame_by_frame(self):
        data = make_audio(NUM_FRAMES)
        for mode in (0, 3):
            expected = reference_decisions(data, mode)
            whole = VadStreamer(SAMPLE_RATE, FRAME_MS, mode).feed(data)
            self.assertEqual(NUM_FRAMES, len(whole))
            self.assertEqual(expected, [d.is_speech for d in whole])
            piecemeal = VadStreamer(SAMPLE_RATE, FRAME_MS, mode)
            trickle = []
            for index in range(NUM_FRAMES):
                start = index * FRAME_BYTES
                got = piecemeal.feed(data[start:start + FRAME_BYTES])
                self.assertEqual(1, len(got))
                trickle.extend(got)
            self.assertEqual(whole, trickle)

    def test_frame_length_switch_only_at_boundary(self):
        data = make_audio(4)
        streamer = VadStreamer(SAMPLE_RATE, FRAME_MS, 1)
        self.assertEqual([], streamer.feed(data[:100]))
        self.assertRaises(RuntimeError, streamer.set_frame_duration, 20)
        decisions = streamer.feed(data[100:FRAME_BYTES])
        self.assertEqual(1, len(decisions))
        self.assertEqual(0, streamer.buffered_bytes)
        streamer.set_frame_duration(20)
        short = SAMPLE_RATE * 20 // 1000
        rest = streamer.feed(
            data[FRAME_BYTES:FRAME_BYTES + 2 * short * 2])
        self.assertEqual(
            [(FRAME_SAMPLES, FRAME_SAMPLES + short),
             (FRAME_SAMPLES + short, FRAME_SAMPLES + 2 * short)],
            [(d.start_sample, d.end_sample) for d in rest])
        vad = webrtcvad.Vad(1)
        vad.is_speech(data[:FRAME_BYTES], SAMPLE_RATE)
        expected = [
            vad.is_speech(data[FRAME_BYTES:FRAME_BYTES + short * 2],
                          SAMPLE_RATE),
            vad.is_speech(data[FRAME_BYTES + short * 2:
                              FRAME_BYTES + 2 * short * 2],
                          SAMPLE_RATE),
        ]
        self.assertEqual(expected, [d.is_speech for d in rest])
        self.assertRaises(ValueError, streamer.set_frame_duration, 40)

    def test_flush_pads_residual_and_is_identifiable(self):
        data = make_audio(2)
        residual = data[FRAME_BYTES:FRAME_BYTES + 242 * 2 + 1]
        streamer = VadStreamer(SAMPLE_RATE, FRAME_MS, 1)
        self.assertEqual(1, len(streamer.feed(data[:FRAME_BYTES])))
        self.assertEqual([], streamer.feed(residual))
        tail = streamer.flush(pad=True)
        self.assertIsNotNone(tail)
        self.assertTrue(tail.padded)
        self.assertFalse(tail.dropped)
        self.assertEqual(242, tail.samples)
        self.assertEqual((FRAME_SAMPLES, 2 * FRAME_SAMPLES),
                         (tail.start_sample, tail.end_sample))
        padded = residual[:242 * 2] + b'\x00' * (FRAME_BYTES - 242 * 2)
        self.assertEqual(webrtcvad.Vad(1).is_speech(padded, SAMPLE_RATE),
                         tail.is_speech)
        self.assertIsNone(streamer.flush())

    def test_flush_drops_residual_and_is_identifiable(self):
        data = make_audio(2)
        streamer = VadStreamer(SAMPLE_RATE, FRAME_MS, 1)
        self.assertEqual(1, len(streamer.feed(data[:FRAME_BYTES])))
        self.assertEqual([], streamer.feed(data[FRAME_BYTES:FRAME_BYTES + 200]))
        tail = streamer.flush(pad=False)
        self.assertIsNotNone(tail)
        self.assertTrue(tail.dropped)
        self.assertFalse(tail.padded)
        self.assertIsNone(tail.is_speech)
        self.assertEqual(100, tail.samples)
        self.assertEqual((FRAME_SAMPLES, FRAME_SAMPLES + 100),
                         (tail.start_sample, tail.end_sample))
        self.assertEqual(FRAME_SAMPLES + 100, streamer.next_sample)

    def test_reset_recovers_fresh_stream(self):
        data = make_audio(8)
        streamer = VadStreamer(SAMPLE_RATE, FRAME_MS, 1)
        streamer.feed(data[:FRAME_BYTES * 3 + 5])
        streamer.reset()
        self.assertEqual(0, streamer.buffered_bytes)
        self.assertEqual(0, streamer.next_sample)
        decisions = streamer.feed(data)
        fresh = VadStreamer(SAMPLE_RATE, FRAME_MS, 1).feed(data)
        self.assertEqual(fresh, decisions)


if __name__ == '__main__':
    unittest.main(verbosity=2)
