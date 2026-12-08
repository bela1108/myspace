import gc
import json
import tracemalloc
from io import BytesIO, StringIO
from unittest import TestCase

from json_stream import load
from json_stream.base import CursorScopeError, TransientAccessException
from json_stream.cursor import Checkpoint, CheckpointError


class TestCursorCheckpoints(TestCase):
    def test_checkpoint_restores_confirmed_child_items(self):
        payload = '{"results":[0,1,2,3],"summary":"ok"}'
        data = load(StringIO(payload), checkpoints=True)
        results = data["results"]
        iterator = iter(results)

        self.assertEqual(next(iterator), 0)
        checkpoint = results.checkpoint()
        self.assertIsInstance(checkpoint, Checkpoint)
        self.assertEqual(checkpoint.scope, ("results",))
        self.assertEqual(checkpoint.confirmed, 1)

        restored = checkpoint.restore()
        self.assertEqual(restored.confirmed, 1)
        self.assertEqual(list(checkpoint.replay()), [0, 1, 2, 3])
        self.assertEqual(next(iterator), 1)
        self.assertEqual(results.cursor.position, ("results",))
        self.assertEqual(results.cursor.next_index, 2)

    def test_parent_cursor_waits_for_child_release(self):
        data = load(StringIO('{"results":[0,1],"summary":"ok"}'), checkpoints=True)
        results = data["results"]
        iterator = iter(results)
        next(iterator)

        with self.assertRaises(CursorScopeError):
            data["summary"]

        self.assertEqual(list(iterator), [1])
        results.release()
        self.assertEqual(data["summary"], "ok")

    def test_active_child_iterator_cannot_be_bypassed(self):
        data = load(StringIO('{"results":[0,1],"summary":"ok"}'), checkpoints=True)
        results = data["results"]
        iterator = iter(results)
        next(iterator)

        with self.assertRaises(CursorScopeError):
            data["summary"]

        iterator.close()
        with self.assertRaises(CursorScopeError):
            data["summary"]

        results.release()
        self.assertEqual(data["summary"], "ok")

    def test_checkpoint_scope_cannot_scan_parent_or_neighbor(self):
        data = load(StringIO('{"results":[0,1],"summary":"ok"}'), checkpoints=True)
        results = data["results"]
        next(iter(results))
        checkpoint = results.checkpoint()
        restored = checkpoint.restore()

        with self.assertRaises((CursorScopeError, TransientAccessException, KeyError, TypeError)):
            restored["summary"]
        self.assertEqual(checkpoint.scope, ("results",))

    def test_restored_sibling_cannot_read_other_child_scope(self):
        payload = '{"summary":{"count":1},"results":[0,1]}'
        data = load(StringIO(payload), checkpoints=True)
        summary_checkpoint = data["summary"].checkpoint()
        restored_summary = summary_checkpoint.restore()

        with self.assertRaises((CursorScopeError, TransientAccessException, KeyError, TypeError)):
            restored_summary["results"]
        self.assertEqual(summary_checkpoint.scope, ("summary",))

    def test_early_summary_remains_available_from_its_own_checkpoint(self):
        payload = '{"summary":{"count":3},"results":[0,1,2]}'
        data = load(StringIO(payload), checkpoints=True)
        summary = data["summary"]
        summary_checkpoint = summary.checkpoint()
        restored_summary = summary_checkpoint.restore()

        self.assertEqual(restored_summary["count"], 3)
        self.assertEqual(summary_checkpoint.scope, ("summary",))

    def test_checkpoints_require_explicit_opt_in(self):
        data = load(StringIO('{"results":[0]}'))
        with self.assertRaises(CheckpointError):
            data.checkpoint()

    def test_small_partitions_and_interleaved_consumption_points(self):
        sizes = range(1, 25)
        for size in sizes:
            payload = json.dumps({
                "summary": {"count": size},
                "results": list(range(size)),
                "tail": True,
            })
            sources = (lambda: StringIO(payload), lambda: BytesIO(payload.encode()))
            for source in sources:
                for point in range(size + 1):
                    stream = source()
                    with self.subTest(size=size, point=point, binary=isinstance(stream, BytesIO)):
                        data = load(stream, checkpoints=True)
                        summary = data["summary"]
                        summary_checkpoint = summary.checkpoint()
                        summary.release()
                        results = data["results"]
                        iterator = iter(results)
                        consumed = [next(iterator) for _ in range(point)]
                        checkpoint = results.checkpoint()
                        restored = checkpoint.restore()

                        self.assertEqual(list(checkpoint.replay()), list(range(size)))
                        self.assertEqual(summary_checkpoint.restore()["count"], size)

                        remaining = list(iterator)
                        self.assertEqual(consumed + remaining, list(range(size)))
                        results.release()
                        self.assertTrue(data["tail"])

    def test_large_narrow_input_keeps_checkpoint_memory_bounded(self):
        size = 100_000
        payload = json.dumps({"results": list(range(size)), "summary": "done"})
        data = load(BytesIO(payload.encode()), checkpoints=True)
        results = data["results"]
        iterator = iter(results)
        checkpoints = []

        gc.collect()
        tracemalloc.start()
        try:
            for point in range(0, size, size // 200):
                for _ in range(size // 200):
                    next(iterator)
                checkpoints.append(results.checkpoint())
            current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        self.assertEqual(len(checkpoints), 200)
        self.assertLess(peak, 4 * 1024 * 1024)
        self.assertEqual(checkpoints[-1].confirmed, size)
        restored = checkpoints[-1].restore()
        self.assertEqual(restored.confirmed, size)
        self.assertFalse(restored.streaming)
