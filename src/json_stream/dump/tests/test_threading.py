import json
import threading
from io import StringIO
from unittest import TestCase

import json_stream
from json_stream import to_standard_types
from json_stream.dump import JSONStreamEncoder
from json_stream.dump.threading import ThreadSafeJSONStreamEncoder

DEADLOCK_TIMEOUT = 10  # seconds


def _run_in_thread(fn):
    """Run fn in a daemon thread, failing the test if it deadlocks."""
    errors = []

    def target():
        try:
            fn()
        except Exception as e:  # pragma: no cover - failure path
            errors.append(e)

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout=DEADLOCK_TIMEOUT)
    if thread.is_alive():
        raise AssertionError("deadlock: dump did not complete after inner context exited")
    if errors:
        raise errors[0]


class TestNestedThreadSafeEncoder(TestCase):
    JSON = '{"count": 3, "results": ["a", "b", "c"]}'

    def _streaming_data(self):
        return json_stream.load(StringIO(self.JSON))

    def test_nested_context_inner_exits_first(self):
        def scenario():
            with ThreadSafeJSONStreamEncoder():
                self._assert_json_okay(json.dumps(self._streaming_data()))
                with ThreadSafeJSONStreamEncoder():
                    self._assert_json_okay(json.dumps(self._streaming_data()))
                # inner context exited; outer context must still work
                self._assert_json_okay(json.dumps(self._streaming_data()))
            # all contexts exited; patch must be fully removed
            self.assertRaises(TypeError, json.dumps, self._streaming_data())

        _run_in_thread(scenario)

    def test_nested_context_inner_raises(self):
        class Boom(Exception):
            pass

        def scenario():
            with ThreadSafeJSONStreamEncoder():
                try:
                    with ThreadSafeJSONStreamEncoder():
                        raise Boom()
                except Boom:
                    pass
                # inner context closed by exception; outer must still work
                self._assert_json_okay(json.dumps(self._streaming_data()))

        _run_in_thread(scenario)

    def test_independent_threads(self):
        # two independent replays must not leak conversion scopes into each other
        results = {}
        barrier = threading.Barrier(2)

        def replay(name):
            with ThreadSafeJSONStreamEncoder():
                barrier.wait()  # ensure both threads hold the patch concurrently
                with ThreadSafeJSONStreamEncoder():
                    pass
                results[name] = json.dumps(self._streaming_data())

        threads = [
            threading.Thread(target=replay, args=(name,), daemon=True)
            for name in ("a", "b")
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=DEADLOCK_TIMEOUT)
        for thread in threads:
            self.assertFalse(thread.is_alive(), "deadlock in concurrent replay")
        self.assertEqual(
            {"a": self.JSON, "b": self.JSON},
            results,
        )

    def test_unpatched_thread_waits_for_untainted_default(self):
        # a thread outside any context must get the original default,
        # not the streaming conversion, even while another thread is patched
        entered = threading.Event()
        results = {}

        def patched():
            with ThreadSafeJSONStreamEncoder():
                entered.set()
                # give the unpatched thread time to enter json.dumps and
                # block on the active patch before we release it
                threading.Event().wait(1)

        def unpatched():
            entered.wait(timeout=DEADLOCK_TIMEOUT)
            try:
                json.dumps(self._streaming_data())
            except TypeError:
                results["unpatched"] = "original"

        threads = [
            threading.Thread(target=patched, daemon=True),
            threading.Thread(target=unpatched, daemon=True),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=DEADLOCK_TIMEOUT)
        for thread in threads:
            self.assertFalse(thread.is_alive(), "deadlock across threads")
        self.assertEqual({"unpatched": "original"}, results)

    def _assert_json_okay(self, value):
        self.assertEqual(self.JSON, value)


class TestNestedPlainEncoder(TestCase):
    JSON = '{"count": 3, "results": ["a", "b", "c"]}'

    def _streaming_data(self):
        return json_stream.load(StringIO(self.JSON))

    def test_nested_context_inner_exits_first(self):
        with JSONStreamEncoder():
            with JSONStreamEncoder():
                pass
            # inner context exited; outer context must still work
            self.assertEqual(self.JSON, json.dumps(self._streaming_data()))
        self.assertRaises(TypeError, json.dumps, self._streaming_data())

    def test_nested_context_inner_raises(self):
        class Boom(Exception):
            pass

        with JSONStreamEncoder():
            try:
                with JSONStreamEncoder():
                    raise Boom()
            except Boom:
                pass
            self.assertEqual(self.JSON, json.dumps(self._streaming_data()))


class TestChunkedNestedDump(TestCase):
    RECORDS = [
        {"id": i, "name": f"item-{i}", "tags": ["a", "b"], "value": i}
        for i in range(50)
    ]

    def _payload(self):
        return "\n".join(json.dumps(record) for record in self.RECORDS).encode()

    @staticmethod
    def _chunks(data, size):
        return [data[i:i + size] for i in range(0, len(data), size)]

    def test_nested_scopes_emit_parseable_values_for_any_chunking(self):
        payload = self._payload()
        for chunk_size in (1, 7, 64, len(payload)):
            with self.subTest(chunk_size=chunk_size):
                chunks = self._chunks(payload, chunk_size)
                emitted = []
                with ThreadSafeJSONStreamEncoder():
                    for item in json_stream.load_many(iter(chunks), persistent=True):
                        # inner diagnostics scope emits a complete value
                        with ThreadSafeJSONStreamEncoder():
                            inner_output = json.dumps(item)
                        # outer scope keeps its per-item semantics
                        outer_output = json.dumps(item)
                        emitted.append((inner_output, outer_output))
                self.assertEqual(len(self.RECORDS), len(emitted))
                for (inner_output, outer_output), record in zip(emitted, self.RECORDS):
                    # both scopes emit complete values parseable by plain JSON
                    self.assertEqual(record, json.loads(inner_output))
                    self.assertEqual(record, json.loads(outer_output))

    def test_chunking_does_not_change_items(self):
        payload = self._payload()
        expected = [
            to_standard_types(item)
            for item in json_stream.load_many(iter(self._chunks(payload, len(payload))), persistent=True)
        ]
        for chunk_size in (1, 3, 1024):
            with self.subTest(chunk_size=chunk_size):
                items = [
                    to_standard_types(item)
                    for item in json_stream.load_many(iter(self._chunks(payload, chunk_size)), persistent=True)
                ]
                self.assertEqual(expected, items)
