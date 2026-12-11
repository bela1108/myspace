import json
import statistics
import time
import tracemalloc
from unittest import TestCase

import json_stream
from json_stream.dump.threading import ThreadSafeJSONStreamEncoder

RECORD_COUNT = 3000
WARMUP_RUNS = 2
TIMED_RUNS = 7
MAX_SLOWDOWN = 2.0  # nested hot median must be at most 2x the non-nested path
MAX_EXTRA_PEAK_BYTES = 6 * 1024 * 1024  # nested peak may add at most 6 MiB


def _payload():
    return "\n".join(
        json.dumps({"id": i, "name": f"item-{i}", "value": i})
        for i in range(RECORD_COUNT)
    ).encode()


def _chunks(data, size=256):
    return [data[i:i + size] for i in range(0, len(data), size)]


def _replay(nested):
    """Stream-parse the chunked payload and dump each item individually."""
    output = []
    with ThreadSafeJSONStreamEncoder():
        for item in json_stream.load_many(iter(_chunks(_payload())), persistent=True):
            if nested:
                # inner diagnostics scope around every emitted item
                with ThreadSafeJSONStreamEncoder():
                    output.append(json.dumps(item))
            else:
                output.append(json.dumps(item))
    return output


def _hot_median(nested):
    for _ in range(WARMUP_RUNS):
        _replay(nested)
    samples = []
    for _ in range(TIMED_RUNS):
        start = time.perf_counter()
        _replay(nested)
        samples.append(time.perf_counter() - start)
    return statistics.median(samples)


def _peak(nested):
    tracemalloc.start()
    try:
        _replay(nested)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return peak


class TestNestedDumpPerformance(TestCase):
    def test_nested_output_matches_plain(self):
        self.assertEqual(_replay(nested=False), _replay(nested=True))

    def test_nested_hot_median_within_2x_of_plain(self):
        plain = _hot_median(nested=False)
        nested = _hot_median(nested=True)
        self.assertLessEqual(
            nested,
            plain * MAX_SLOWDOWN,
            f"nested hot median {nested:.4f}s exceeds {MAX_SLOWDOWN}x plain {plain:.4f}s",
        )

    def test_nested_peak_memory_within_6mib_of_plain(self):
        plain = _peak(nested=False)
        nested = _peak(nested=True)
        self.assertLessEqual(
            nested - plain,
            MAX_EXTRA_PEAK_BYTES,
            f"nested peak adds {nested - plain} bytes over plain peak {plain}",
        )
