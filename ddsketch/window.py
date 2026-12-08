"""Sliding-window quantile sketches built from mergeable DDSketches."""
import typing

from .ddsketch import BaseDDSketch
from .ddsketch import DEFAULT_REL_ACC
from .mapping import LogarithmicMapping
from .store import CollapsingLowestDenseStore


if typing.TYPE_CHECKING:
    from typing import Any
    from typing import Dict
    from typing import Hashable
    from typing import Iterable
    from typing import List
    from typing import Optional
    from typing import Tuple


DEFAULT_WINDOW_SIZE = 15
DEFAULT_WINDOW_BIN_LIMIT = 256
DEFAULT_WINDOW_CHUNK_SIZE = 16


class _BoundedCollapsingLowestStore(CollapsingLowestDenseStore):
    """A collapsing store that retains its bounded configuration when copied."""

    def copy(self, store):  # type: ignore[override]
        # type: (CollapsingLowestDenseStore) -> None
        bin_limit = self.bin_limit
        chunk_size = self.chunk_size
        self.__init__(bin_limit, chunk_size)  # type: ignore[call-arg]

        if store.count == 0:
            return

        for key in range(store.min_key, store.max_key + 1):
            weight = store.bins[key - store.offset]
            if weight != 0.0:
                self.add(key, weight)


class _WindowSketch(BaseDDSketch):
    """Bounded DDSketch used by each retained shard summary."""

    def __init__(self, mapping, bin_limit, chunk_size):
        # type: (LogarithmicMapping, int, int) -> None
        super(_WindowSketch, self).__init__(
            mapping=mapping,
            store=_BoundedCollapsingLowestStore(bin_limit, chunk_size),
            negative_store=_BoundedCollapsingLowestStore(bin_limit, chunk_size),
            zero_count=0.0,
        )


class SlidingWindowDDSketch(object):
    """Keep DDSketch summaries for the most recent integer time intervals.

    A window contains ``window_size`` half-open intervals: the interval at
    ``current_interval`` and the preceding ``window_size - 1`` intervals.
    Shards are identified by ``(interval, shard_id)``. Replacing a shard only
    removes that shard's summary; expiring an interval only removes that
    interval's summaries.

    Raw observations are never retained by this object. Ingestion updates
    sketches, interval advancement removes dictionary entries, and queries merge
    the summaries still present in the window.
    """

    def __init__(
        self,
        window_size=DEFAULT_WINDOW_SIZE,
        relative_accuracy=None,
        bin_limit=DEFAULT_WINDOW_BIN_LIMIT,
        chunk_size=DEFAULT_WINDOW_CHUNK_SIZE,
        current_interval=0,
    ):
        # type: (int, Optional[float], int, int, int) -> None
        if not isinstance(window_size, int) or window_size <= 0:
            raise ValueError("window_size must be a positive integer, got %r" % window_size)
        if not isinstance(bin_limit, int) or bin_limit <= 0:
            raise ValueError("bin_limit must be a positive integer, got %r" % bin_limit)
        if not isinstance(chunk_size, int) or chunk_size <= 0:
            raise ValueError("chunk_size must be a positive integer, got %r" % chunk_size)
        if not isinstance(current_interval, int):
            raise TypeError("current_interval must be an integer, got %r" % current_interval)

        if relative_accuracy is None:
            relative_accuracy = DEFAULT_REL_ACC

        self._window_size = window_size
        self._bin_limit = bin_limit
        self._chunk_size = chunk_size
        self._mapping = LogarithmicMapping(relative_accuracy)
        self._current_interval = current_interval
        self._count = 0
        self._buckets = {}  # type: Dict[int, Dict[Any, _WindowSketch]]

    @property
    def window_size(self):
        # type: () -> int
        return self._window_size

    @property
    def current_interval(self):
        # type: () -> int
        return self._current_interval

    @property
    def lowest_valid_interval(self):
        # type: () -> int
        return self._current_interval - self._window_size + 1

    @property
    def count(self):
        # type: () -> float
        return self._count

    @property
    def num_values(self):
        # type: () -> float
        return self._count

    def new_sketch(self):
        # type: () -> _WindowSketch
        """Return an empty sketch compatible with this window."""
        return self._new_sketch()

    def advance_to(self, interval):
        # type: (int) -> None
        """Move the window forward and remove intervals outside the window."""
        if not isinstance(interval, int):
            raise TypeError("interval must be an integer, got %r" % interval)
        if interval < self._current_interval:
            raise ValueError(
                "cannot move current interval backwards from %r to %r"
                % (self._current_interval, interval)
            )

        self._current_interval = interval
        cutoff = self.lowest_valid_interval
        while self._buckets:
            oldest_interval = next(iter(self._buckets))
            if oldest_interval >= cutoff:
                break
            expired_bucket = self._buckets.pop(oldest_interval)
            self._count -= sum(sketch.count for sketch in expired_bucket.values())

    def roll_to(self, interval):
        # type: (int) -> None
        """Alias for :meth:`advance_to`."""
        self.advance_to(interval)

    def add(self, interval, shard_id, value, weight=1.0):
        # type: (int, Hashable, float, float) -> bool
        """Add one observation to a shard summary if its interval is valid."""
        bucket = self._bucket_for(interval)
        if bucket is None:
            return False

        sketch = bucket.get(shard_id)
        if sketch is None:
            sketch = self._new_sketch()
            bucket[shard_id] = sketch
        sketch.add(value, weight)
        self._count += weight
        return True

    def observe(self, interval, shard_id, value, weight=1.0):
        # type: (int, Hashable, float, float) -> bool
        """Alias for :meth:`add`."""
        return self.add(interval, shard_id, value, weight)

    def add_many(self, interval, shard_id, values, replace=False):
        # type: (int, Hashable, Iterable[float], bool) -> bool
        """Add values to an existing shard, or replace the shard when requested."""
        bucket = self._bucket_for(interval)
        if bucket is None:
            return False

        if replace:
            self._remove_shard(interval, shard_id, bucket)
            bucket = self._buckets.get(interval)
            if bucket is None:
                bucket = {}
                self._buckets[interval] = bucket

        sketch = bucket.get(shard_id)
        if sketch is None:
            sketch = self._new_sketch()
            bucket[shard_id] = sketch

        previous_count = sketch.count
        for value in values:
            sketch.add(value)
        self._count += sketch.count - previous_count

        if sketch.count == 0:
            self._remove_shard(interval, shard_id, bucket)
        return True

    def add_values(self, interval, shard_id, values, replace=False):
        # type: (int, Hashable, Iterable[float], bool) -> bool
        """Alias for :meth:`add_many`."""
        return self.add_many(interval, shard_id, values, replace=replace)

    def add_shard(self, interval, shard_id, sketch, replace=False):
        # type: (int, Hashable, BaseDDSketch, bool) -> bool
        """Merge a cross-process shard sketch, or replace the shard when requested."""
        if not isinstance(sketch, BaseDDSketch):
            raise TypeError("sketch must be a DDSketch, got %r" % type(sketch))
        if sketch._mapping.gamma != self._mapping.gamma:
            raise ValueError("Cannot merge sketches with different parameters")

        bucket = self._bucket_for(interval)
        if bucket is None:
            return False

        if replace:
            self._remove_shard(interval, shard_id, bucket)
            bucket = self._bucket_for(interval)
            if bucket is None:
                return False

        if sketch.count == 0:
            if not bucket:
                self._buckets.pop(interval, None)
            return True

        incoming = self._new_sketch()
        incoming.merge(sketch)
        existing = bucket.get(shard_id)
        if existing is None:
            bucket[shard_id] = incoming
        else:
            existing.merge(incoming)
        self._count += incoming.count
        return True

    def merge_shard(self, interval, shard_id, sketch):
        # type: (int, Hashable, BaseDDSketch) -> bool
        """Merge a shard summary into the identified interval."""
        return self.add_shard(interval, shard_id, sketch, replace=False)

    def replace_shard(self, interval, shard_id, sketch):
        # type: (int, Hashable, BaseDDSketch) -> bool
        """Replace the previous summary for the identified shard."""
        return self.add_shard(interval, shard_id, sketch, replace=True)

    def replace_many(self, interval, shard_id, values):
        # type: (int, Hashable, Iterable[float]) -> bool
        """Replace the previous values summary for the identified shard."""
        return self.add_many(interval, shard_id, values, replace=True)

    def add_records(self, shard_id, records, replace=False):
        # type: (Hashable, Iterable[Tuple[int, float]], bool) -> bool
        """Ingest ``(interval, value)`` records, retaining only valid intervals."""
        grouped = {}  # type: Dict[int, List[float]]
        for record in records:
            interval = record[0]
            value = record[1]
            grouped.setdefault(interval, []).append(value)

        accepted = False
        for interval in sorted(grouped):
            accepted = self.add_many(
                interval,
                shard_id,
                grouped[interval],
                replace=replace,
            ) or accepted
        return accepted

    def merged_sketch(self):
        # type: () -> _WindowSketch
        """Return a merge of all shard summaries currently in the window."""
        merged = self._new_sketch()
        for interval in sorted(self._buckets):
            bucket = self._buckets[interval]
            for shard_id in sorted(bucket, key=repr):
                merged.merge(bucket[shard_id])
        return merged

    def get_quantile_value(self, quantile):
        # type: (float) -> Optional[float]
        """Return the quantile for all observations currently in the window."""
        return self.merged_sketch().get_quantile_value(quantile)

    def quantile_exceeds(self, quantile, threshold):
        # type: (float, float) -> bool
        """Return whether a quantile is strictly above a decision threshold."""
        quantile_value = self.get_quantile_value(quantile)
        return quantile_value is not None and quantile_value > threshold

    def is_quantile_above(self, quantile, threshold):
        # type: (float, float) -> bool
        """Alias for :meth:`quantile_exceeds`."""
        return self.quantile_exceeds(quantile, threshold)

    def decide(self, quantile, threshold):
        # type: (float, float) -> bool
        """Alias for :meth:`quantile_exceeds`."""
        return self.quantile_exceeds(quantile, threshold)

    def _new_sketch(self):
        # type: () -> _WindowSketch
        return _WindowSketch(self._mapping, self._bin_limit, self._chunk_size)

    def _bucket_for(self, interval):
        # type: (int) -> Optional[Dict[Any, _WindowSketch]]
        if not isinstance(interval, int):
            raise TypeError("interval must be an integer, got %r" % interval)
        if interval < self.lowest_valid_interval:
            return None
        if interval > self._current_interval:
            raise ValueError(
                "interval %r is later than current interval %r" % (interval, self._current_interval)
            )

        bucket = self._buckets.get(interval)
        if bucket is None:
            bucket = {}
            self._buckets[interval] = bucket
        return bucket

    def _remove_shard(self, interval, shard_id, bucket):
        # type: (int, Hashable, Dict[Any, _WindowSketch]) -> None
        previous = bucket.pop(shard_id, None)
        if previous is not None:
            self._count -= previous.count
        if not bucket:
            self._buckets.pop(interval, None)


WindowedDDSketch = SlidingWindowDDSketch
RollingDDSketch = SlidingWindowDDSketch
