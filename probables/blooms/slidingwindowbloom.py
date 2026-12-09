"""Sliding Window BloomFilter, python implementation

A time based sliding window Bloom Filter. A fixed number of time segments is
kept in a ring buffer. As the window advances, the segment leaving the window
is cleared in place and reused, so membership decisions only ever rest on the
complete set of observations whose time range is still valid.

License: MIT
Author: Tyler Barrus (barrust@gmail.com)
URL: https://github.com/barrust/pyprobables
"""

from enum import IntEnum

from probables.blooms.bloom import BloomFilter
from probables.exceptions import InitializationError
from probables.hashes import HashFuncT, HashResultsT, KeyT, default_fnv_1a


class SegmentStatus(IntEnum):
    """Lifecycle state of a fixed time segment (slot) in the window.

    Attributes:
        UNUSED: The slot has never held a segment since construction.
        OPEN: The segment is the active one and still accepts observations.
        CONFIRMED: The segment closed with at least one observation and its
            complete evidence remains inside the valid time range.
        UNCONFIRMED: The segment closed without any observation, so it has an
            explicit, queryable state instead of looking like lost evidence.
    """

    UNUSED = 0
    OPEN = 1
    CONFIRMED = 2
    UNCONFIRMED = 3


class SlidingWindowBloomFilter:
    """Fixed segment, time based sliding window Bloom Filter.

    The window is a ring buffer of a fixed number of equally sized time
    segments. Segments roll off solely because their time range expires; how
    full a segment is never triggers a rotation. Confirmed members therefore
    remain identifiable until the segment carrying them leaves the window and
    are never treated as current evidence once the cutoff has passed.

    Args:
        est_elements (int): The total number of elements estimated to be in
            the whole window. The estimate is divided evenly across the fixed
            number of segments when sizing each underlying Bloom Filter.
        false_positive_rate (float): The desired false positive rate per
            segment.
        max_segments (int): The fixed number of time segments held by the
            window; defaults to 16.
        segment_duration (int): The width of one time segment in the units of
            the timestamps passed to :meth:`add` and :meth:`check`; must be a
            positive integer.
        hash_function (function): Hashing strategy function to use
            ``hf(key, number)``.
    """

    __slots__ = (
        "_segments",
        "_statuses",
        "_counts",
        "_max_segments",
        "_duration",
        "_est_elements",
        "_fpr",
        "_hash_func",
        "_segment_id",
        "_added_elements",
    )

    def __init__(
        self,
        est_elements: int,
        false_positive_rate: float,
        max_segments: int = 16,
        segment_duration: int = 1,
        hash_function: HashFuncT | None = None,
    ) -> None:
        """initialize"""
        if not isinstance(est_elements, int) or est_elements <= 0:
            raise InitializationError("est_elements must be a positive integer")
        if not isinstance(max_segments, int) or max_segments <= 0:
            raise InitializationError("max_segments must be a positive integer")
        if not isinstance(segment_duration, int) or segment_duration <= 0:
            raise InitializationError("segment_duration must be a positive integer")

        self._max_segments = max_segments
        self._duration = segment_duration
        self._est_elements = est_elements
        self._fpr = false_positive_rate
        self._hash_func = hash_function if hash_function is not None else default_fnv_1a

        # size each segment for its share of the total estimate, with a floor
        # of one so a segment is always a usable Bloom Filter
        per_segment = max(1, est_elements // max_segments)
        self._segments = [
            BloomFilter(
                est_elements=per_segment,
                false_positive_rate=false_positive_rate,
                hash_function=self._hash_func,
            )
            for _ in range(max_segments)
        ]
        # every slot is allocated up front and cleared in place on rotation so
        # the retained memory never exceeds the structural capacity budget
        self._statuses = [SegmentStatus.UNUSED] * max_segments
        self._counts = [0] * max_segments
        self._segment_id = 0
        self._added_elements = 0
        self._statuses[0] = SegmentStatus.OPEN

    def __contains__(self, key: KeyT) -> bool:
        """setup the `in` functionality against the current valid window"""
        return self.check(key)

    @property
    def max_segments(self) -> int:
        """int: The fixed number of time segments in the window"""
        return self._max_segments

    @property
    def segment_duration(self) -> int:
        """int: The width of one time segment in timestamp units"""
        return self._duration

    @property
    def estimated_elements(self) -> int:
        """int: The estimated number of elements across the whole window"""
        return self._est_elements

    @property
    def false_positive_rate(self) -> float:
        """float: The desired false positive rate of each segment"""
        return self._fpr

    @property
    def hash_function(self) -> HashFuncT:
        """function: The hashing strategy in use"""
        return self._hash_func

    @property
    def elements_added(self) -> int:
        """int: The number of observations accepted into the current window"""
        return self._added_elements

    @property
    def current_segment_id(self) -> int:
        """int: The zero based id of the open, most recent segment"""
        return self._segment_id

    @property
    def oldest_segment_id(self) -> int:
        """int: The id of the oldest segment still inside the valid window"""
        return max(0, self._segment_id - self._max_segments + 1)

    def _segment_for_timestamp(self, timestamp: int) -> int:
        """return the segment id that contains the timestamp"""
        if not isinstance(timestamp, int) or timestamp < 0:
            raise InitializationError("timestamp must be a non-negative integer")
        return timestamp // self._duration

    def _slot_index(self, segment_id: int) -> int:
        """map a segment id to its ring buffer slot"""
        return segment_id % self._max_segments

    def _advance_to(self, segment_id: int) -> None:
        """close segments as needed until `segment_id` is the open segment"""
        while segment_id > self._segment_id:
            current_slot = self._slot_index(self._segment_id)
            self._statuses[current_slot] = (
                SegmentStatus.CONFIRMED if self._counts[current_slot] > 0 else SegmentStatus.UNCONFIRMED
            )
            self._segment_id += 1
            # the reused slot leaves the window; drop its expired evidence
            new_slot = self._slot_index(self._segment_id)
            self._segments[new_slot].clear()
            self._counts[new_slot] = 0
            self._statuses[new_slot] = SegmentStatus.OPEN

    def segment_status(self, segment_id: int) -> SegmentStatus:
        """Return the explicit lifecycle state of a segment.

        Args:
            segment_id (int): The zero based segment id to inspect.
        Returns:
            SegmentStatus: The segment state, or ``UNUSED`` when the id is a
            future segment or one that has already left the valid window.
        """
        if segment_id < self.oldest_segment_id or segment_id > self._segment_id:
            return SegmentStatus.UNUSED
        slot = self._slot_index(segment_id)
        return self._statuses[slot]

    def segment_elements(self, segment_id: int) -> int:
        """Return the number of observations stored in a segment.

        Args:
            segment_id (int): The zero based segment id to inspect.
        Returns:
            int: The observations recorded in the segment, or zero when the id
            is outside the current valid window.
        """
        if segment_id < self.oldest_segment_id or segment_id > self._segment_id:
            return 0
        return self._counts[self._slot_index(segment_id)]

    def add(self, key: KeyT, timestamp: int | None = None, force: bool = False) -> None:
        """Add an observation to the segment containing the timestamp.

        Args:
            key (str|bytes): The observed element.
            timestamp (int): Observation time in timestamp units. When ``None``
                the observation is placed in the currently open segment.
            force (bool): ``True`` inserts even when the element is likely
                already present; ``False`` skips the redundant insert while the
                observation is still counted.
        """
        if timestamp is None:
            target_id = self._segment_id
        else:
            target_id = self._segment_for_timestamp(timestamp)
            if target_id < self.oldest_segment_id:
                # the cutoff has passed: expired evidence is never re-admitted
                return
            self._advance_to(target_id)

        slot = self._slot_index(target_id)
        hashes = self._segments[slot].hashes(key)
        self.add_alt(hashes, timestamp, force)

    def add_alt(self, hashes: HashResultsT, timestamp: int | None = None, force: bool = False) -> None:
        """Add the element represented by precomputed hashes.

        Args:
            hashes (list[int]): The hash representation of the observed element.
            timestamp (int): Observation time in timestamp units. When ``None``
                the observation is placed in the currently open segment.
            force (bool): ``True`` inserts even when the element is likely
                already present; ``False`` skips the redundant insert while the
                observation is still counted.
        """
        if timestamp is None:
            target_id = self._segment_id
        else:
            target_id = self._segment_for_timestamp(timestamp)
            if target_id < self.oldest_segment_id:
                return
            self._advance_to(target_id)

        slot = self._slot_index(target_id)
        self._added_elements += 1
        self._counts[slot] += 1
        if self._statuses[slot] == SegmentStatus.UNCONFIRMED:
            self._statuses[slot] = SegmentStatus.CONFIRMED
        if force or not self.check_alt(hashes):
            self._segments[slot].add_alt(hashes)

    def check(self, key: KeyT, timestamp: int | None = None) -> bool:
        """Check whether the key is supported by currently valid evidence.

        Args:
            key (str|bytes): The element to check.
            timestamp (int): When provided, only the segment containing that
            timestamp is consulted. Timestamps outside the valid window always
            return ``False``. When ``None`` every segment still in the window
            is consulted.
        Returns:
            bool: ``True`` if the element is likely present in valid evidence;
            ``False`` if it is definitely not present or the time has expired.
        """
        hashes = self._segments[0].hashes(key)
        return self.check_alt(hashes, timestamp)

    def check_alt(self, hashes: HashResultsT, timestamp: int | None = None) -> bool:
        """Check whether precomputed hashes are supported by valid evidence.

        Args:
            hashes (list[int]): The hash representation to check.
            timestamp (int): When provided, only the segment containing that
            timestamp is consulted. Timestamps outside the valid window always
            return ``False``. When ``None`` every segment still in the window
            is consulted.
        Returns:
            bool: ``True`` if the hashes are likely present in valid evidence.
        """
        if timestamp is not None:
            target_id = self._segment_for_timestamp(timestamp)
            if target_id < self.oldest_segment_id or target_id > self._segment_id:
                return False
            slot = self._slot_index(target_id)
            return self._segments[slot].check_alt(hashes)

        # the healthy path scans only the live ring, never historical windows
        return any(segment.check_alt(hashes) for segment in self._segments)
