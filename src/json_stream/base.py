import copy
from collections import OrderedDict, deque
from itertools import chain
from operator import index as _index
from typing import Optional, Iterator, Any, Mapping, Sequence

from json_stream.tokenizer import TokenType

# module-level aliases avoid attribute lookups in the hot paths below
OPERATOR = TokenType.OPERATOR
STRING = TokenType.STRING
COLON = (OPERATOR, ":")

# Keeping a small window after a tail query makes a few subsequent reads from
# the same end cheap without retaining the whole stream. The actual window is
# always at least as large as the slice requested.
_MIN_TAIL_WINDOW = 64


def _slice_step(s: slice) -> int:
    step = 1 if s.step is None else _index(s.step)
    if step == 0:
        raise ValueError("slice step cannot be zero")
    return step


def _slice_bound(value):
    return None if value is None else _index(value)


def _tail_window_size(s: slice, step: int):
    start = s.start
    stop = s.stop
    if start is None or start >= 0:
        return None
    if step > 0:
        size = -start
        if stop is not None and stop < 0:
            size = max(size, -stop)
        return size
    if step < 0 and stop is not None and stop < 0:
        size = -start
        size = max(size, -stop)
        return size
    return None


class TransientAccessException(Exception):
    pass


class StreamingJSONBase:
    INCOMPLETE_ERROR = "Unexpected end of file"

    @classmethod
    def factory(cls, token, token_stream, persistent):
        try:
            klass = _FACTORY[bool(persistent), token]
        except KeyError:  # pragma: no cover
            raise ValueError(f"Unknown operator {token}") from None
        return klass(token_stream)

    _persistent_children: bool

    def __init__(self, token_stream):
        self.streaming = True
        self._stream = token_stream
        self._child: Optional[StreamingJSONBase] = None
        # before the first item a comma is invalid; after it, items must be comma-separated
        self._first = True

    @property
    def tokenizer(self):
        return self._stream

    def _iter_items(self):
        load = self._load_item
        while True:
            if not self.streaming:
                return
            # finish reading the previous child (inlined read_all(): this runs once per item)
            child = self._child
            if child is not None:
                deque(child._iter_items(), maxlen=0)
                self._child = None
            try:
                item = load()
            except StopIteration:
                if self.streaming:
                    raise ValueError(self.INCOMPLETE_ERROR)
                return
            yield item

    def read_all(self):
        deque(self._iter_items(), maxlen=0)

    def _load_item(self):
        raise NotImplementedError()  # pragma: no cover

    def _find_item(self, k):
        raise NotImplementedError()  # pragma: no cover

    def _get__iter__(self):
        raise NotImplementedError()  # pragma: no cover

    def __getitem__(self, k) -> Any:
        raise NotImplementedError()  # pragma: no cover

    def __iter__(self) -> Iterator[str]:
        raise NotImplementedError()  # pragma: no cover

    def __copy__(self):
        raise copy.Error("Copying json_stream objects leads to a bad time")

    def __deepcopy__(self, memo):
        raise copy.Error("Copying json_stream objects leads to a bad time")


class PersistentStreamingJSONBase(StreamingJSONBase):
    def __init__(self, token_stream):
        super().__init__(token_stream)
        self._data = self._init_persistent_data()
        self._persistent_children = True

    def _init_persistent_data(self):
        raise NotImplementedError()  # pragma: no cover

    def transient(self):
        self._persistent_children = False
        return self

    def __iter__(self):
        return chain(self._data, self._get__iter__())

    def __len__(self) -> int:
        self.read_all()
        return len(self._data)

    def __repr__(self):  # pragma: no cover
        return f"<{type(self).__name__}: {repr(self._data)}, {'STREAMING' if self.streaming else 'DONE'}>"


class TransientStreamingJSONBase(StreamingJSONBase):
    def __init__(self, token_stream):
        super().__init__(token_stream)
        self._started = False
        self._persistent_children = False

    def _iter_items(self):
        self._started = True
        return super()._iter_items()

    def __getitem__(self, k) -> Any:
        return self._find_item(k)

    def __iter__(self):
        self._check_started()
        return self._get__iter__()

    def persistent(self):
        self._check_started()
        self._persistent_children = True
        return self

    def _check_started(self):
        if self._started:
            raise TransientAccessException("Cannot restart iteration of transient JSON stream")

    def __repr__(self):  # pragma: no cover
        return f"<{type(self).__name__}: TRANSIENT, {'STREAMING' if self.streaming else 'DONE'}>"


class StreamingJSONList(StreamingJSONBase):
    INCOMPLETE_ERROR = "Unterminated list at end of file"

    def _load_item(self):
        stream = self._stream
        token_type, v = next(stream)
        if self._first:
            if token_type == OPERATOR:
                if v == ']':
                    self.streaming = False
                    raise StopIteration()
                if v not in '{[':
                    raise ValueError(f"Expecting value or ], got {v}")
            self._first = False
        else:
            if token_type != OPERATOR or v not in ',]':
                raise ValueError(f"Expecting comma or ], got {v!r}")
            if v == ']':
                self.streaming = False
                raise StopIteration()
            token_type, v = next(stream)
            if token_type == OPERATOR and v not in '{[':
                raise ValueError(f"Expecting value after comma, got {v}")
        if token_type == OPERATOR:
            self._child = v = _FACTORY[self._persistent_children, v](stream)
        return v

    def _get__iter__(self):
        return self._iter_items()

    def tail(self, count: int):
        """Return the last ``count`` items as a list."""
        count = _index(count)
        if count < 0:
            raise ValueError("count must be non-negative")
        if count == 0:
            return []
        return self[-count:]


@Sequence.register
class PersistentStreamingJSONList(PersistentStreamingJSONBase, StreamingJSONList):
    def __init__(self, token_stream):
        super().__init__(token_stream)
        self._cache_loaded_items = True
        self._known_length = None
        self._tail_offset = 0
        self._tail_data = deque()

    def _init_persistent_data(self):
        return []

    def _load_item(self):
        item = super()._load_item()
        if self._cache_loaded_items:
            self._data.append(item)
        return item

    def __len__(self):
        if self._known_length is not None:
            return self._known_length
        self.read_all()
        return len(self._data)

    def _find_item(self, i):
        length = len(self._data)
        for v in iter(self._iter_items()):
            length += 1
            if length > i:
                return v
        raise IndexError(f"Index {i} out of range")

    def __getitem__(self, k) -> Any:
        if isinstance(k, slice):
            return self._get_slice(k)
        try:
            i = _index(k)
        except TypeError:
            raise TypeError(f"list indices must be integers or slices, not {type(k).__name__}") from None
        if self._known_length is not None:
            i = i + self._known_length if i < 0 else i
            if i < 0 or i >= self._known_length:
                raise IndexError(f"Index {i} out of range")
            return self._get_available(i)
        if i < 0:
            result = self._get_slice(slice(i, None if i == -1 else i + 1))
            if not result:
                raise IndexError(f"Index {i} out of range")
            return result[0]
        try:
            return self._data[i]
        except IndexError:
            pass
        return self._find_item(i)

    def _get_slice(self, s: slice):
        step = _slice_step(s)
        start = _slice_bound(s.start)
        stop = _slice_bound(s.stop)

        if self._known_length is not None:
            return self._get_available_slice(s, self._known_length)

        # The common prefix case can stop reading as soon as the requested
        # elements are complete. In particular, a[:3] must not wait for EOF.
        if step > 0 and (start is None or start >= 0) and (stop is None or stop >= 0):
            first = 0 if start is None else start
            if stop is not None and stop <= first:
                return []
            if stop is None:
                self.read_all()
            else:
                items = self._iter_items()
                while len(self._data) < stop:
                    try:
                        next(items)
                    except StopIteration:
                        break
            return self._data[s]

        window_size = _tail_window_size(s, step)
        if window_size is not None:
            window_size = max(window_size, _MIN_TAIL_WINDOW)
            prefix_length = len(self._data)
            window, count = self._consume_uncached_tail(window_size)
            if len(window) == count:
                self._data.extend(window)
                return self._data[s]
            length = prefix_length + count
            self._known_length = length
            self._tail_offset = length - len(window)
            self._tail_data = window
            return self._get_available_slice(s, length)

        window, _ = self._consume_uncached_tail(None)
        self._data.extend(window)
        return self._data[s]

    def _consume_uncached_tail(self, size):
        window = deque(maxlen=size)
        count = 0
        self._cache_loaded_items = False
        try:
            items = self._iter_items()
            while True:
                try:
                    window.append(next(items))
                    count += 1
                except StopIteration:
                    break
        finally:
            self._cache_loaded_items = True
        return window, count

    def _get_available(self, i: int):
        if i < len(self._data):
            return self._data[i]
        if i >= self._tail_offset:
            return self._tail_data[i - self._tail_offset]
        raise TransientAccessException(
            f"Index {i} was not retained because only a tail query was requested",
        )

    def _get_available_slice(self, s: slice, length: int):
        result = []
        for i in range(*s.indices(length)):
            result.append(self._get_available(i))
        return result


@Sequence.register
class TransientStreamingJSONList(TransientStreamingJSONBase, StreamingJSONList):
    def __init__(self, token_stream):
        super().__init__(token_stream)
        self._index = -1

    def _load_item(self):
        item = super()._load_item()
        self._index += 1
        return item

    def __getitem__(self, k) -> Any:
        if isinstance(k, slice):
            return self._get_slice(k)
        try:
            i = _index(k)
        except TypeError:
            raise TypeError(f"list indices must be integers or slices, not {type(k).__name__}") from None
        if i < 0:
            result = self._get_slice(slice(i, None if i == -1 else i + 1))
            if not result:
                raise IndexError(f"Index {i} out of range")
            return result[0]
        return self._find_item(i)

    def _find_item(self, i):
        first_unread = self._index + 1
        if i < first_unread:
            raise TransientAccessException(f"Index {i} already passed in this stream")
        items = self._iter_items()
        while True:
            try:
                v = next(items)
            except StopIteration:
                raise IndexError(f"Index {i} out of range") from None
            if self._index == i:
                return v

    def _get_slice(self, s: slice):
        step = _slice_step(s)
        start = _slice_bound(s.start)
        stop = _slice_bound(s.stop)

        if step > 0 and (start is None or start >= 0) and (stop is None or stop >= 0):
            first = 0 if start is None else start
            if stop is not None and stop <= first:
                return []
            return self._stream_slice(first, stop, step)

        # A tail query only needs a bounded window from the end. This keeps
        # the working set independent of the number of parsed items. Items
        # that were already yielded by an earlier query are no longer kept.
        window_size = _tail_window_size(s, step)
        if window_size is not None:
            values = list(self._consume_tail(window_size))
            length = self._index + 1
            offset = length - len(values)
            result = []
            for i in range(*s.indices(length)):
                j = i - offset
                if j < 0:
                    raise TransientAccessException(
                        f"Index {i} was passed before this transient JSON stream query",
                    )
                result.append(values[j])
            return result

        if self._started or self._index >= 0:
            raise TransientAccessException(
                "A negative or tail slice cannot be served after this transient JSON stream has been read",
            )
        values = list(self._iter_items())
        return values[s]

    def _stream_slice(self, start: int, stop: Optional[int], step: int):
        first_unread = self._index + 1
        if start < first_unread:
            raise TransientAccessException(f"Index {start} already passed in this stream")
        items = self._iter_items()
        result = []
        while stop is None or self._index + 1 < stop:
            try:
                v = next(items)
            except StopIteration:
                break
            i = self._index
            if i >= start and (i - start) % step == 0:
                result.append(v)
        return result

    def _consume_tail(self, size: int):
        window = deque(maxlen=size)
        items = self._iter_items()
        while True:
            try:
                window.append(next(items))
            except StopIteration:
                break
        return window


class StreamingJSONObject(StreamingJSONBase):
    INCOMPLETE_ERROR = "Unterminated object at end of file"

    def _load_item(self):
        stream = self._stream
        token_type, k = next(stream)
        if self._first:
            if token_type == OPERATOR and k == '}':
                self.streaming = False
                raise StopIteration()
            if token_type != STRING:
                raise ValueError(f"Expecting string key or }}, got {k!r}")
            self._first = False
        else:
            if token_type != OPERATOR or k not in ',}':
                raise ValueError(f"Expecting comma or }}, got {k!r}")
            if k == '}':
                self.streaming = False
                raise StopIteration()
            token_type, k = next(stream)
            if token_type != STRING:
                raise ValueError(f"Expecting string key after comma, got {k!r}")

        if next(stream) != COLON:
            raise ValueError("Expecting :")  # pragma: no cover

        token_type, v = next(stream)
        if token_type == OPERATOR:
            try:
                klass = _FACTORY[self._persistent_children, v]
            except KeyError:
                raise ValueError(f"Unknown operator {v}") from None
            self._child = v = klass(stream)
        return k, v

    def _get__iter__(self):
        return (k for k, v in self._iter_items())

    def _find_item(self, k):
        for next_k, v in iter(self._iter_items()):
            if next_k == k:
                return v
        raise KeyError(k)

    def items(self):
        raise NotImplementedError()  # pragma: no cover

    def keys(self):
        raise NotImplementedError()  # pragma: no cover

    def values(self):
        raise NotImplementedError()  # pragma: no cover

    def get(self, k, default=None) -> Any:
        try:
            return self[k]
        except KeyError:
            return default


@Mapping.register
class PersistentStreamingJSONObject(PersistentStreamingJSONBase, StreamingJSONObject):
    def _init_persistent_data(self):
        return OrderedDict()

    def _load_item(self):
        k, v = super()._load_item()
        self._data[k] = v
        return k, v

    def items(self):
        return chain(self._data.items(), self._iter_items())

    def keys(self):
        return chain(self._data.keys(), (k for k, v in self._iter_items()))

    def values(self):
        return chain(self._data.values(), (v for k, v in self._iter_items()))

    def __getitem__(self, k) -> Any:
        try:
            return self._data[k]
        except KeyError:
            pass
        return self._find_item(k)


@Mapping.register
class TransientStreamingJSONObject(TransientStreamingJSONBase, StreamingJSONObject):
    def _find_item(self, k):
        was_started = self._started
        try:
            return super()._find_item(k)
        except KeyError:
            if was_started:
                raise TransientAccessException(
                    f"{k} not found in transient JSON stream or already passed in this stream",
                )
            raise

    def items(self):
        self._check_started()
        return self._iter_items()

    def keys(self):
        self._check_started()
        return (k for k, v in self._iter_items())

    def values(self):
        self._check_started()
        return (v for k, v in self._iter_items())


_FACTORY = {
    (True, '{'): PersistentStreamingJSONObject,
    (True, '['): PersistentStreamingJSONList,
    (False, '{'): TransientStreamingJSONObject,
    (False, '['): TransientStreamingJSONList,
}
