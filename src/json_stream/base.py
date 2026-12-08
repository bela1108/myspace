import copy
from collections import OrderedDict, deque
from itertools import chain
from typing import Optional, Iterator, Any, Mapping, Sequence

from json_stream.cursor import (
    CheckpointError,
    CursorScopeError,
    ReplayableTokenStream,
    RestoredTokenStream,
)
from json_stream.tokenizer import TokenType

# module-level aliases avoid attribute lookups in the hot paths below
OPERATOR = TokenType.OPERATOR
STRING = TokenType.STRING
COLON = (OPERATOR, ":")


class TransientAccessException(Exception):
    pass


REPLAYABLE_STREAMS = (ReplayableTokenStream, RestoredTokenStream)


class StreamingJSONBase:
    INCOMPLETE_ERROR = "Unexpected end of file"

    @classmethod
    def factory(cls, token, token_stream, persistent):
        try:
            klass = _FACTORY[bool(persistent), token]
        except KeyError:  # pragma: no cover
            raise ValueError(f"Unknown operator {token}") from None
        node = klass(token_stream)
        if isinstance(token_stream, REPLAYABLE_STREAMS):
            node._start_position = token_stream.pin_position()
        return node

    _persistent_children: bool

    def __init__(self, token_stream):
        self.streaming = True
        self._stream = token_stream
        self._child: Optional[StreamingJSONBase] = None
        # before the first item a comma is invalid; after it, items must be comma-separated
        self._first = True
        self._parent = None
        self._path: tuple = ()
        self._active_iterator = None
        self._consumed = 0
        self._loading_confirmed = False
        self._skipping_confirmed = False
        self._released = False
        self._resumable = False
        self._start_position = None
        self._end_position = None

    @property
    def tokenizer(self):
        return self._stream

    @property
    def path(self):
        return self._path

    @property
    def confirmed(self):
        return self._consumed

    @property
    def cursor(self):
        from json_stream.cursor import Cursor

        next_index = self._consumed if isinstance(self, StreamingJSONList) else None
        return Cursor(
            tuple(self._path), tuple(self._scope()), self._consumed, next_index, self.streaming
        )

    def _scope(self):
        return self._path

    def _attach_child(self, child, key):
        child._parent = self
        child._path = self._path + (key,)
        self._child = child
        return child

    def checkpoint(self):
        if not isinstance(self._stream, REPLAYABLE_STREAMS):
            raise CheckpointError("Checkpoints require load(..., checkpoints=True)")
        child = self._child
        if child is not None and child.streaming:
            raise CursorScopeError("Cannot checkpoint a parent while its child cursor is active")
        if self._start_position is None:
            raise CheckpointError("Cannot checkpoint an unpinned JSON container")
        return self._stream.checkpoint(
            self._start_position, self._consumed, self._scope(), self._path
        )

    def restore_checkpoint(self, checkpoint, persistent=None):
        if checkpoint.scope != tuple(self._scope()):
            raise CursorScopeError("Checkpoint is outside this cursor's scope")
        if persistent is None:
            persistent = self._persistent_children
        restored = checkpoint.restore(persistent=persistent)
        restored._path = checkpoint.path
        restored._skip_confirmed(checkpoint.confirmed)
        return restored

    def _skip_confirmed(self, count):
        self._loading_confirmed = True
        self._skipping_confirmed = True
        try:
            for _ in range(count):
                item = self._load_item()
                if isinstance(item, StreamingJSONBase):
                    item.read_all()
                elif isinstance(item, tuple) and isinstance(item[1], StreamingJSONBase):
                    item[1].read_all()
        finally:
            self._loading_confirmed = False
            self._skipping_confirmed = False
        self._consumed = count

    def _iter_items(self):
        load = self._load_item
        previous_iterator = self._active_iterator
        self._active_iterator = object()
        try:
            while True:
                if not self.streaming:
                    return
                try:
                    item = load()
                except StopIteration:
                    if self.streaming:
                        raise ValueError(self.INCOMPLETE_ERROR)
                    return
                self._item_loaded()
                yield item
        finally:
            self._active_iterator = previous_iterator

    def _item_loaded(self):
        if not self._loading_confirmed and not self._skipping_confirmed:
            self._consumed += 1

    def read_all(self):
        deque(self._iter_items(), maxlen=0)

    def release(self):
        if isinstance(self._stream, REPLAYABLE_STREAMS):
            if self._end_position is None:
                self.read_all()
            stream = self._stream
            if hasattr(stream, "manager"):
                stream.manager.resume_after(self._end_position)
            else:
                stream.resume_after(self._end_position)
            if self._parent is not None:
                self._parent._child = None
                self._parent.streaming = True
                self._parent._resumable = True
                self._parent._started = False
                self._parent._first = False
        self._released = True
        self.streaming = False
        return self

    def _guard_active_child(self):
        child = self._child
        if child is not None and not isinstance(self._stream, REPLAYABLE_STREAMS):
            if child.streaming:
                child.read_all()
            self._child = None
            return
        if child is not None and child.streaming and child._active_iterator is not None:
            raise CursorScopeError("Cannot advance a parent cursor while a child cursor is active")
        if (
            child is not None
            and child.streaming
            and not child._released
            and isinstance(self._stream, REPLAYABLE_STREAMS)
        ):
            raise CursorScopeError(
                "Close or exhaust the child cursor before reading an adjacent parent record"
            )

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
        if self._started and not self._resumable:
            raise TransientAccessException("Cannot restart iteration of transient JSON stream")

    def __repr__(self):  # pragma: no cover
        return f"<{type(self).__name__}: TRANSIENT, {'STREAMING' if self.streaming else 'DONE'}>"


class StreamingJSONList(StreamingJSONBase):
    INCOMPLETE_ERROR = "Unterminated list at end of file"

    def _load_item(self):
        self._guard_active_child()
        stream = self._stream
        token_type, v = next(stream)
        if self._first:
            if token_type == OPERATOR:
                if v == ']':
                    self.streaming = False
                    if isinstance(stream, REPLAYABLE_STREAMS):
                        self._end_position = stream.current_position()
                    raise StopIteration()
                if v not in '{[':
                    raise ValueError(f"Expecting value or ], got {v}")
            self._first = False
        else:
            if token_type != OPERATOR or v not in ',]':
                raise ValueError(f"Expecting comma or ], got {v!r}")
            if v == ']':
                self.streaming = False
                if isinstance(stream, REPLAYABLE_STREAMS):
                    self._end_position = stream.current_position()
                raise StopIteration()
            token_type, v = next(stream)
            if token_type == OPERATOR and v not in '{[':
                raise ValueError(f"Expecting value after comma, got {v}")
        if token_type == OPERATOR:
            v = self.factory(v, stream, self._persistent_children)
            if isinstance(stream, REPLAYABLE_STREAMS):
                v = self._attach_child(v, self._consumed)
            self._child = v
        return v

    def _get__iter__(self):
        return self._iter_items()


@Sequence.register
class PersistentStreamingJSONList(PersistentStreamingJSONBase, StreamingJSONList):
    def _init_persistent_data(self):
        return []

    def _load_item(self):
        item = super()._load_item()
        self._data.append(item)
        return item

    def _find_item(self, i):
        length = len(self._data)
        for v in iter(self._iter_items()):
            length += 1
            if length > i:
                return v
        raise IndexError(f"Index {i} out of range")

    def __getitem__(self, k) -> Any:
        try:
            return self._data[k]
        except IndexError:
            pass
        return self._find_item(k)


@Sequence.register
class TransientStreamingJSONList(TransientStreamingJSONBase, StreamingJSONList):
    def __init__(self, token_stream):
        super().__init__(token_stream)
        self._index = -1

    def _load_item(self):
        item = super()._load_item()
        self._index += 1
        return item

    def _find_item(self, i):
        if self._index > i:
            raise TransientAccessException(f"Index {i} already passed in this stream")
        for v in iter(self._iter_items()):
            if self._index == i:
                return v
        raise IndexError(f"Index {i} out of range")


class StreamingJSONObject(StreamingJSONBase):
    INCOMPLETE_ERROR = "Unterminated object at end of file"

    def _load_item(self):
        self._guard_active_child()
        stream = self._stream
        token_type, k = next(stream)
        if self._first:
            if token_type == OPERATOR and k == '}':
                self.streaming = False
                if isinstance(stream, REPLAYABLE_STREAMS):
                    self._end_position = stream.current_position()
                raise StopIteration()
            if token_type != STRING:
                raise ValueError(f"Expecting string key or }}, got {k!r}")
            self._first = False
        else:
            if token_type != OPERATOR or k not in ',}':
                raise ValueError(f"Expecting comma or }}, got {k!r}")
            if k == '}':
                self.streaming = False
                if isinstance(stream, REPLAYABLE_STREAMS):
                    self._end_position = stream.current_position()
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
            v = self.factory(v, stream, self._persistent_children)
            if isinstance(stream, REPLAYABLE_STREAMS):
                v = self._attach_child(v, k)
            self._child = v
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
