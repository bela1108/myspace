import tempfile
from collections import deque
from dataclasses import dataclass
from typing import Any, Optional, Tuple

from json_stream.iterators import ensure_file
from json_stream.tokenizer import Tokenizer as CheckpointTokenizer
from json_stream.tokenizer import TokenType


class CheckpointError(Exception):
    pass


class CursorScopeError(CheckpointError):
    pass


@dataclass(frozen=True)
class Checkpoint:
    start_position: int
    confirmed: int
    scope: Tuple[Any, ...]
    path: Tuple[Any, ...]
    _stream: "ReplayableTokenStream"

    def restore(self, persistent=None):
        return self._stream.restore(self, persistent)

    def replay(self, persistent=None):
        replay_checkpoint = Checkpoint(
            self.start_position,
            0,
            self.scope,
            self.path,
            self._stream,
        )
        return replay_checkpoint.restore(persistent)


class ReplayableTokenStream:
    def __init__(
        self,
        source,
        tokenizer=CheckpointTokenizer,
        max_size=1024 * 1024,
        **tokenizer_kwargs
    ):
        self.source = ensure_file(source)
        self.max_size = max_size
        self.spool = None
        self.tokenizer_factory = tokenizer
        self.tokenizer_kwargs = tokenizer_kwargs
        self.tokenizer = None
        self.eof = False
        self._delivered = deque()
        self._token_position = 0
        self._checkpoint_start = None
        self._next_position = 0

    def _ensure_spool(self, chunk):
        if self.spool is None:
            if isinstance(chunk, bytes):
                chunk = chunk.decode()
            self.spool = tempfile.SpooledTemporaryFile(mode="w+", max_size=self.max_size)
        elif isinstance(chunk, bytes):
            chunk = chunk.decode()
        return chunk

    def _new_tokenizer(self):
        return self.tokenizer_factory(SpoolView(self, 0), **self.tokenizer_kwargs)

    def _stream_position(self):
        stream = self.tokenizer.stream
        return stream.position if hasattr(stream, "position") else stream.tell()

    def seek_spool(self, position):
        self.spool.seek(position)

    def resume_after(self, position):
        self._ensure_spool("")
        while self.spool.seek(0, 2) < position and not self.eof:
            chunk = self.source.read(1024)
            if not chunk:
                self.eof = True
                break
            chunk = self._ensure_spool(chunk)
            self.spool.write(chunk)
        self._token_position = position
        self._next_position = position
        self.seek_spool(position)
        self.tokenizer = self.tokenizer_factory(
            SpoolView(self, position), **self.tokenizer_kwargs
        )

    def __iter__(self):
        return self

    def __next__(self):
        if self.tokenizer is None:
            chunk = self.source.read(1024)
            if not chunk:
                self.eof = True
                raise StopIteration()
            chunk = self._ensure_spool(chunk)
            self.spool.write(chunk)
            self.tokenizer = self._new_tokenizer()

        while True:
            start_position = self._stream_position()
            try:
                token = next(self.tokenizer)
            except StopIteration:
                if self.eof:
                    raise
                chunk = self.source.read(1024)
                if not chunk:
                    self.eof = True
                    raise
                self._ensure_spool(chunk)
                current = self._token_position
                self.spool.seek(0, 2)
                self.spool.write(chunk)
                self.seek_spool(current)
                self.tokenizer = self.tokenizer_factory(
                    SpoolView(self, current), **self.tokenizer_kwargs
                )
                continue
            self._delivered.append((start_position, token))
            self._token_position = self._stream_position()
            self._next_position = self._token_position
            if len(self._delivered) > 2:
                self._delivered.popleft()
            return token

    def pin_position(self):
        if not self._delivered:
            raise CheckpointError("Cannot pin a cursor before reading a JSON container")
        self._checkpoint_start = self._delivered[-1][0]
        return self._checkpoint_start

    def checkpoint(self, start_position, confirmed, scope, path):
        if not self._delivered:
            raise CheckpointError("Cannot checkpoint before reading a JSON container")
        self.spool.flush()
        if start_position is None:
            raise CheckpointError("Cannot checkpoint an unpinned JSON container")
        self._checkpoint_start = start_position
        return Checkpoint(start_position, confirmed, tuple(scope), tuple(path), self)

    def restore(self, checkpoint, persistent):
        from json_stream.base import StreamingJSONBase
        from json_stream.tokenizer import TokenType

        if self.spool is None:
            raise CheckpointError("Checkpoint is no longer readable")
        start_position = checkpoint.start_position
        self._checkpoint_start = start_position
        tokenizer = self.tokenizer_factory(
            SpoolView(self, start_position), **self.tokenizer_kwargs
        )
        for token_type, token in tokenizer:
            if token_type == TokenType.OPERATOR:
                restored_stream = RestoredTokenStream(self, tokenizer)
                node = StreamingJSONBase.factory(token, restored_stream, persistent)
                node._consumed = checkpoint.confirmed
                if checkpoint.confirmed:
                    node.streaming = False
                return node
        raise CheckpointError("Checkpoint is no longer readable")

    def current_position(self):
        return self._next_position

    def close(self):
        if self.spool is not None:
            self.spool.close()


class RestoredTokenStream:
    def __init__(self, manager, tokenizer):
        self.manager = manager
        self.tokenizer = tokenizer
        self.position = 0

    def __iter__(self):
        return self

    def __next__(self):
        token = next(self.tokenizer)
        self.position = self.tokenizer.index
        return token

    @property
    def spool(self):
        return self.manager.spool

    def checkpoint(self, confirmed, scope, path):
        return self.manager.checkpoint(self.manager._checkpoint_start, confirmed, scope, path)

    def pin_position(self):
        return self.manager._checkpoint_start

    def restore(self, checkpoint, persistent):
        return self.manager.restore(checkpoint, persistent)

    def current_position(self):
        return self.position

    def resume_after(self, position):
        return self.manager.resume_after(position)


class SpoolView:
    def __init__(self, manager, start_position):
        self.manager = manager
        self.position = start_position

    def read(self, size=-1):
        while True:
            self.manager.seek_spool(self.position)
            data = self.manager.spool.read(size)
            if data or self.manager.eof:
                break
            chunk = self.manager.source.read(1024)
            if not chunk:
                self.manager.eof = True
                break
            chunk = self.manager._ensure_spool(chunk)
            current = self.position
            self.manager.spool.seek(0, 2)
            self.manager.spool.write(chunk)
            self.manager.seek_spool(current)
            self.position = current
        self.position += len(data)
        return data

    def seek(self, position, whence=0):
        if whence != 0:
            raise ValueError("Only absolute seeks are supported")
        self.position = position
        return position

    def tell(self):
        return self.position

    def seekable(self):
        return True

    def readable(self):
        return True

    def writable(self):
        return False

    def fileno(self):
        raise OSError("SpoolView has no file descriptor")

    def close(self):
        pass

    @property
    def closed(self):
        return False


@dataclass(frozen=True)
class Cursor:
    position: Tuple[Any, ...]
    scope: Tuple[Any, ...]
    confirmed: Any
    next_index: Optional[int]
    streaming: bool
