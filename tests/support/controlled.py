'''
Controllable in-memory readers for cancellation/ownership contract tests.

These readers serve an in-memory JSON payload through deterministic chunk
boundaries, count every ``close()``/``aclose()`` call, and can trigger
cancellation at an exact read boundary (either by raising the contract's
cancellation signal or by parking on an event so the driving task can be
cancelled).
'''

import asyncio

from ijson.archive import ArchiveCancelled


def _as_bytes(value):
    if isinstance(value, str):
        return value.encode("utf-8")
    return bytes(value)


class ControlledMemoryReader:
    '''Synchronous memory reader with exact chunk and close accounting.

    Two feeding modes are supported:

    * ``chunks=[b"...", ...]``: each ``read`` returns the next explicit chunk
      (one logical segment per read makes cancellation boundaries exact);
    * ``data=b"..."`` with ``chunk_size=n``: the payload is sliced into fixed
      ``chunk_size`` byte pieces regardless of the requested read size.

    ``cancel_on_read=k`` makes the ``k``-th ``read`` raise
    :class:`~ijson.archive.ArchiveCancelled` instead of returning data.
    '''

    def __init__(
        self,
        data=b"",
        *,
        chunks=None,
        chunk_size=64,
        cancel_on_read=None,
        cancel_error=None,
        close_error=None,
        name="controlled-reader",
    ):
        if chunks is not None:
            self._chunks = [_as_bytes(chunk) for chunk in chunks]
            self._mode = "chunks"
        else:
            self._data = _as_bytes(data)
            self._pos = 0
            self.chunk_size = chunk_size
            self._mode = "bytes"
        self.name = name
        self.read_count = 0
        self.close_count = 0
        self.closed = False
        self.close_at_reads = []
        self.cancel_on_read = cancel_on_read
        self.cancel_error = cancel_error or ArchiveCancelled(
            f"{name}: cancellation triggered at read boundary"
        )
        self.close_error = close_error

    def read(self, size=-1):
        if size == 0:
            return b""
        self.read_count += 1
        if self.cancel_on_read is not None and self.read_count >= self.cancel_on_read:
            raise self.cancel_error
        if self._mode == "chunks":
            if not self._chunks:
                return b""
            return self._chunks.pop(0)
        requested = self.chunk_size if size is None or size < 0 else min(size, self.chunk_size)
        chunk = self._data[self._pos:self._pos + requested]
        self._pos += len(chunk)
        return chunk

    def close(self):
        self.close_count += 1
        self.closed = True
        self.close_at_reads.append(self.read_count)
        if self.close_error is not None:
            raise self.close_error


class ControlledAsyncMemoryReader:
    '''Async counterpart of :class:`ControlledMemoryReader`.

    ``gate_reads`` lists 1-based read numbers that park on ``gate`` (an
    :class:`asyncio.Event`) after signalling ``parked``; the test can then
    cancel the consuming task while the parser is inside ``read``.
    '''

    def __init__(
        self,
        data=b"",
        *,
        chunks=None,
        chunk_size=64,
        cancel_on_read=None,
        gate=None,
        gate_reads=(),
        parked=None,
        close_error=None,
        name="controlled-async-reader",
        yield_each_read=False,
    ):
        if chunks is not None:
            self._chunks = [_as_bytes(chunk) for chunk in chunks]
            self._mode = "chunks"
        else:
            self._data = _as_bytes(data)
            self._pos = 0
            self.chunk_size = chunk_size
            self._mode = "bytes"
        self.name = name
        self.read_count = 0
        self.close_count = 0
        self.closed = False
        self.close_at_reads = []
        self.cancel_on_read = cancel_on_read
        self.gate = gate
        self.gate_reads = set(gate_reads)
        self.parked = parked if parked is not None else asyncio.Event()
        self.close_error = close_error
        self.yield_each_read = yield_each_read

    async def read(self, size=-1):
        if size == 0:
            return b""
        self.read_count += 1
        if self.yield_each_read:
            await asyncio.sleep(0)
        if self.cancel_on_read is not None and self.read_count >= self.cancel_on_read:
            raise ArchiveCancelled(f"{self.name}: cancellation at read {self.read_count}")
        if self.gate is not None and self.read_count in self.gate_reads:
            self.parked.set()
            await self.gate.wait()
        if self._mode == "chunks":
            if not self._chunks:
                return b""
            return self._chunks.pop(0)
        requested = self.chunk_size if size is None or size < 0 else min(size, self.chunk_size)
        chunk = self._data[self._pos:self._pos + requested]
        self._pos += len(chunk)
        return chunk

    async def aclose(self):
        self.close_count += 1
        self.closed = True
        self.close_at_reads.append(self.read_count)
        if self.close_error is not None:
            raise self.close_error

    # Also expose a synchronous close for code paths that only know ``close``.
    def close(self):
        self.close_count += 1
        self.closed = True
        self.close_at_reads.append(self.read_count)
        if self.close_error is not None:
            raise self.close_error
