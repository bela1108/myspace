import io


class IterableStream(io.RawIOBase):
    def __init__(self, iterable):
        self.iterator = iter(iterable)
        self.remainder = None  # type: bytes | None

    def _normalize_chunk(self, chunk):
        # Ensure chunk is bytes for writing into a binary buffer
        if isinstance(chunk, str):
            return chunk.encode()
        return chunk

    def readinto(self, buffer):
        # Wrap `buffer: WriteableBuffer` in memoryview to ensure len() and slicing
        mv = memoryview(buffer)
        chunk = self.remainder
        if not chunk:
            chunk = self._next_nonempty_chunk()
            if chunk is None:
                return 0    # indicate EOF only once the source is exhausted
        length = min(len(mv), len(chunk))
        mv[:length], self.remainder = chunk[:length], chunk[length:]
        return length

    def _next_nonempty_chunk(self):
        # Empty chunks (e.g. keepalive/heartbeat pauses) carry no data and must
        # not be treated as EOF: RawIOBase.readinto() returning 0 means the stream
        # ended. Skip them, whether they arrive at the start, in the middle, or
        # several in a row, until real data arrives or the source actually stops.
        for chunk in self.iterator:
            chunk = self._normalize_chunk(chunk)
            if chunk:
                return chunk
        return None

    def readable(self):
        return True


def ensure_file(fp_or_iterable):
    if hasattr(fp_or_iterable, 'read'):
        return fp_or_iterable
    return IterableStream(fp_or_iterable)  # will raise TypeError if not iterable
