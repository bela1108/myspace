"""Bounded, transport-chunk-safe skipping of one msgpack value.

The engine is mixed into the pure-Python msgpack.fallback.Unpacker and
implements the same logical interval semantics as the streaming parser:
one skip() call consumes exactly one self-delimiting msgpack value, but
length-prefixed payloads are drained through a small sliding window instead
of being buffered or copied.  The skip state persists across OutOfData so a
single interval can span arbitrary feed() chunks or non-seekable read()
splits.
"""

import struct

from .exceptions import BufferFull, FormatError, OutOfData, StackError

#: Must stay in sync with the C parser's MSGPACK_EMBED_STACK_SIZE.
SKIP_RECURSE_LIMIT = 1024


class BoundedSkipMixin:
    """Stateful bounded skip driver used by the pure-Python Unpacker."""

    def skip(self):
        """Read and ignore one complete msgpack value.

        The skipped value is one logical interval whose boundaries come from
        its msgpack header.  Its length-prefixed payload is drained through
        a small sliding window instead of being buffered or copied, so values
        far larger than the transport buffer (a tens-of-mebibyte debug
        tensor, for example) stay O(window) in memory.

        The interval may span arbitrary feed() chunks or file-like read()
        calls.  When more input is required, OutOfData is raised with the
        interval state preserved; call skip() again after feeding the
        remainder to resume the same interval.  Truncation, invalid headers
        and excessive nesting raise OutOfData, FormatError and StackError
        respectively; length limits raise ValueError.
        """
        if not self._sk_active:
            self._sk_active = True
            self._sk_phase = "header"  # "header" or "drain"
            self._sk_stack = []
            self._sk_drain_left = 0
        try:
            self._skip_drive()
        except OutOfData:
            # Preserve the machine state so the same interval can resume.
            raise
        except BaseException:
            self._skip_reset()
            raise
        self._skip_reset()
        self._consume()

    def _skip_reset(self):
        self._sk_active = False
        self._sk_phase = "header"
        self._sk_stack = []
        self._sk_drain_left = 0

    @property
    def _skip_pending(self):
        return self._sk_active and (
            self._sk_phase == "drain" or bool(self._sk_stack) or self._sk_drain_left > 0
        )

    def _skip_compact(self):
        """Release the consumed prefix and keep tell() accounting."""
        consumed = self._buff_i - self._buf_checkpoint
        if consumed <= 0 or self._buff_i <= 0:
            return
        del self._buffer[: self._buff_i]
        self._buff_i = 0
        self._buf_checkpoint = 0
        self._stream_offset += consumed

    def _skip_read_chunk(self):
        """Append one chunk from the file-like source; False at EOF."""
        self._skip_compact()
        room = self._max_buffer_size - len(self._buffer)
        if room <= 0:
            raise BufferFull
        read_size = min(self._read_size, room)
        chunk = self.file_like.read(read_size)
        if not chunk:
            return False
        if isinstance(chunk, memoryview):
            chunk = chunk.tobytes()
        elif isinstance(chunk, bytearray):
            chunk = bytes(chunk)
        self._buffer.extend(chunk)
        return True

    def _skip_ensure(self, n):
        """Ensure n bytes are available at _buff_i.

        A feeding unpacker returns False when another feed() is needed; a
        file-like source is drained until the bytes arrive or EOF.
        """
        while len(self._buffer) - self._buff_i < n:
            if self._feeding:
                return False
            if not self._skip_read_chunk():
                return False
        return True

    def _skip_drive(self):
        stack = self._sk_stack
        while True:
            if self._sk_phase == "drain":
                drain_left = self._sk_drain_left
                while drain_left > 0:
                    avail = len(self._buffer) - self._buff_i
                    if avail <= 0:
                        if self._feeding or not self._skip_read_chunk():
                            self._sk_drain_left = drain_left
                            raise OutOfData("Unpack failed: incomplete input")
                        continue
                    take = avail if avail < drain_left else drain_left
                    self._buff_i += take
                    drain_left -= take
                    self._sk_drain_left = drain_left
                    self._skip_compact()
                self._sk_drain_left = 0
                self._sk_phase = "header"
            else:
                action = self._skip_parse_header()
                kind = action[0]
                if kind == "container":
                    slots = action[1]
                    if len(stack) >= SKIP_RECURSE_LIMIT:
                        raise StackError("too deeply nested msgpack value")
                    stack.append(slots)
                    continue
                if kind == "drain":
                    self._sk_drain_left = action[1]
                    self._sk_phase = "drain"
                    continue
                # kind == "done": the leaf and its fixed trail are consumed.

            # One value finished: retire one child slot in each open
            # container and cascade when a whole container completes.
            while stack:
                stack[-1] -= 1
                if stack[-1] > 0:
                    break
                stack.pop()
            if not stack:
                self._sk_stack = []
                return

    def _skip_parse_header(self):
        """Parse the header at _buff_i atomically.

        Returns ("done",) when the whole value is consumed,
        ("drain", length) for a length-prefixed payload, or
        ("container", child_slots).  The read position is advanced only
        after the complete header (including length fields) is available,
        so an incomplete header can be retried after the next feed.
        """
        if not self._skip_ensure(1):
            raise OutOfData("Unpack failed: incomplete input")
        start = self._buff_i
        b = self._buffer[start]

        if b <= 0x7F or b >= 0xE0 or b in (0xC0, 0xC2, 0xC3):
            self._buff_i = start + 1
            return ("done",)

        if 0xA0 <= b <= 0xBF:  # fixstr
            length = b & 0x1F
            if length > self._max_str_len:
                raise ValueError(f"{length} exceeds max_str_len({self._max_str_len})")
            self._buff_i = start + 1
            return ("drain", length)

        if 0x90 <= b <= 0x9F:  # fixarray
            count = b & 0x0F
            if count > self._max_array_len:
                raise ValueError(f"{count} exceeds max_array_len({self._max_array_len})")
            self._buff_i = start + 1
            return ("container", count)

        if 0x80 <= b <= 0x8F:  # fixmap
            count = b & 0x0F
            if count > self._max_map_len:
                raise ValueError(f"{count} exceeds max_map_len({self._max_map_len})")
            self._buff_i = start + 1
            return ("container", count * 2)

        if b == 0xC1:
            raise FormatError("Unknown header: 0x%x" % b)

        if 0xC4 <= b <= 0xC6:  # bin 8/16/32
            field_width = (1, 2, 4)[b - 0xC4]
            header_size = 1 + field_width
            if not self._skip_ensure(header_size):
                raise OutOfData("Unpack failed: incomplete input")
            if field_width == 1:
                length = self._buffer[start + 1]
            elif field_width == 2:
                length = struct.unpack_from(">H", self._buffer, start + 1)[0]
            else:
                length = struct.unpack_from(">I", self._buffer, start + 1)[0]
            if length > self._max_bin_len:
                raise ValueError(f"{length} exceeds max_bin_len({self._max_bin_len})")
            self._buff_i = start + header_size
            return ("drain", length)

        if 0xC7 <= b <= 0xC9:  # ext 8/16/32 (length excludes typecode)
            field_width = (1, 2, 4)[b - 0xC7]
            header_size = 1 + field_width
            if not self._skip_ensure(header_size):
                raise OutOfData("Unpack failed: incomplete input")
            if field_width == 1:
                length = self._buffer[start + 1]
            elif field_width == 2:
                length = struct.unpack_from(">H", self._buffer, start + 1)[0]
            else:
                length = struct.unpack_from(">I", self._buffer, start + 1)[0]
            if b == 0xC9 and length == 0xFFFFFFFF:
                raise ValueError(f"{length} exceeds max ext length")
            if length > self._max_ext_len:
                raise ValueError(f"{length} exceeds max_ext_len({self._max_ext_len})")
            self._buff_i = start + header_size
            # The typecode byte precedes the length data bytes.
            return ("drain", length + 1)

        fixed_trail = {
            0xCA: 4,  # float32
            0xCB: 8,  # float64
            0xCC: 1,  # uint8
            0xCD: 2,  # uint16
            0xCE: 4,  # uint32
            0xCF: 8,  # uint64
            0xD0: 1,  # int8
            0xD1: 2,  # int16
            0xD2: 4,  # int32
            0xD3: 8,  # int64
        }
        if b in fixed_trail:
            header_size = 1 + fixed_trail[b]
            if not self._skip_ensure(header_size):
                raise OutOfData("Unpack failed: incomplete input")
            self._buff_i = start + header_size
            return ("done",)

        if 0xD4 <= b <= 0xD8:  # fixext: 1 type byte + fixed data
            data_size = 1 << (b & 0x03) if b != 0xD8 else 16
            if data_size > self._max_ext_len:
                raise ValueError(f"{data_size} exceeds max_ext_len({self._max_ext_len})")
            header_size = 1 + 1 + data_size
            if not self._skip_ensure(header_size):
                raise OutOfData("Unpack failed: incomplete input")
            self._buff_i = start + header_size
            return ("done",)

        if 0xD9 <= b <= 0xDB:  # str 8/16/32
            field_width = (1, 2, 4)[b - 0xD9]
            header_size = 1 + field_width
            if not self._skip_ensure(header_size):
                raise OutOfData("Unpack failed: incomplete input")
            if field_width == 1:
                length = self._buffer[start + 1]
            elif field_width == 2:
                length = struct.unpack_from(">H", self._buffer, start + 1)[0]
            else:
                length = struct.unpack_from(">I", self._buffer, start + 1)[0]
            if length > self._max_str_len:
                raise ValueError(f"{length} exceeds max_str_len({self._max_str_len})")
            self._buff_i = start + header_size
            return ("drain", length)

        if 0xDC <= b <= 0xDD:  # array 16/32
            field_width = (2, 4)[b - 0xDC]
            header_size = 1 + field_width
            if not self._skip_ensure(header_size):
                raise OutOfData("Unpack failed: incomplete input")
            if field_width == 2:
                count = struct.unpack_from(">H", self._buffer, start + 1)[0]
            else:
                count = struct.unpack_from(">I", self._buffer, start + 1)[0]
            if count > self._max_array_len:
                raise ValueError(f"{count} exceeds max_array_len({self._max_array_len})")
            self._buff_i = start + header_size
            return ("container", count)

        if 0xDE <= b <= 0xDF:  # map 16/32
            field_width = (2, 4)[b - 0xDE]
            header_size = 1 + field_width
            if not self._skip_ensure(header_size):
                raise OutOfData("Unpack failed: incomplete input")
            if field_width == 2:
                count = struct.unpack_from(">H", self._buffer, start + 1)[0]
            else:
                count = struct.unpack_from(">I", self._buffer, start + 1)[0]
            if count > self._max_map_len:
                raise ValueError(f"{count} exceeds max_map_len({self._max_map_len})")
            self._buff_i = start + header_size
            return ("container", count * 2)

        raise FormatError("Unknown header: 0x%x" % b)
