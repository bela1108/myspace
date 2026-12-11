import operator

import numpy as np

from .abc import Codec
from .compat import ensure_ndarray, ndarray_copy


class PackBits(Codec):
    """Codec to pack elements of a boolean array into bits in a uint8 array.

    Examples
    --------
    >>> import numcodecs
    >>> import numpy as np
    >>> codec = numcodecs.PackBits()
    >>> x = np.array([True, False, False, True], dtype=bool)
    >>> y = codec.encode(x)
    >>> y
    array([  4, 144], dtype=uint8)
    >>> z = codec.decode(y)
    >>> z
    array([ True, False, False,  True])

    Notes
    -----
    The first element of the encoded array stores the number of bits that
    were padded to complete the final byte.

    """

    codec_id = 'packbits'

    def encode(self, buf):
        # normalise input
        arr = ensure_ndarray(buf).view(bool)

        # flatten to simplify implementation
        arr = arr.reshape(-1, order='A')

        # determine size of packed data
        n = arr.size
        n_bytes_packed = n // 8
        n_bits_leftover = n % 8
        if n_bits_leftover > 0:
            n_bytes_packed += 1

        # setup output
        enc = np.empty(n_bytes_packed + 1, dtype='u1')

        # store how many bits were padded
        if n_bits_leftover:
            n_bits_padded = 8 - n_bits_leftover
        else:
            n_bits_padded = 0
        enc[0] = n_bits_padded

        # apply encoding
        enc[1:] = np.packbits(arr)

        return enc

    def decode(self, buf, out=None):
        # normalise input
        enc = ensure_ndarray(buf).view('u1')

        # flatten to simplify implementation
        enc = enc.reshape(-1, order='A')

        # find out how many bits were padded
        n_bits_padded = int(enc[0])

        # apply decoding
        dec = np.unpackbits(enc[1:])

        # remove padded bits
        if n_bits_padded:
            dec = dec[:-n_bits_padded]

        # view as boolean array
        dec = dec.view(bool)

        # handle destination
        return ndarray_copy(dec, out)


class PackBitsStreamDecoder:
    """Incrementally decode a stream of concatenated :class:`PackBits`-encoded
    segments.

    When several boolean arrays ("segments") are encoded individually with
    :class:`PackBits` and the encoded bytes are concatenated into a single
    stream, the stream cannot be decoded in one pass, because each segment is
    padded to a whole number of bytes. For example, three segments of 3, 13
    and 11 bits hold 27 logical bits in total, but decoding the concatenated
    bytes as a single buffer yields 51 bits. This decoder uses the known
    number of logical bits per segment to find segment boundaries, so the
    stream can be decoded incrementally as bytes arrive, in arbitrarily sized
    chunks, and each segment is delivered as soon as it is complete.

    Parameters
    ----------
    segment_sizes : iterable of int
        Number of logical (unpacked) bits in each segment, in stream order.
        Consumed lazily, so any iterable (including a generator) is accepted.

    Examples
    --------
    >>> import numpy as np
    >>> from numcodecs.packbits import PackBits, PackBitsStreamDecoder
    >>> codec = PackBits()
    >>> segments = [
    ...     np.array([True, False, True]),
    ...     np.array([False] * 13),
    ...     np.array([True] * 11),
    ... ]
    >>> stream = b"".join(codec.encode(seg).tobytes() for seg in segments)
    >>> decoder = PackBitsStreamDecoder([3, 13, 11])
    >>> out = decoder.feed(stream[:4])  # first chunk splits the second segment
    >>> [(i, bits.tolist()) for i, bits in out]
    [(0, [True, False, True])]
    >>> out = decoder.feed(stream[4:])  # remaining bytes complete the stream
    >>> [(i, int(bits.sum())) for i, bits in out]
    [(1, 0), (2, 11)]
    >>> decoder.flush()

    Notes
    -----
    Each segment occupies ``1 + (n + 7) // 8`` bytes on the wire, where ``n``
    is the number of logical bits in the segment: one header byte recording
    the number of padding bits, followed by the packed data bytes. A segment
    with no data still occupies its header byte and is delivered as an empty
    array, so empty segments are distinguishable from a truncated stream,
    which is reported by :func:`flush` raising a ``ValueError``.

    At most one segment's worth of undecoded bytes is buffered internally, so
    memory usage is bounded by the largest segment plus the most recently fed
    chunk, independently of the total stream length.

    """

    def __init__(self, segment_sizes):
        self._sizes = iter(segment_sizes)
        self._sizes_exhausted = False
        self._expect = None  # (n_bits, n_bytes) of the segment being assembled
        self._buffer = bytearray()
        self._index = 0
        self._closed = False
        self._codec = PackBits()

    @property
    def closed(self):
        """True if :func:`flush` has been called."""
        return self._closed

    @property
    def segments_decoded(self):
        """Number of segments delivered so far."""
        return self._index

    @property
    def pending_bytes(self):
        """Number of undecoded bytes currently buffered."""
        return len(self._buffer)

    def _next_segment(self):
        # ensure self._expect describes the segment currently being assembled;
        # returns False when no further segments are expected
        if self._expect is not None:
            return True
        if self._sizes_exhausted:
            return False
        try:
            size = next(self._sizes)
        except StopIteration:
            self._sizes_exhausted = True
            return False
        size = operator.index(size)
        if size < 0:
            raise ValueError(f'segment size must be non-negative, got {size}')
        self._expect = (size, 1 + (size + 7) // 8)
        return True

    def feed(self, data):
        """Feed a chunk of encoded bytes into the decoder.

        Parameters
        ----------
        data : bytes-like
            Next chunk of the stream; may be of any length, including zero,
            and may start or end anywhere within a segment.

        Returns
        -------
        list of (int, ndarray)
            ``(segment_index, bits)`` pairs for every segment completed by
            this chunk, in stream order. ``bits`` is a one-dimensional
            boolean array identical to decoding the segment offline with
            :class:`PackBits`.

        """
        if self._closed:
            raise ValueError('decoder is closed')
        self._buffer += data
        out = []
        while self._next_segment():
            size, n_bytes = self._expect
            if len(self._buffer) < n_bytes:
                break
            chunk = bytes(self._buffer[:n_bytes])
            del self._buffer[:n_bytes]
            self._expect = None
            bits = self._codec.decode(np.frombuffer(chunk, dtype='u1'))
            if bits.size != size:
                raise ValueError(
                    f'segment {self._index} decoded to {bits.size} bits, '
                    f'expected {size}; stream is corrupt'
                )
            out.append((self._index, bits))
            self._index += 1
        return out

    def flush(self):
        """Signal the end of the stream.

        Raises
        ------
        ValueError
            If the stream ended in the middle of a segment, if further
            segments were expected but no data remains, or if undecoded
            bytes remain after the final segment.

        """
        if self._closed:
            raise ValueError('decoder is closed')
        self._closed = True
        if self._expect is not None:
            size, _ = self._expect
            raise ValueError(f'truncated stream: segment {self._index} ({size} bits) is incomplete')
        if self._next_segment():
            raise ValueError(f'truncated stream: no data for segment {self._index}')
        if self._buffer:
            raise ValueError(f'{len(self._buffer)} undecoded bytes remain after the final segment')
