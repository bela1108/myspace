.. currentmodule:: bitstring

StreamingArray
==============

.. class:: StreamingArray(dtype: str | Dtype, source=None, *, n: int | None = None, chunk_size: int = 64)

    Decode a fixed-length dtype incrementally from a file path, binary file
    object, bytes-like object, or iterable of byte chunks.

    Values are produced as soon as all of their bits have arrived, so an item
    may span any number of input chunks. The decoder keeps only the bits of an
    incomplete item between calls rather than buffering the whole input. ::

        >>> chunks = [b'\x00', b'\x01\x02', b'\x03']
        >>> stream = StreamingArray('u13', chunks)
        >>> stream.read_values()
        [0, 1032]

    If the input contains too few bits for a complete final item, those bits are
    not treated as a value. They remain available as :attr:`~StreamingArray.partial`,
    whose status is ``StreamStatus.TRUNCATED``, and as
    :attr:`~StreamingArray.trailing_bits`. ::

        >>> stream = StreamingArray('u13', b'\x00\x01')
        >>> stream.read_values()
        [0]
        >>> stream.status.value
        'truncated'
        >>> len(stream.partial.bits)
        3

    The source can also be omitted and chunks supplied with :meth:`feed`. Bits
    left over between calls are carried into the next call. ::

        >>> stream = StreamingArray('u13')
        >>> stream.feed(b'\xff')
        []
        >>> stream.feed(b'\xff', final=True)
        [8191]

.. method:: feed(data, *, final: bool = False) -> FeedResult

    Decode as much of *data* as is currently possible. The return value is a
    list of values with ``status``, ``partial`` and ``trailing_bits``
    properties for the decoder state after the call. ``final=True`` marks the
    end of input.

.. method:: finish() -> FeedResult

    Mark the end of a manually fed stream.

.. method:: records(*, include_partial: bool = True) -> Iterator[StreamRecord]

    Yield :class:`StreamRecord` objects. Each has the interpreted ``value``,
    the exact source ``bits`` and ``[start, end)`` bit interval, and a
    ``status``. A final short item is yielded once as a ``TRUNCATED`` record
    when *include_partial* is true.

.. method:: read_values(n: int | None = None) -> list

    Consume the stream and return up to *n* complete values.

.. method:: read_array(n: int | None = None) -> Array

    Consume the stream and return the complete values as an :class:`Array`.

.. method:: read_bits(n: int) -> Bits

    Read exactly *n* raw bits from the stream.

.. method:: read_value(dtype: str | Dtype | None = None) -> int | float | str | Bits | bool

    Read and interpret one value of *dtype* (the stream's own dtype by
    default).

.. attribute:: partial

    A ``TRUNCATED`` :class:`StreamRecord` for a genuinely short final item, or
    ``None`` when the input ended on an item boundary.

.. attribute:: trailing_bits

    The bits read from the source that are not yet part of a complete item.

.. attribute:: status

    One of the :class:`StreamStatus` members: ``COMPLETE``, ``PENDING``,
    ``TRUNCATED`` or ``EMPTY``.

.. attribute:: pos

    The number of source bits consumed so far.

The same implementation is also available through :meth:`Array.stream_from_file`
and ``Array.from_file(..., stream=True)``.
