API reference
=============

.. module:: msgpack

.. autofunction:: pack

``dump()`` is an alias for :func:`pack`

.. autofunction:: packb

``dumps()`` is an alias for :func:`packb`

.. autofunction:: unpack

``load()`` is an alias for :func:`unpack`

.. autofunction:: unpackb

``loads()`` is an alias for :func:`unpackb`

.. autoclass:: Packer
    :members:

.. autoclass:: Unpacker
    :members:

.. autoclass:: ExtType

.. autoclass:: Timestamp
    :members:
    :special-members: __init__

Streaming float32 extensions
------------------------------

These helpers decode MessagePack extension payloads containing ordered
big-endian ``float32`` values without buffering a whole large extension.

.. autoclass:: Float32ExtStreamDecoder
    :members:

.. autoclass:: Float32BatchReader
    :members:

.. autoclass:: FloatBatch
    :members:

.. autoclass:: StreamState
    :members:

.. autofunction:: iter_float32_batches

.. autofunction:: decode_float32_stream

exceptions
----------

These exceptions are accessible via `msgpack` package.
(For example, `msgpack.OutOfData` is shortcut for `msgpack.exceptions.OutOfData`)

.. automodule:: msgpack.exceptions
    :members:
    :undoc-members:
    :show-inheritance:
