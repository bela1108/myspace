Advanced usage
===============

Packer
------

autoreset
~~~~~~~~~

When you used ``autoreset=False`` option of :class:`~msgpack.Packer`, 
``pack()`` method doesn't return packed ``bytes``.

You can use :meth:`~msgpack.Packer.bytes` or :meth:`~msgpack.Packer.getbuffer` to
get packed data.

``bytes()`` returns ``bytes`` object.  ``getbuffer()`` returns some bytes-like
object.  It's concrete type is implement detail and it will be changed in future
versions.

You can reduce temporary bytes object by using ``Unpacker.getbuffer()``.

.. code-block:: python

    packer = Packer(use_bin_type=True, autoreset=False)

    packer.pack([1, 2])
    packer.pack([3, 4])

    with open('data.bin', 'wb') as f:
        f.write(packer.getbuffer())

    packer.reset()  # reset internal buffer

Streaming map pairs
~~~~~~~~~~~~~~~~~~~

Use :meth:`~msgpack.Packer.pack_map_pairs_stream` when the key-value pairs are
available as a one-shot iterable and their count is known. The map header is
written first, then each pair is packed as it is produced:

.. code-block:: python

    def feature_pairs():
        for index in range(feature_count):
            yield key[index], value[index]

    packed = packer.pack_map_pairs_stream(feature_count, feature_pairs())

``Packer.pack_map_pairs(pairs, size=feature_count)`` is equivalent. If the
iterable yields fewer or more pairs than the declared size, packing raises
``ValueError`` and discards the incomplete record from the packer's buffer.
