Response and Decoders
=====================

Response
--------

.. autoclass:: urllib3.response.BaseHTTPResponse
    :members:
    :undoc-members:
    :show-inheritance:

.. autoclass:: urllib3.response.HTTPResponse
    :members:
    :undoc-members:
    :show-inheritance:
    :inherited-members: json

    .. autoattribute:: auto_close
    .. autoattribute:: status
    .. autoattribute:: headers

Verified Chunk Evidence
------------------------

``HTTPResponse.verify_chunks()`` streams a response and yields one
``ChunkEvidence`` record per logical chunk.  Logical chunks are defined by the
approved summaries or by ``chunk_size`` and are independent of the
``read_size`` used to consume the response.  ``HTTPResponse.check_chunks()``
consumes the whole response and returns a ``ChunkVerificationReport`` with the
logical chunk indices that need review.

.. autoclass:: urllib3.response.ChunkSummary
    :members:

.. autoclass:: urllib3.response.ChunkEvidence
    :members:

.. autoclass:: urllib3.response.ChunkVerificationReport
    :members:

Decoders
--------

Decoder classes are used for transforming compressed HTTP bodies
using the ``Content-Encoding`` into their uncompressed binary
representation.

.. autoclass:: urllib3.response.BrotliDecoder
.. autoclass:: urllib3.response.DeflateDecoder
.. autoclass:: urllib3.response.GzipDecoder
.. autoclass:: urllib3.response.ZstdDecoder
.. autoclass:: urllib3.response.MultiDecoder
