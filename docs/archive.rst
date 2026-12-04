.. module:: itsdangerous.archive

Read-Only Archive Inspection
============================

The regular :meth:`~itsdangerous.serializer.Serializer.loads` call
performs signature verification and payload deserialization together
and raises as soon as the configured serializer cannot interpret the
payload. That is the correct behavior for a live request/response
cycle, but an archive that keeps batches of older receipts needs to
preserve what the signature layer already proves even when the payload
codec has been retired.

The :class:`ArchiveReader` entry point keeps the three trust layers
explicit and separate:

1. :meth:`ArchiveReader.verify_signature` checks the signature with the
   same signer chain and key rotation as
   :meth:`~itsdangerous.serializer.Serializer.loads`. On success it
   returns the exact encoded payload bytes covered by the signature;
   those bytes are the trustworthy scope the audit can retain.
2. :meth:`ArchiveReader.decode_payload` reads the self-describing codec
   id from the payload framing and looks up a registered
   :class:`DecoderConfig`. A missing or retired decoder produces a
   ``unknown_codec`` outcome with a :class:`DecoderRecovery` instead of
   raising.
3. :meth:`ArchiveReader.interpret_record` maps the decoded legacy
   envelope to the business record that downstream archive systems
   expect.

:meth:`ArchiveReader.inspect` runs all three stages and returns an
immutable :class:`ArchiveReport`. The report's
:attr:`ArchiveReport.publishable_record` is the only downstream
boundary: it is the interpreted business record only when every stage
succeeds, otherwise it is ``None``. Material that cannot be decoded or
interpreted is never published as a business record. Ordinary
:meth:`~itsdangerous.serializer.Serializer.loads` behavior is
unchanged.

.. code-block:: python

    from itsdangerous.archive import ArchiveReader
    from itsdangerous.archive import CodecRegistry
    from itsdangerous.archive import DecoderConfig

    registry = CodecRegistry(
        [
            DecoderConfig(
                codec_id="myspace-receipt-v1",
                decoder=legacy_receipt_codec,
                config_name="LegacyReceiptCodecV1",
                config_ref="archive.codecs.LegacyReceiptCodecV1",
            )
        ]
    )
    reader = ArchiveReader(
        secret_key,
        salt="myspace-archive-receipts",
        codecs=registry,
        record_parser=interpret_legacy_receipt,
    )
    report = reader.inspect(signed_receipt)

    if report.accepted:
        record = report.publishable_record
    else:
        # The signature may still be valid. report.recovery names the
        # decoding configuration that a reviewer must restore.
        audit_summary = report.to_audit_dict()

A complete runnable demonstration, including signing a receipt with a
legacy serializer and simulating decoder retirement, is available at
``examples/archive_receipt_replay.py``.

API
---

.. autoclass:: ArchiveReader
    :members:

.. autoclass:: ArchiveReport
    :members:

.. autoclass:: SignatureCheck
    :members:

.. autoclass:: DecodeOutcome
    :members:

.. autoclass:: RecordOutcome
    :members:

.. autoclass:: DecoderConfig
    :members:

.. autoclass:: CodecRegistry
    :members:

.. autoclass:: DecoderRecovery
    :members:

.. autoclass:: SignatureStatus
    :members:

.. autoclass:: DecodeStatus
    :members:

.. autoclass:: RecordStatus
    :members:

.. autofunction:: archive_inspect
