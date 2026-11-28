Evidence Summaries
==================

Forensic reviews must be able to tell, for every header field, whether it was carried
inside the integrity-protected header or in the unprotected header. Calling
:meth:`~pycose.messages.cosebase.CoseBase.evidence_summary` on any COSE message returns
a structured summary that keeps these two regions separate instead of flattening them
into a single dictionary.

Every field record contains:

- ``region`` and ``region_display_name``: the machine-readable and report-facing name
  of the header bucket the field belongs to.
- ``label``: the CBOR map key (the COSE header parameter identifier).
- ``display_name``: the registered name shown in reports, such as ``ALG`` or ``KID``.
- ``value``: the normalized value. Byte strings are rendered as a ``hex`` object so
  the original bytes can be reconstructed.

The summary also carries a SHA-256 ``message_reference``. When the original CBOR bytes
are passed in, the digest is computed over those exact bytes and can be used to look the
original evidence message back up. Reversing the presentation order only changes the
order of the field records; it never changes their region or the message reference.

.. module:: pycose.evidence

.. autodata:: PROTECTED_HEADER

.. autodata:: UNPROTECTED_HEADER

.. autofunction:: evidence_summary
