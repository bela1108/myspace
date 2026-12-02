.. _evidence:

Versioned offline evidence for sign-off receipts
=================================================

The :mod:`jsonpatch_evidence` module adds a versioned, offline evidence
description to ``python-json-patch`` for workflows where manually approved
configuration updates are stored as two records only:

* the JSON Patch document (an ordered array of RFC 6902 operations);
* a sign-off receipt (approval metadata and a digest).

Transport compression and formatting tools may reorder JSON object members and
change whitespace, so hashing the raw stored bytes produces false mismatches.
Older receipts also attested the patch array only and ignored the outer
envelope fields (change id, environment, approver, ticket, ...).

The evidence descriptor makes the signed scope explicit and lets a verifier
answer two questions offline:

1. Does the presented patch still match the canonically normalized, ordered
   patch that was approved?
2. Which outer fields are covered by the existing receipt, and which fields
   need a new approval?

Only the standard library :mod:`hashlib` (SHA-256 by default) is used; the
module provides integrity fingerprints and comparison status, not a signature
scheme. Cryptographic signing of the receipt stays with the approval system.

Canonicalization rules
----------------------

* Object members are serialized with sorted keys and compact separators, so
  dictionary insertion order and whitespace do not affect the digest. This
  applies recursively to ``value`` objects and to the operation objects
  themselves.
* Array order is preserved. The order of patch operations is the execution
  order required by RFC 6902 and is bound into the top-level ``patch_digest``;
  swapping two operations changes the evidence even when the set of per-
  operation fingerprints is unchanged.
* ``path`` and ``from`` members are parsed as JSON Pointers and re-emitted in
  canonical escaping. Equivalent legal spellings share a fingerprint: plain
  pointers (``/a~1b``), :class:`~jsonpointer.JsonPointer` instances, and RFC
  6901 URI-fragment pointers (``#/a~1b`` or percent-encoded forms such as
  ``#/a%20b``).
* Each operation also gets a position-independent digest; the descriptor
  records its index, ``op``, canonical ``path``/``from`` and digest.
* Each outer field is canonicalized and fingerprinted independently and is
  listed in ``outer_fields``, which is the explicit coverage scope of the
  descriptor.

Descriptor format and versioning
--------------------------------

A descriptor is a JSON object with ``schema`` (``jsonpatch-evidence``),
integer ``version`` (currently ``1``), ``canonicalization``
(``jsonpatch-canonical-v1``), ``digest_algorithm`` (``sha256``),
``patch_digest``, ``operations`` and ``outer_fields``. Descriptive voucher
metadata (receipt id, signer, timestamp) may live in ``voucher`` and does not
participate in digests. A migrated legacy receipt is preserved in ``legacy``.
Readers reject descriptors with a newer version by raising
:class:`~jsonpatch_evidence.UnsupportedEvidenceVersion`; the
:func:`~jsonpatch_evidence.compare_evidence` entry point turns malformed or
unsupported receipts into ``invalid`` / ``version_unsupported`` verdicts.

Comparison and evidence status
------------------------------

:func:`~jsonpatch_evidence.build_evidence` creates a descriptor; call
:meth:`~jsonpatch_evidence.EvidenceDescriptor.compare` (or the
:func:`~jsonpatch_evidence.compare_evidence` helper) with the candidate patch
and outer mapping. The returned :class:`~jsonpatch_evidence.EvidenceVerdict`
contains:

* ``status`` -- one of ``match``, ``format_equivalent`` (only from
  :func:`~jsonpatch_evidence.compare_patches`), ``order_changed``,
  ``patch_changed``, ``outer_changed``, ``outer_scope_extension``,
  ``version_unsupported`` or ``invalid``;
* ``receipt_reusable`` -- true when the canonical patch matches and every
  outer field covered by the receipt matches;
* ``fields_requiring_approval`` -- ``"patch"`` and/or the names of changed,
  missing or uncovered outer fields;
* ``patch`` -- per-position changed/added/removed indices and whether an
  equal set of operation fingerprints was merely reordered;
* ``outer_fields`` -- per-field ``covered_match`` / ``changed`` /
  ``missing`` / ``uncovered`` state;
* human-readable ``reasons`` and a JSON-serializable ``to_dict()`` /
  ``to_json()`` view.

A legacy patch-only receipt is adapted with
:meth:`~jsonpatch_evidence.EvidenceDescriptor.from_legacy_receipt`; its outer
scope stays empty, so candidate envelope fields are reported as
``uncovered``. :func:`~jsonpatch_evidence.legacy_digest_matches` can still
check the old byte-level digest against the exact stored text, which fails
after reformatting and motivates the canonical layer.

Worked contrast: reformat versus swap
-------------------------------------

``evidence_demo.py`` ships a runnable, assertion-checked example with a
four-operation configuration patch (an ``add`` of ``/rate_limit`` followed
by a ``replace`` of ``/rate_limit/requests``).

* **Reformatting one operation / the whole document** (sorted keys and
  indentation) yields ``compare_patches`` status ``format_equivalent`` and a
  receipt verdict of ``match`` with ``receipt_reusable=true``. The canonical
  operation fingerprint is identical, both patches apply to the same result,
  and the original receipt continues to apply.
* **Swapping the two order-dependent operations** yields status
  ``order_changed`` with ``order_swapped=true`` at positions ``[1, 2]`` and
  ``receipt_reusable=false`` with ``fields_requiring_approval=["patch"]``.
  Executing the swapped patch raises because ``/rate_limit/requests`` is
  replaced before ``/rate_limit`` exists. Even swapping independent
  operations is detected: the approved artifact is the ordered sequence.

Run it with::

    python evidence_demo.py

API reference
-------------

.. automodule:: jsonpatch_evidence
   :members:
   :show-inheritance:
