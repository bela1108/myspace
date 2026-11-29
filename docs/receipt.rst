Offline receipt reconciliation
==============================

``securesystemslib.receipt`` is a small layer *after* the normal signature
verification path.  It is intended for batches of signed attachments which
have passed through an intermediate store that cannot be trusted to preserve
filenames or remove duplicate copies.

The manifest is a canonical JSON document with sorted entries and one or more
signatures over that payload.  ``ReceiptManifest.sign()`` creates the
signature, and ``ReceiptManifest.verify()`` delegates each signature check to
``Key.verify_signature()``.

``reconcile()`` also accepts a DSSE ``Envelope`` (or its serialized form)
whose payload is the manifest object.  In that case the envelope signature is
verified first and the authenticated payload entries are reconciled.

Basic use:

.. code-block:: python

   from securesystemslib.receipt import (
       ManifestEntry,
       ReceiptJournal,
       ReceiptManifest,
       digest_bytes,
       reconcile,
       scan_directory,
   )
   from securesystemslib.signer import CryptoSigner

   signer = CryptoSigner.generate_ed25519()
   manifest = ReceiptManifest(
       [ManifestEntry("one.txt", digest_bytes(b"one"))],
       batch_id="delivery-1",
   )
   manifest.sign(signer)

   journal = ReceiptJournal("receipts.json", batch_id="delivery-1")
   report = reconcile(
       manifest,
       signer.public_key,
       scan_directory("staging"),
       approved_scope={"one.txt"},
       root="staging",
       journal=journal,
   )

Reconciliation only considers entries which are both signed and approved by
the caller.  An approved basename must match the verified digest (and signed
size, when present).  An unapproved basename may still be accepted by digest as
a renamed attachment.  Results are separated into:

* ``accepted`` / ``renamed``: confirmed bindings to actual files.
* ``unknown``: observed files not covered by the approved signed material.
* ``duplicates``: equivalent same-name or same-content copies, as well as
  non-equivalent name collisions.
* ``mismatches``: an approved name observed with different bytes.
* ``missing``: approved entries with no confirmed file.
* ``stale``: previously confirmed receipts whose bytes are now missing or
  changed.

The journal is written atomically after each confirmation.  When a batch is
interrupted and resumed, earlier receipts remain in the journal; every retained
receipt is read again on resume and becomes stale if its file is gone or its
digest no longer matches.
