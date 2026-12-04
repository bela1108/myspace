Release Evidence
================

.. currentmodule:: securesystemslib.release

The release evidence API pairs two DSSE envelopes so that build and review
signers confirm the same release candidate independently. Each envelope remains
a standard DSSE envelope and can still be verified on its own with
``Envelope.verify``.

Each signed JSON payload contains:

* ``role`` - ``build`` or ``review``
* ``releaseCandidateId`` - identifier shared by both sides of a valid pair
* ``version`` - version of that side's evidence
* ``materials`` - role-specific build artifacts or review materials
* ``rationale`` - reason for the confirmation

Create and verify a pair::

    from securesystemslib.release import (
        ReleaseEvidence,
        ReleaseEvidenceRole,
        ReleaseEvidenceSet,
    )
    from securesystemslib.signer import CryptoSigner

    build_signer = CryptoSigner.generate_ed25519()
    review_signer = CryptoSigner.generate_ed25519()

    build = ReleaseEvidence.sign(
        ReleaseEvidenceRole.BUILD,
        build_signer,
        "release-candidate-1",
        "1",
        {"artifact.tar.gz": "sha256:abc"},
        "Build completed",
    )
    review = ReleaseEvidence.sign(
        ReleaseEvidenceRole.REVIEW,
        review_signer,
        "release-candidate-1",
        "1",
        {"decision": "approved"},
        "Review completed",
    )

    ReleaseEvidenceSet(build, review).verify(
        [build_signer.public_key],
        [review_signer.public_key],
    )

If one side changes, call ``resign`` on only that envelope. The release
candidate identifier is preserved, while the version and materials can be
updated. The untouched envelope remains byte-for-byte compatible and remains
independently verifiable.

API
---

.. autoclass:: ReleaseEvidenceRole
   :members:
   :undoc-members:

.. autoclass:: ReleaseEvidence
   :members:

.. autoclass:: ReleaseEvidenceSet
   :members:
