Package Publisher
=================

.. currentmodule:: securesystemslib.publisher

``PackagePublisher`` stores content-addressed package candidates and DSSE
attestations in a local storage backend. A candidate enters the test index as
soon as its materials are stored. The release index changes only when all
required independent roles have accepted attestations for the same package
name and SHA-256 digest.

Each DSSE payload is JSON and must contain the candidate package name,
digest, signing role, and a unique attestation identifier. The role is taken
from the configured key for the DSSE signature keyid and must match the role
in the payload. Reused attestation identifiers and duplicate attestations for
an already satisfied role do not increase the independent role count.

Accepted, deferred, duplicated, and rejected attestation decisions are written
to an append-only audit log. If publication is rejected, the release slot and
previously persisted test slot remain unchanged while the rejection remains
queryable.

API
---

.. autoclass:: PublisherError
.. autoclass:: PublishResult
   :members:
.. autoclass:: PackagePublisher
   :members:
