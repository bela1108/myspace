Replay scope for historical signatures
=======================================

Historical signature records are not all equivalent.  A record that stores
only a key type (algorithm family) and a scheme (signature context) does not
contain enough evidence to verify a signature again.  In particular, an
algorithm name must not be used to upgrade such a record to *replayable*.

The :class:`securesystemslib.signer.VerificationAdapter` classifies records
using three independent pieces of evidence:

1. The key type/scheme pair is explicitly enabled by policy.
2. The device or library capability required by the pair is available.
3. Public key material is present, readable, and usable.

If a sample signature is present, it is also verified.  A failed sample keeps
the record at its historical conclusion.  External annotations, such as a
``note`` attached to one of several records with the same scheme, are retained
as testimony and never change the replay status.

Replay statuses
---------------

``replayable``
    The pair is enabled, the required capability is present, public material is
    usable, and any available sample signature verifies.  The signature can be
    checked again.

``needs_public_material``
    The pair and capability are acceptable, but public key material is absent,
    unreadable, or unusable.  The record can only move to ``replayable`` after
    the public material is supplied.

``historical_only``
    The pair is not enabled, a required capability is missing, or the sample
    signature does not verify.  The original conclusion is retained; the record
    is not automatically treated as replayable.

Local signature fixture matrix
------------------------------

The matrix below is generated from ``tests/data/key_verify_signature.json``
and the explicitly detected local capabilities.  ML-DSA rows depend on a
``cryptography`` build with ML-DSA support; without that capability they are
``historical_only`` with code ``missing_capability``.

.. code-block:: text

    | keytype | scheme | replay scope | records | capabilities | public material | samples | testimony | details |
    |---|---|---|---|---|---|---|---|---|
    | ecdsa | ecdsa-sha2-nistp256 | replayable | 1 | cryptography | embedded | verified |  | replayable |
    | ecdsa | ecdsa-sha2-nistp384 | replayable | 1 | cryptography | embedded | verified |  | replayable |
    | ecdsa | ecdsa-sha2-nistp521 | replayable | 1 | cryptography | embedded | verified |  | replayable |
    | ecdsa-sha2-nistp256 | ecdsa-sha2-nistp256 | replayable | 1 | cryptography | embedded | verified |  | replayable |
    | ecdsa-sha2-nistp384 | ecdsa-sha2-nistp384 | replayable | 1 | cryptography | embedded | verified |  | replayable |
    | ecdsa-sha2-nistp521 | ecdsa-sha2-nistp521 | replayable | 1 | cryptography | embedded | verified |  | replayable |
    | ed25519 | ed25519 | replayable | 1 | ed25519 | embedded | verified |  | replayable |
    | ml-dsa | ml-dsa-44/1 | replayable | 1 | mldsa | file:tests/data/pems/mldsa44_public.pem | verified |  | replayable |
    | ml-dsa | ml-dsa-65/1 | replayable | 1 | mldsa | file:tests/data/pems/mldsa65_public.pem | verified |  | replayable |
    | ml-dsa | ml-dsa-87/1 | replayable | 1 | mldsa | file:tests/data/pems/mldsa87_public.pem | verified |  | replayable |
    | rsa | rsa-pkcs1v15-sha224 | historical_only | 1 | cryptography | embedded | not_provided |  | unsupported_pair |
    | rsa | rsa-pkcs1v15-sha256 | replayable | 1 | cryptography | embedded | verified |  | replayable |
    | rsa | rsa-pkcs1v15-sha384 | replayable | 1 | cryptography | embedded | verified |  | replayable |
    | rsa | rsa-pkcs1v15-sha512 | replayable | 1 | cryptography | embedded | verified |  | replayable |
    | rsa | rsassa-pss-sha224 | historical_only | 1 | cryptography | embedded | not_provided |  | unsupported_pair |
    | rsa | rsassa-pss-sha256 | replayable | 2 | cryptography | embedded | verified | Test sig with max salt length (briefly available in v0.24.0) | replayable |
    | rsa | rsassa-pss-sha384 | replayable | 1 | cryptography | embedded | verified |  | replayable |
    | rsa | rsassa-pss-sha512 | replayable | 1 | cryptography | embedded | verified |  | replayable |

Record counts: ``replayable=17``, ``needs_public_material=0``,
``historical_only=2``.  The two SHA-224 rows are historical because they are
not in the default verification registry; they can be enabled explicitly by
adding the pairs to ``VerificationCapabilities.supported_pairs``.

``ReplayScopeMatrix.testimony_by_scheme()`` returns the same annotations keyed
by scheme name, so callers that group records differently do not lose the
external testimony.

Historical-record examples
--------------------------

These records contain only the algorithm family and signature context.  None of
them is automatically replayable: supported pairs need public material, while
unsupported pairs retain their historical conclusion.

.. code-block:: text

    | keytype | scheme | replay scope | records | capabilities | public material | samples | testimony | details |
    |---|---|---|---|---|---|---|---|---|
    | ecdsa-sha2-nistp256 | ecdsa-sha2-nistp256 | needs_public_material | 1 | cryptography | missing | not_provided | legacy key type retained from the old verifier | missing_public_material |
    | rsa | rsa-pss-sha1 | historical_only | 1 | cryptography | missing | not_provided |  | unsupported_pair |
    | rsa | rsassa-pss-sha224 | historical_only | 1 | cryptography | missing | not_provided |  | unsupported_pair |
    | rsa | rsassa-pss-sha256 | needs_public_material | 1 | cryptography | missing | not_provided |  | missing_public_material |

Use ``VerificationAdapter.verify()`` when the application wants to verify and
reject non-replayable records.  It raises ``ValueError`` for a record whose
status is not ``replayable`` and otherwise delegates to
``Key.verify_signature()``.

Regenerate the matrix with::

    python -m tests.check_verification_scope
