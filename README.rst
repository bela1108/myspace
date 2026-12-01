Signed JSON
===========

.. image:: https://img.shields.io/pypi/v/signedjson.svg
    :target: https://pypi.python.org/pypi/signedjson/
    :alt: Latest Version

.. image:: https://img.shields.io/travis/matrix-org/python-signedjson.svg
   :target: https://travis-ci.org/matrix-org/python-signedjson


Signs JSON objects with ED25519 signatures.


Features
--------

* More than one entity can sign the same object.
* Each entity can sign the object with more than one key making it easier to
  rotate keys
* ED25519 can be replaced with a different algorithm.
* Unprotected data can be added to the object under the ``"unsigned"`` key.


Installing
----------

.. code:: bash

   pip install signedjson

Using
-----

.. code:: python

    from signedjson.key import generate_signing_key, get_verify_key
    from signedjson.sign import (
        sign_json, verify_signed_json, SignatureVerifyException
    )

    signing_key = generate_signing_key('zxcvb')
    signed_json = sign_json({'my_key': 'my_data'}, 'Alice', signing_key)

    verify_key = get_verify_key(signing_key)

    try:
        verify_signed_json(signed_json, 'Alice', verify_key)
        print 'Signature is valid'
    except SignatureVerifyException:
        print 'Signature is invalid'

Format
------

.. code:: json

    {
        "<protected_name>": "<protected_value>",
        "signatures": {
            "<entity_name>": {
                "ed25519:<key_id>": "<unpadded_base64_signature>"
            }
        },
        "unsigned": {
            "<unprotected_name>": "<unprotected_value>",
        }
    }


Offline correction recomputation
--------------------------------

``signedjson.correction`` adds an optional, offline-only review layer for
facts which are corrected by a signed follow-up document.  It does not change
``sign_json`` or ``verify_signed_json`` and never fetches keys or other data.
The caller supplies local verification keys, the original signed fact and the
signed correction.

.. code:: python

    from signedjson.correction import ApprovalContract, recompute_offline

    contract = ApprovalContract(
        required_roles=("trading", "operations"),
        min_signers=2,
    )
    result = recompute_offline(original, correction, verify_keys, contract)

    print(result.status)                 # approved / pending / invalid
    print(result.signature_integrity)    # cryptographic result only
    print(result.approved_declarations)  # explicit, verified fact scope

A correction has the following protected shape::

    {
        "fact": {
            "id": "shipment-42",
            "revision": 2,
            "declarations": {"shipment.route": "rail"},
            "corrects": {
                "id": "shipment-42",
                "revision": 1,
                "digest": "sha256:...",
                "declarations": ["shipment.route"]
            }
        },
        "approvals": {
            "alice": {
                "roles": ["trading", "operations"],
                "declarations": ["shipment.route"]
            }
        },
        "signatures": {}
    }

``fact.corrects`` retains the link to the original revision and its protected
content digest.  The returned result keeps references to both input documents,
so the original is never replaced by the correction.

Signature checks and approval scope are intentionally separate.  A valid
signature with no ``approvals`` entry, an empty scope, or a scope outside the
declared correction does not approve anything.  Only signatures which verify
with a supplied local key and which have an explicit in-scope approval count.

Roles and signers are counted separately.  A signer listed with both
``"trading"`` and ``"operations"`` covers both required roles but counts as
one distinct signer towards ``min_signers``.  The contract therefore decides
whether a dual-role signer is sufficient on its own.

The result exposes the detailed ``original_signature_checks`` and
``correction_signature_checks``, the per-signer ``signature_valid`` and
``scope_valid`` flags, ``relationship`` issues, and the contract's
``missing_roles``, ``missing_signers`` and ``missing_declarations``.  A
cryptographic or relationship failure yields ``"invalid"``; a well-formed
document which merely lacks approvals yields ``"pending"``.

Two deterministic fixtures are included for review:

* ``tests/fixtures/correction_approved.json`` meets a contract requiring both
  trading and operations roles and two distinct signers.
* ``tests/fixtures/correction_pending.json`` has the same valid fact scope and
  dual-role signer, but is one distinct signer short.  Against the one-signer
  contract it is approved, demonstrating that counting is contract-driven.

The fixtures use ``tests/fixtures/local_fact_original.json`` as the retained
original and ``tests/fixtures/correction_verify_keys.json`` as the local
verification key ring.


