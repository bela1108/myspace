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




Field-category claim authorization (optional)
--------------------------------------------

The signing format and the sign_json / verify_signed_json API are unchanged.
The optional signedjson.claims layer adds claim-based authorization for
checklists whose items declare a field category (for example packaging or
license) and a scope (for example a product line).

Every conclusion first verifies the existing Ed25519 signatures with
verify_signed_json, then applies a compliance AuthorizationRegistry of Grant
records and scoped Revocation records through a frozen AuthorizationView.  The
same signed JSON document can therefore be evaluated against the
publication-time policy snapshot (the release proof) and against a later
snapshot that contains a scoped revocation (current re-review).  Multi-role
signatures, composite fields declaring several categories and unknown business
categories all produce explicit per-category statuses.

Example::

    from signedjson.claims import (
        AuthorizationRegistry, KeyRing, evaluate_claims,
        MODE_PUBLICATION_PROOF, MODE_CURRENT_REVIEW,
    )
    from signedjson.key import get_verify_key

    key_ring = KeyRing().register("supplier-a", get_verify_key(signing_key_a))
    registry = AuthorizationRegistry(known_categories=["packaging", "license"])
    registry.add_grant("supplier-a", "packaging", {"product_line": "alpha"})

    publication = evaluate_claims(
        signed_json, key_ring, registry.snapshot(),
        mode=MODE_PUBLICATION_PROOF,
    )

    registry.revoke(
        "supplier-a", "packaging", {"product_line": "alpha"},
        revocation_id="REV-1",
    )
    current = evaluate_claims(
        signed_json, key_ring, registry.snapshot(),
        mode=MODE_CURRENT_REVIEW,
    )
    print(current.category_conclusions)

A runnable end-to-end proof with two checklist categories and two test keys is
in delivery/delivery_checklist.py (see delivery/README.md for the walkthrough
and the expected localized-revocation table).  Run it with::

    .venv/bin/python delivery/delivery_checklist.py
