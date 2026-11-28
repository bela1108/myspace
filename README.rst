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

Product-scoped approvals
------------------------

``signedjson.policy`` adds a local policy layer for release records.  A
trusted key can be limited to a set of products, and an approval can be
withdrawn for one product without changing the decision for any other
product.  The same key can therefore approve two products while only one is
revoked.

.. code:: python

    from signedjson.key import generate_signing_key, get_verify_key
    from signedjson.policy import ReleaseApprovalPolicy
    from signedjson.sign import sign_json

    key = generate_signing_key('test-2026')
    alpha = sign_json(
        {'record_id': 'a-1', 'department': 'test', 'product': 'alpha'},
        'test', key,
    )
    beta = sign_json(
        {'record_id': 'b-1', 'department': 'test', 'product': 'beta'},
        'test', key,
    )

    policy = ReleaseApprovalPolicy()
    policy.trust_key('test', get_verify_key(key), products=['alpha', 'beta'])
    policy.revoke('test', 'alpha', reason='security governance')

    report = policy.audit([alpha, beta])
    print(report.to_dict()['affected'])     # alpha only
    print(report.to_dict()['still_valid'])  # beta

``verify_signed_json`` also accepts ``scope`` and ``scope_field`` when a
caller only needs the scope check without the policy bookkeeping.  A scope can
be a product name, a collection of names, a callable, or an object exposing
``allows(record)``.

Legacy entries without a product scope, and records signed by old keys with
expiry metadata, are reported under ``manual_review`` rather than accepted or
silently revoked.  Run the built-in example to see the affected records and
manual-review entries:

.. code:: bash

    python -m signedjson.policy demo --output /tmp/signedjson-approvals

This writes ``release-records.json``, ``policy.json`` and
``audit-report.json``.  To audit an existing JSON record file, use
``python -m signedjson.policy audit`` with a policy file containing ``keys``
and ``revocations``.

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
