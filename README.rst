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


Material delivery approval tickets
----------------------------------

The ``signedjson.delivery`` helpers build request-bound approval tickets for
offline distribution.  The request id, material id, material digest, role and
optional delegated post are all protected by the issuer signature::

    from signedjson.delivery import (
        assess_ticket,
        create_delivery_request,
        export_ticket,
        issue_ticket,
        recover_tickets,
    )
    from signedjson.key import generate_signing_key, get_verify_key

    key = generate_signing_key("publisher")
    verify_key = get_verify_key(key)

    request_a = create_delivery_request(
        "material-42", "sha256:...", ("legal", "security")
    )
    request_b = create_delivery_request(
        "material-42", "sha256:...", ("legal",)
    )

    ticket_b = issue_ticket(request_b, "legal", "publisher", key)
    offline_copy = export_ticket(ticket_b)

    # B's signature is valid, but it does not approve A.
    assessment = assess_ticket(request_a, ticket_b, "publisher", verify_key)
    assert assessment.signature_valid
    assert not assessment.request_bound

    result_a = recover_tickets(
        request_a, [offline_copy], "publisher", verify_key
    )
    assert not result_a.approved
    assert result_a.missing_roles == ("legal", "security")

``recover_tickets`` counts exact duplicate deliveries once, reports missing
roles instead of raising, and rejects conflicts where different payloads
reuse the same ``ticket_id``.  Legacy tickets without ``type`` or ``version``
remain readable and verifiable; new tickets always carry the request binding
explicitly.

To perform the final merge signature, pass the recovery result through
``sign_approval_merge``.  A negative result can be signed too, and its record
contains ``approved: false`` and the missing roles.

