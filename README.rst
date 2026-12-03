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

Public verification views
-------------------------

When signed internal materials are handed to external customers, the
signedjson.public_view module builds an offline, marked public view from a
named purpose list.  Each purpose list classifies dotted payload paths as
reveal (released verbatim as original facts), summarize (replaced by a
SHA-256 digest commitment, optionally with a prose summary) or omit
(removed).  The same list can drop internal signer blocks, for example an
internal archive signer, from the embedded original signatures.

The view is itself a standard signedjson object signed offline by the
publishing organisation key, so verify_signed_json keeps working and
verify_public_view returns a structured scope report.  The report clearly
separates paths that remain independently verifiable original facts from
paths that are only summary commitments, and records the status of every
view and embedded original signature.  Passing the original source object
to verify_public_view additionally checks the source digest binding, the
summary digests, the faithful projection and the original signatures on the
internal audit side.  Every view carries the signedjson.public-view marker,
so a redacted projection can never be presented as the original signed
object.

.. code:: python

    from signedjson.key import generate_signing_key, get_verify_key
    from signedjson.public_view import purpose_list, create_public_view, verify_public_view

    org_key = generate_signing_key("k2026")
    policy = purpose_list(
        "external_customer",
        reveal=["case_id", "result", "facts.entity_name"],
        summarize=["business_note"],
        omit=["archive.clerk"],
        hide_signers=["internal-archive"],
    )
    view = create_public_view(source_object, policy, "org-audit", org_key)

    report = verify_public_view(view, {"org-audit": get_verify_key(org_key)})
    assert report.valid
    print(report.verifiable_paths, report.summary_paths, report.withheld_paths)

The offline command line covers generation and public verification:

.. code:: bash

    python -m signedjson.public_view build --source source.json --policy policy.json --signing-key org.key --signer-name org-audit --output public-view.json

    python -m signedjson.public_view verify --view public-view.json --verify-key org-audit=org-verify.key --format text

tests/test_public_view.py exercises the exact public verification scope with
two local signers (the organisation and an internal archive signer) and two
purpose lists (customer delivery and a strict contract-renewal list).


