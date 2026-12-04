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


Merging signature checks
------------------------

When several archive stations sign the same material, the handoff procedure
merges their ``signatures`` blocks.  Names are not stable identity: a
department rename can leave historical and current signer names in
circulation, and two organisations can coincidentally use the same key id
(for example ``ed25519:demo``) while owning different keys.

The ``signedjson.merge`` module adds an explicit, auditable merge check.  Pass
the station packages as ``(source, document)`` pairs,
``MaterialInput(source, document)`` bundles, ``{'source', 'document'}``
mappings, or plain signed documents (with parallel ``sources``), together with
an organisation identity map and an optional key registry:

.. code:: python

    from signedjson.merge import IdentityMap, KeyRegistry, MaterialInput, merge_signatures

    identity_map = IdentityMap({"江城市档案局": "江城市档案馆"})

    registry = KeyRegistry()
    registry.add("江城市档案局", "ed25519:demo", old_verify_key)
    registry.add("江城市档案馆", "ed25519:demo", current_verify_key)
    registry.add("江城市方志馆", "ed25519:demo", other_verify_key)

    result = merge_signatures(
        [
            MaterialInput("station-a", signed_with_historical_name),
            MaterialInput("station-b", signed_with_current_name_and_other_org),
        ],
        identity_map=identity_map,
        key_registry=registry,
    )

    report = result.report
    print(report.render_text())
    report.to_dict()              # JSON-serializable, verifiable check results
    result.signatures             # lossless merge under the original names
    result.canonical_signatures   # merge keyed by canonical organisation

The report gives checkable results for every extracted signature entry:

* organisation identity mapping (historical/alias name to canonical name);
* duplicate testimonies (same canonical organisation, same key fingerprint
  and same protected content/version);
* ``same_key_id_different_identity`` findings when one key id label is used by
  distinct keys/organisations -- those testimonies are always retained;
* ``document_version_mismatch`` findings when one material id arrives in
  different document versions;
* signature verification failures when a key registry is supplied.

``sign_json`` keeps its original call signature and semantics; the merge
check is purely additive.  ``tests/test_merge.py`` builds two material groups
with deterministic local demo keys: the renamed organisation at the same
version is recognised as a duplicate, while another organisation sharing the
``ed25519:demo`` key name is preserved.


