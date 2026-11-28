Trust-store migration ledger
============================

PyJKS includes an offline ledger for ordered Java trust-store releases. It
answers three questions without connecting to a running service:

* Which generation still covers every trust anchor that an active approval
  says must remain trusted?
* What is the shortest executable rollback path to that generation?
* If a generation is skipped, which still-approved trust anchor is lost?

The ledger reads local JKS, JCEKS, BKS, and UBER files, JSON manifests, and
JSON approval records. It never opens a socket, runs ``keytool``, or writes to
a live deployment.


Ledger manifest
---------------

Generations are listed in release order. Every generation must name its
predecessor explicitly with ``depends_on``; the chain must be linear. This
makes a skipped generation visible instead of looking like ordinary history.

.. code-block:: json

    {
      "ledger_version": 1,
      "name": "payments-trust-rollout",
      "current": "g2",
      "paused_after": "g1",
      "approvals_file": "approvals.json",
      "generations": [
        {"id": "g0", "depends_on": null, "store": "g0.jks", "store_type": "jks",
         "store_password_env": "TRUST_G0_PASSWORD"},
        {"id": "g1", "depends_on": "g0", "store": "g1.jks", "store_type": "jks",
         "store_password_env": "TRUST_G1_PASSWORD"},
        {"id": "g2", "depends_on": "g1", "store": "g2.jks", "store_type": "jks",
         "store_password_env": "TRUST_G2_PASSWORD"}
      ]
    }

``store_password_env`` is preferred. ``store_password`` is accepted for
fixtures and local testing, but it places a secret in the manifest. Passwords
are never included in reports. ``paused_after`` is informational and records
where a release queue was paused.


Approvals
---------

An approval records why a public certificate still needs to be trusted. Only
``approved`` records inside their validity window become required anchors.
Pending, revoked, and expired records are reported as ignored.

.. code-block:: json

    {
      "approvals": [
        {
          "id": "legacy-clients-root",
          "status": "approved",
          "certificate_sha256": "c6f621a467cc9ea9e802a3aefd2f716d3b8143eabf0a007909772d796a60b80d",
          "generation": "g1",
          "alias": "legacy-root",
          "scope": "legacy-clients",
          "valid_from": "2026-01-01T00:00:00Z",
          "valid_until": "2030-01-01T00:00:00Z"
        }
      ]
    }

``certificate_sha256`` is the SHA-256 of the DER certificate. Colon-separated
fingerprints copied from ``keytool`` or OpenSSL are accepted. If an approval
references a certificate that cannot be found, the ledger keeps that
fingerprint as required and reports a missing condition rather than assuming
the trust can be dropped.


Commands
--------

.. code-block:: console

    $ python -m jks.migration audit --ledger ledger.json
    $ python -m jks.migration plan  --ledger ledger.json
    $ python -m jks.migration verify --ledger ledger.json --generation g1

All commands accept ``--json`` and ``--now``. ``--now`` makes approval expiry
deterministic in tests. ``plan`` accepts ``--to`` to test a specific target and
``--destination`` to emit copy commands; the commands are printed, never
executed. Stores whose integrity could not be checked block a plan unless
``--allow-unverified`` is supplied explicitly; a store whose integrity check
actually failed still blocks the plan.

Exit codes are ``0`` for a ready/no-op plan or successful verification, ``2``
for a blocked plan or failed verification, and ``1`` for an invalid manifest.


Fixture result
--------------

``tests/keystores/migration`` contains three tiny trust stores and fixture
approvals:

* ``g0`` trusts the legacy root only.
* ``g1`` trusts the legacy root and the client root.
* ``g2`` trusts only a future root.
* Active approvals require the legacy root and the client root.
* The future-root approval is pending or expired and is ignored.

The current generation is therefore ``g2``, which has dropped both required
anchors. The latest covering generation is ``g1``, so the plan is a one-step
rollback from ``g2`` to ``g1``. Rolling back past ``g1`` to ``g0`` is blocked:
the audit shows that skipping ``g1`` would drop the client root, whose active
approval is ``client-root-still-needed``. This is the concrete skip-loss proof
the three stores provide.

Regenerate the fixtures with::

    python tests/fixtures/make_migration_fixtures.py


Security notes
--------------

* Only trusted-certificate entries count as trust anchors. Public certificates
  embedded in private-key chains are not silently promoted to trust anchors.
* Private and secret keys are never decrypted: stores are loaded with
  ``try_decrypt_keys=False``.
* Reports contain certificate fingerprints and aliases, not certificate bytes
  or passwords.
* Fingerprint equality is exact DER equality. A cross-signed or re-encoded
  variant of the same subject is a different trust anchor and is reported as
  such.
* The ledger proves what the supplied approvals and stores say. It does not
  discover clients or prove that a real client trusts a certificate.
