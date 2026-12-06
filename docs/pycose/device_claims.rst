Device Claim Responsibility Routing
====================================

The pycose.device_claims layer implements offline verification and routing
for a device factory that places maintenance and observation declarations in
COSE_Sign messages. It sits above the existing COSE signature implementation
and does not change message encoding.

Each COSE signature is evaluated independently. The caller supplies a local
key policy keyed by COSE KID, and every signer receives its own external
associated data. The report records the exact signer index, KID, protected
purpose, device number, signature result, policy decision, route, and reason
codes.

Header and payload contract
---------------------------

The authoritative role is read from a protected header, preferring the signer
protected header and then the message protected header:

- claim-purpose: maintenance or observation. Aliases such as device-claim-purpose
  and Chinese role text are accepted.
- device-id: the shared device number. A signed JSON or CBOR payload field such
  as device_id is used as a fallback and checked against a header value when
  both are present.
- KID selects the trusted local SignerPolicy. Message-embedded keys are never
  used as trust anchors.
- route-hint in an unprotected header is only a routing suggestion. A hint that
  disagrees with the protected role produces ROUTE_HINT_MISMATCH but cannot
  change the authorized route.

A maintenance-publishing key can be configured with allowed_purposes containing
only maintenance. A signature made by that key over an observation role can
still be cryptographically valid, but the policy decision rejects it and the
claim is quarantined.

Routing and release gate
------------------------

Valid observation signers are stored in the observation directory for their
device. They never create maintenance authorization. A repair action is published
only after at least one independently verified maintenance claim for the same
device has been ingested. Adding the maintenance claim does not remove or
invalidate existing observation records.

The in-memory DeviceClaimService can optionally persist each routed record as
JSON under observation/, maintenance/, or quarantine/ and append published
actions to maintenance-actions.jsonl.

Example
-------

.. code-block:: python

    from pycose.device_claims import DeviceClaimPolicy, DeviceClaimService, SignerPolicy

    policy = DeviceClaimPolicy([
        SignerPolicy(
            maintenance_public_key,
            allowed_purposes=frozenset({"maintenance"}),
            principal_id="maintenance-publisher",
        )
    ])
    service = DeviceClaimService(policy, directory="/var/lib/device-claims")

    report = service.ingest(
        cose_sign_bytes,
        aad_by_signer={0: maintenance_external_aad},
    )
    print(report.responsibility_matrix())

    action = service.publish_maintenance_action(
        "DEV-2026-018",
        "publish-firmware-3.2",
        details={"ticket": "MT-018"},
    )

The complete synthetic multi-signer, AAD, policy-rejection, routing, and gate
sequence is covered by tests/test_device_claims.py.

API
---

.. automodule:: pycose.device_claims
    :members:
    :show-inheritance:

