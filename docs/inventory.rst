.. module:: itsdangerous.inventory

Offline Credential Inventory
============================

When a device is retired, an operator may need to know which deployments
still accept its old signing material.  This is an offline operation: it
uses a locally generated sample and controlled deployment configurations,
and does not contact any deployment.

Signer and serializer configurations can record two pieces of inventory
metadata explicitly: ``issuer_instance`` identifies the instance that
issued the sample, and ``custodian_role`` identifies the role that holds
the signing material.  These tags are not included in the signature and
do not change the regular serializer behavior.

.. code-block:: python

    from itsdangerous import LocalSample, Serializer

    legacy = Serializer(
        "local-shared-key",
        salt="device-retirement",
        issuer_instance="legacy-signer-a",
        custodian_role="device-custodian",
    )
    current = Serializer(
        "local-current-key",
        salt="device-retirement",
        issuer_instance="current-signer-c",
        custodian_role="device-custodian",
    )

    sample = LocalSample.from_serializer(
        legacy,
        {"device_id": "device-17"},
        retired=True,
        device_id="device-17",
    )

Two independent facts are reported for each deployment:

-   ``signature_matches`` says whether the sample verifies with that
    deployment's signing material.
-   ``policy_accepted`` says whether the deployment's controlled
    acceptance policy allows the sample's retirement status and inventory
    tags.

Neither fact is inferred from the other.  A deployment can therefore have
``signature_matches=True`` and ``policy_accepted=False``, which means the
old credential is still cryptographically accepted even though policy no
longer allows the retired device.

.. code-block:: python

    from itsdangerous.inventory import DeploymentConfig, inspect_offline

    deployments = [
        DeploymentConfig("deployment-a", legacy, allow_retired_devices=True),
        DeploymentConfig("deployment-b", legacy, allow_retired_devices=False),
        DeploymentConfig("deployment-c", current, allow_retired_devices=False),
    ]
    report = inspect_offline(sample, deployments).to_dict()

    # deployment-a: signature_matches=True,  policy_accepted=True
    # deployment-b: signature_matches=True,  policy_accepted=False
    # deployment-c: signature_matches=False, policy_accepted=False

Deployment policy can also restrict ``accepted_issuer_instances`` and
``accepted_custodian_roles``.  The policy check is performed locally from
the sample's inventory metadata.  ``signature_matches`` is computed by
checking the raw signed value without deserializing its payload, so a
valid signature with an unreadable payload is still reported as a match.

API
---

.. autoclass:: LocalSample
    :members:

.. autoclass:: DeploymentConfig
    :members:

.. autoclass:: DeploymentFinding
    :members:

.. autoclass:: InventoryReport
    :members:

.. autoclass:: OfflineInventory
    :members:

.. autofunction:: inspect_offline

.. autofunction:: offline_report

.. autofunction:: verify_sample

.. autofunction:: signature_matches
