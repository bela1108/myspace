Certificate impact inventory
============================

.. py:module:: jks.inventory

The impact inventory provides a read-only view of public certificates across
deployment batches. It computes SHA-256 public digests and joins each batch to
the replacement certificates approved for that batch.

Approval mappings are keyed by batch ID. As a result, two regions may contain
the same public certificate while retaining independent replacement decisions.

.. code-block:: python

    import hashlib
    import jks

    east_store = jks.KeyStore.load("east.jks", "changeit")
    west_store = jks.KeyStore.load("west.jks", "changeit")
    replacement = open("replacement.der", "rb").read()

    batches = [
        jks.DeploymentBatch("east", "east-region", east_store),
        jks.DeploymentBatch("west", "west-region", west_store),
    ]
    approvals = {
        "east": {
            hashlib.sha256(east_store.certs["shared"].cert).hexdigest(): replacement,
        }
    }

    inventory = jks.build_impact_inventory(batches, approvals)
    for impact in inventory:
        print(impact.batch_id, impact.public_digest, impact.approved_replacement_digest)

.. autoclass:: DeploymentBatch
    :members:
    :show-inheritance:

.. autoclass:: CertificateImpact
    :members:
    :show-inheritance:

.. autoclass:: ImpactInventory
    :members:
    :show-inheritance:

.. autofunction:: build_impact_inventory
