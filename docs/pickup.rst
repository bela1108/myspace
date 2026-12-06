.. module:: itsdangerous.pickup

Pickup Codes and Cancellation Ledger
====================================

A timestamped signature proves that a pickup token was signed and that its
payload has not changed. It does not prove that the pickup is still the one
currently allowed for a shipment. A contact may cancel a pickup and issue a
new one while an old email still displays the previous link.

The pickup helpers keep those two facts separate:

-   :class:`PickupCodec` signs and verifies :class:`PickupCode` payloads using
    :class:`~itsdangerous.timed.TimedSerializer`. Older signers can be listed
    as ``fallback_signers`` so tokens made with a previous algorithm remain
    verifiable.
-   :class:`PickupLedger` records a local generation per shipment, the
    currently allowed pickup, explicit cancellations, and an event log.
-   :class:`PickupService` combines both. :meth:`PickupService.verify` only
    reports signature and age facts. :meth:`PickupService.redeem` also checks
    that the code is exactly the current allowed generation.

Issue, cancel, and reissue
--------------------------

.. code-block:: python

    from itsdangerous import PickupCodec, PickupService

    service = PickupService(PickupCodec("secret-key"))
    old = service.issue("SHIP-1", short_code="OLD111")
    service.cancel("SHIP-1")
    new = service.reissue("SHIP-1", short_code="NEW222")

Both tokens still pass signature verification. Only the new generation is
allowed to release the shipment:

.. code-block:: python

    assert service.verify(old.token).signature_valid
    assert service.verify(new.token).signature_valid

    old_result = service.redeem(old.token)
    assert old_result.signature_valid
    assert not old_result.ledger_accepted

    new_result = service.redeem(new.token)
    assert new_result.ledger_accepted

Duplicate delivery and replay
-----------------------------

Pass a stable ``event_id`` when the same logical issue, cancel, or redemption
event can arrive more than once. Replaying that event id is idempotent and
does not advance the generation or record another pickup. A second, distinct
redemption attempt with the same token is rejected because the pickup has
already been redeemed.

Inspecting the ledger
---------------------

:meth:`PickupLedger.snapshot` exposes the current generation, every recorded
entry and its status, and the ordered event log. Statuses are ``allowed``,
``cancelled``, ``superseded``, and ``redeemed``. This makes a cancellation
traceable even after a later generation has been issued.

.. autoclass:: PickupCode
    :members:

.. autoclass:: PickupCodec
    :members:

.. autoclass:: PickupLedger
    :members:

.. autoclass:: PickupService
    :members:

.. autoclass:: PickupEntry
    :members:

.. autoclass:: PickupEvent
    :members:

.. autoclass:: PickupVerification
    :members:

.. autoclass:: PickupDecision
    :members:

.. autoclass:: IssuedPickup
    :members:

.. autoclass:: PickupEventResult
    :members:

.. autoclass:: PickupLedgerDecision
    :members:

.. autoclass:: ShipmentSnapshot
    :members:

.. autoclass:: PickupLedgerError
