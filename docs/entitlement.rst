.. module:: itsdangerous.entitlement

Versioned Download Entitlements
===============================

:class:`~itsdangerous.timed.TimedSerializer` checks one age against one clock. Archive
download tickets often need two independent time rules: a validity window
measured from issuance, and a fixed sunset date after which the whole
feature is offline. The two rules may be evaluated with different
business clocks.

:class:`EntitlementSerializer` builds on the timed serializer and pins
the policy used at issuance into each ticket. A ticket records its
``policy_version``, ``valid_for`` window, and ``sunset_at``. Validation
uses those pinned values and only lets the current policy tighten them,
so a later, more generous policy never makes an already expired ticket
valid again.

.. code-block:: python

    from itsdangerous import EntitlementSerializer, ManualClock, ValidityPolicy

    clock = ManualClock("2026-01-01T00:00:00+00:00")
    policy = ValidityPolicy(
        version=1,
        valid_for=30 * 86400,
        sunset_at="2026-02-01T00:00:00+00:00",
    )
    s = EntitlementSerializer("secret-key", policy=policy, clock=clock)
    ticket = s.dumps({"archive": "report.tar"})

    data = s.loads(ticket)
    audit = s.audit(ticket)

``loads`` raises :class:`~itsdangerous.exc.EntitlementExpired` for both a
natural expiration and a full sunset. The two states remain distinct in
:class:`EntitlementAudit` through ``status``, ``natural_expired`` and
``sunset_reached``. The exception only exposes the stable caller-facing
:class:`~itsdangerous.exc.RejectionCategory`.

Policy versions are immutable. Registering the same version again with
different limits raises ``ValueError``; a ticket whose embedded
snapshot no longer matches its registered version is rejected rather than
reinterpreted.

Historical plain tokens produced by
:class:`~itsdangerous.timed.TimedSerializer` have no
policy snapshot. ``loads`` is the explicit upgrade entry point: it
evaluates them against the current policy (or ``legacy_policy``) by
default. Pass ``upgrade_legacy=False`` to reject them. The audit record
marks this with ``legacy`` and ``upgraded``.

.. autoclass:: ValidityPolicy

.. autoclass:: PolicyBounds

.. autoclass:: EntitlementAudit
    :members:

.. autoclass:: AuditStatus
    :members:

.. autoclass:: ManualClock
    :members:

.. autoclass:: EntitlementSerializer
    :members: dumps, loads, audit, loads_unsafe
