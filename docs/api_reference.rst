:orphan:

.. _`api-reference`:

API Reference
=============

.. autoclass:: pluggy.PluginManager
    :members:

.. autoclass:: pluggy.PluginValidationError
    :show-inheritance:
    :members:

.. autodecorator:: pluggy.HookspecMarker

.. autodecorator:: pluggy.HookimplMarker

.. autoclass:: pluggy.HookRelay()
    :members:

    .. data:: <hook name>

        :type: HookCaller

        The caller for the hook with the given name.

.. autoclass:: pluggy.HookCaller()
    :members:
    :special-members: __call__

.. autoclass:: pluggy.HookCallError()
    :show-inheritance:
    :members:

.. autoclass:: pluggy.Result()
    :show-inheritance:
    :members:

.. autoclass:: pluggy.HookImpl()
    :members:

Capability Approval Constraints
-------------------------------

The optional capability constraint is opt-in: construct a
:class:`~pluggy.PluginManager` with a :class:`~pluggy.CapabilityPolicy`
(or call :meth:`~pluggy.PluginManager.attach_capability_policy`) and
register approvals for the implementations allowed to receive sensitive
parameter projections. A manager without a policy keeps the historical
behavior exactly.

.. autoclass:: pluggy.CapabilityPolicy
    :members:

.. autoclass:: pluggy.CapabilityGrant
    :members:

.. autoclass:: pluggy.CapabilityDecision
    :members:

.. autoclass:: pluggy.CapabilityAuditEntry
    :members:

.. autoclass:: pluggy.ApprovalSnapshot
    :members:

.. autoclass:: pluggy.CapabilityRecursionError
    :members:

.. autoclass:: pluggy.HookspecOpts()
    :show-inheritance:
    :members:

.. autoclass:: pluggy.HookimplOpts()
    :show-inheritance:
    :members:


Warnings
--------

Custom warnings generated in some situations such as improper usage or deprecated features.

.. autoclass:: pluggy.PluggyWarning()
    :show-inheritance:

.. autoclass:: pluggy.PluggyTeardownRaisedWarning()
    :show-inheritance:
