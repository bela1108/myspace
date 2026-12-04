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

.. autoclass:: pluggy.HookspecOpts()
    :show-inheritance:
    :members:

.. autoclass:: pluggy.HookimplOpts()
    :show-inheritance:
    :members:


Parameter Commitment Tracing
----------------------------

Optional, opt-in review tracing for the named parameters carried by a hook
call. Attach ParameterCommitmentAuditor to a PluginManager; every tracked call
then yields a CommitmentReport that keeps the pre-call view, the declared
allowed transformations and the post-call view apart and records, for each
committed parameter, the ordered stages at which its value changed. The
instrumentation runs the real hook and wrapper chain, so ordinary
implementations, new-style wrappers, old-style hookwrappers and
tryfirst/trylast ordering are preserved. Plain mappings and ordinary objects
work without any commitment object.

.. autoclass:: pluggy.ParameterCommitmentAuditor
    :members:

.. autoclass:: pluggy.ParameterCommitment
    :members:

.. autoclass:: pluggy.CommitmentReport
    :members:

.. autoclass:: pluggy.ParameterView
    :members:

.. autoclass:: pluggy.StageRecord
    :members:

.. autoclass:: pluggy.ParameterTrace
    :members:

.. autoclass:: pluggy.ParameterChange
    :members:

.. autoclass:: pluggy.TransformDeclaration
    :members:

.. autoclass:: pluggy.TransformDeclarationSet
    :members:

.. autoclass:: pluggy.CommittedParameters
    :members:

.. autoclass:: pluggy.TransformKind
    :members:


Warnings
--------

Custom warnings generated in some situations such as improper usage or deprecated features.

.. autoclass:: pluggy.PluggyWarning()
    :show-inheritance:

.. autoclass:: pluggy.PluggyTeardownRaisedWarning()
    :show-inheritance:
