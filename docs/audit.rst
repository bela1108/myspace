.. _audit-projection:

Audit projections
================

On-call and compliance workflows often need to answer two questions about a
queued task without changing how the task runs:

* what triggered the job and what is its parameter structure;
* which fields a reviewer is allowed to see, and how financial fields are
  removed from the audit view while the executor still receives the original
  values.

``huey.audit`` provides an independent, read-only projection layer built
on top of Huey's own serialization (``huey.serializer.Serializer``) and
registration information (``huey.registry.Registry``).  It never deserializes
a message back into the execution path, never mutates serialized payloads or
the registry, and never wraps task functions.  The values passed to the
executed function are therefore exactly the values that were enqueued.

Projecting a message
--------------------

A projector can be bound to a Huey instance (so its serializer and registry
are reused) or used standalone with raw serialized blobs and a policy:

.. code-block:: python

    from huey import MemoryHuey
    from huey.audit import AuditProjector, AuditPolicy

    huey = MemoryHuey(results=True)

    @huey.task(name='billing.settle')
    def settle(**kwargs):
        return settle_payment(**kwargs)

    settle(order_ref='ORD-1', account_id='ACCT-1', amount=128.5,
           currency='CNY', region='east')

    raw = huey.storage.enqueued_items()[0]
    projector = AuditProjector(huey=huey,
                               policy=AuditPolicy(version='field-config-v1'))
    projection = projector.project_bytes(raw)

    projection.job_name            # serialized job identity
    projection.source              # alias path, registry match, callable
    projection.trigger['kind']     # enqueue / scheduled / periodic / chain
    projection.parameters          # projected args/kwargs + structure digest
    projection.fields              # per-field type, category and decision
    projection.access              # visibility manifest
    projection.chain               # followed on_complete successors
    projection.error_handlers      # followed on_error handlers

The projected keyword arguments replace redacted leaves with
``[REDACTED]`` while leaving operational fields untouched:

.. code-block:: python

    projection.parameters['kwargs']
    # {'order_ref': 'ORD-1', 'account_id': '[REDACTED]',
    #  'amount': '[REDACTED]', 'currency': '[REDACTED]', 'region': 'east'}

    # The original serialized message still contains the real values.
    message = huey.serializer.deserialize(raw)
    message.kwargs['amount']       # 128.5


Visibility before reading results
---------------------------------

The access manifest is computed from the serialized message and the field
policy alone, so permission decisions are available before the result
store is opened:

.. code-block:: python

    plan = projector.view_plan(raw)
    plan.can_view('kwargs.amount')     # False
    plan.can_view('kwargs.order_ref')  # True
    plan.redacted_categories           # ['financial']

A policy with ``allow_result_read=False`` makes
``AuditProjector.read_result`` raise ``AuditAccessDenied`` instead of
touching the result store.  When a result (or a Huey ``Error`` metadata
payload) is projected, the same category rules are applied recursively, and
failure text and tracebacks are masked for assigned sensitive fields,
captured literal values and card-like digit runs.


Aliases, chains and failures
----------------------------

Observed job names can be resolved through an explicit alias map, including
chained aliases, and then against the live registry:

.. code-block:: python

    canonical = huey._registry.task_to_string(settle.task_class)
    projector = AuditProjector(
        huey=huey,
        aliases={'duty.settle': canonical, 'ops.ingest': 'duty.settle'})

The projection walks the serialized message tree and flattens every
``on_complete`` successor, ``on_error`` handler and chord callback into
ordered lists with edge kind, depth and parent task id.  Failure formatting
matches Huey's own error shape (``error``, ``traceback``, ``task_id``,
``retries`` produced by ``Huey.build_error_result``) and is redaction-aware:

.. code-block:: python

    failure = projector.read_result(task_id, projection=projection)
    failure.error        # metadata error with sensitive text masked
    failure.traceback    # formatted traceback with sensitive lines masked


Two parameter structures, one job name
--------------------------------------

The same job name can carry different parameter structures (for example two
producers or schema generations).  Structure profiling is per message: field
names are combined with the registered function signature when available,
value types are recorded and a stable ``schema_digest`` is computed from the
structural shape.  ``AuditReport.job_views`` groups messages by job name and
lists every distinct structure with its field categories and redaction
counts, so reports show that one job exposes different category sets.


Versioned evidence
------------------

Every projection document carries ``projection_version`` (the projection
schema) and ``field_config_version`` (the field configuration that produced
it).  Bump ``FieldConfig.version`` or ``AuditPolicy.version`` when the field
vocabulary or visibility rules change; only reports produced afterwards use
the new configuration.  The append-only ``AuditEvidenceLedger`` stores
self-contained JSONL records, so historical evidence keeps the versions it
was created with and is never rewritten by a configuration change:

.. code-block:: python

    ledger = AuditEvidenceLedger('evidence.jsonl')
    ledger.record(projection_v1)   # field_config_version='field-config-v1'
    ledger.record(projection_v2)   # field_config_version='field-config-v2'
    AuditEvidenceLedger('evidence.jsonl').records[0]['field_config_version']
    # 'field-config-v1'


Command line
------------

Serialized message blobs (the bytes returned by ``Huey.serialize_task`` or
``storage.enqueued_items``) can be projected directly:

.. code-block:: shell

    python -m huey.audit msg-0.blob msg-1.blob \
        --aliases aliases.json --config-version field-config-v1 \
        --output audit-report.json

The JSON report contains the projection documents, per-job structure views
and any scan errors.  The module also exposes functional helpers
``project_message``, ``project_bytes``, ``format_failure`` and
``audit_queue``, plus compatibility aliases such as ``AuditView``,
``VisibilityPolicy`` and ``EvidenceStore``.

API reference
-------------

.. automodule:: huey.audit
    :members:
    :show-inheritance:

