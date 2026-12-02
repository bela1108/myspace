Actor identity resolution
=========================

Auditlog never rewrites historical ``LogEntry`` rows or their ``actor`` foreign keys. The identity resolver
below provides a read-only way to interpret an old actor at a specific investigation date using a
business-provided list of identity revisions.

Identity revisions use half-open validity periods: ``valid_from`` is inclusive and ``valid_to`` is exclusive. This
makes adjacent periods deterministic at the correction boundary.

.. code-block:: python

    from auditlog.identity import resolve_log_entry_actor

    revisions = [
        {
            "user_id": 1,
            "employee_id": "E-100",
            "display_name": "Li Wen",
            "valid_from": "2025-01-01T00:00:00Z",
            "valid_to": "2025-06-01T00:00:00Z",
        },
        {
            "user_id": 2,
            "employee_id": "E-100",
            "display_name": "Li Wen",
            "valid_from": "2025-06-01T00:00:00Z",
            "valid_to": None,
        },
    ]

    result = resolve_log_entry_actor(
        log_entry=entry,
        revisions=revisions,
        query_at="2025-06-02T00:00:00Z",
        identifier="E-100",
    )

The result contains:

- ``status``: ``resolved``, ``conflicting``, ``ambiguous`` or ``unresolved``.
- ``identity``: the highest-priority candidate when a deterministic choice exists.
- ``candidates``: every supported candidate with its ordered evidence.
- ``evidence``: all evidence extracted from the original log entry without modifying it.
- ``conflicts``: evidence supporting candidates other than the selected identity.

``conflicting`` means the evidence points to more than one person, but the priorities select one answer.
``ambiguous`` means two candidates share the highest priority and no responsible person should be selected
automatically. An old actor foreign key remains evidence even when the referenced user has been deleted.

.. automodule:: auditlog.identity
    :members:
