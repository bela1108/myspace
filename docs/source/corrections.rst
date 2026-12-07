Label corrections (append-only)
===============================

Auditlog never rewrites the original LogEntry rows produced by the model
receivers. When a reviewer needs to correct an audited label (for example a
wrong value recorded in a label change), the correction is stored as a new,
append-only LogCorrection record linked to the exact original log version.

A correction is scoped by both:

* the object identity: content_type plus object_pk (and object_id for integer
  primary keys), copied from the original log entry; and
* the original log version: the original_log foreign key to the immutable
  LogEntry row that captured the original operation evidence.

The correction keeps a snapshot of the evidenced label (original_label) and the
raw changes (original_changes), the proposed corrected_label, and the mandatory
reason. The original evidence and the change reason are therefore always
retained together.

Models
------

auditlog.corrections.CorrectionBatch
    Groups the correction records submitted in one review pass (for example the
    ten objects corrected in a single batch). Its status is derived from the
    linked records: pending, partial (some records approved), completed (every
    record approved) or failed. A batch with unresolved records is never
    reported as completed.

auditlog.corrections.LogCorrection
    One append-only correction record. Its workflow status is pending (pending
    completion) or approved (approved and effective). Approval runs through
    the service layer inside a transaction; a rolled-back approval leaves the
    record pending.

Submitting and approving a batch
--------------------------------

Use auditlog.corrections.submit_batch to create a batch and process all items
with per-item savepoint isolation:

.. code-block:: python

    from auditlog.corrections import submit_batch

    result = submit_batch(
        [
            {
                "original_log": log_entry,
                "corrected_label": "Corrected label",
                "reason": "The recorded label did not match the operation evidence.",
            },
            # ... up to the objects of the review pass
        ],
        reviewer=request.user,
        note="Monthly label review",
    )

    result.all_succeeded       # False when any item failed
    result.succeeded           # corrections that became effective
    result.failed              # ItemResult entries with the error
    result.batch.status        # "partial" instead of "completed" on partial failure

For finer control, auditlog.corrections.create_batch only records the pending
requests and auditlog.corrections.process_batch approves them one by one. Each
item is processed in its own nested transaction, so a failure or a savepoint
rollback affects only that item; the other records still commit and the batch
aggregates are recomputed afterwards.

Nested rollback and resubmission
--------------------------------

Because auditlog.corrections.approve_correction opens a transaction, calling it
inside an outer transaction.atomic() creates a savepoint. If the nested block
raises, the approval write is rolled back and the correction stays pending
while earlier items in the outer transaction remain committed:

.. code-block:: python

    from django.db import transaction
    from auditlog.corrections import (
        create_batch,
        approve_correction,
        resubmit_correction,
    )

    with transaction.atomic():
        batch = create_batch(items, reviewer=reviewer)
        first, second, third = list(batch.corrections.order_by("pk"))
        approve_correction(first, reviewer=reviewer)
        approve_correction(second, reviewer=reviewer)

        try:
            with transaction.atomic():
                approve_correction(third, reviewer=reviewer)
                raise RuntimeError("simulated failure after the approval write")
        except RuntimeError:
            pass

    # first/second are approved; third is still pending and visible as such.
    resubmit_correction(third, reviewer=reviewer)  # fresh transaction -> approved

Display queries and the audit page
----------------------------------

auditlog.corrections.get_label_view merges the immutable original evidence with
the correction records for one log version:

.. code-block:: python

    from auditlog.corrections import get_label_view

    view = get_label_view(log_entry)
    view["original_label"]         # label evidenced by the original LogEntry
    view["original_changes"]       # raw original changes snapshot
    view["effective_corrections"]  # approved corrections, newest first
    view["pending_corrections"]    # rolled-back / awaiting completion records
    view["current_label"]         # latest approved label, else the original

The audit history template (auditlog/templates/auditlog/entry_detail.html,
used by AuditlogHistoryAdminMixin) renders an additional corrections block
through the audit_label_view template tag. The Django admin LogEntry change
page includes a read-only Label corrections section, and the LogCorrection and
CorrectionBatch admin pages provide read-only lists plus an Approve selected
corrections action that isolates failures per item and reports partial results
with messages.

Local verification
-------------------

The repository ships a self-checking end-to-end script that reproduces the
ten-object partial-failure batch and the three-record scenario with one nested
rollback and resubmission:

.. code-block:: bash

    ./.venv/bin/python auditlog_tests/verify_corrections.py

It exits with status 0 when all invariants hold. The same behavior is covered by
auditlog_tests/test_corrections.py and runs with the standard test suite:

.. code-block:: bash

    cd auditlog_tests
    ../.venv/bin/python manage.py test test_corrections
