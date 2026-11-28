Approval chains
===============

The :mod:`pycose.approval` module resolves which registered post was allowed to
sign a COSE batch at the moment the batch was received.  It is intended for
bounded hand-overs, for example an emergency weekend hand-over to a backup
post.

The resolver keeps every observed signature as a
:class:`~pycose.approval.SignatureFact`, including signatures that do not match
a registered key.  It then builds :class:`~pycose.approval.ApprovalChain`
objects from a :class:`~pycose.approval.RoleRegistry`.  Delegation windows are
half-open, so adjacent windows do not both apply on their boundary.

If more than one role verifies, or one signer can be reached through more than
one live delegation, the review returns
:attr:`~pycose.approval.ReviewStatus.NEEDS_COORDINATION` and lists every role in
``roles_to_coordinate``.  It never silently chooses between overlapping backup
posts.  Missing credentials or delegation proofs are reported in
``missing_evidence`` without discarding the signature fact.

.. code-block:: python

    from datetime import datetime, timezone

    from pycose.approval import Delegation, Role, RoleRegistry, review_approval

    registry = RoleRegistry(
        roles=[on_call, backup_a, backup_b],
        delegations=[
            Delegation('on-call', 'backup-a', starts_a, ends_a),
            Delegation('on-call', 'backup-b', starts_b, ends_b),
        ],
    )

    review = review_approval(
        [batch_a, batch_b],
        registry,
        received_at=datetime(2026, 11, 29, 6, tzinfo=timezone.utc),
        scope='device-batch',
    )

    if review.needs_coordination:
        print(review.roles_to_coordinate)

.. module:: pycose.approval

.. autoclass:: Role
    :members:

.. autoclass:: Delegation
    :members:

.. autoclass:: RoleRegistry
    :members:

.. autoclass:: ApprovalReview
    :members:

.. autofunction:: review_approval

.. autofunction:: resolve_approval_chain
