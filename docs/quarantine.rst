Duty Queue Isolation Ledger
===========================

The ``diskcache.quarantine`` module builds a sharded, double-ended duty
message queue on DiskCache's ordered ``Cache.push`` / ``Cache.pull``
primitives (the same mechanism used by :class:`diskcache.Deque` and
:class:`diskcache.Index`).  It adds a persistent *isolation ledger* so an
administrator can quarantine a pending-review body while preserving its
exact position, and so worker claims, previews and retries all consult the
same account.

Quick start
-----------

.. code-block:: python

    from diskcache.quarantine import DutyQueue

    queue = DutyQueue(
        '/var/lib/duty-queue',          # ordered queue cache directory
        ledger_directory='/var/lib/duty-ledger',  # defaults to <queue>/isolation-ledger
        shards=4,                       # sharded push/pull namespaces
        max_queue_size=10000,           # hard count limit for the active queue
        max_isolated=500,               # hard limit for held review items
        message_ttl=3600,               # default row expiry (seconds)
        claim_lease=300,                # worker lease before reclaim is allowed
    )

    key = queue.enqueue('body text', message_id='msg-1', shard=0, side='back')

    # Worker side: claim from either end, preview without removal.
    claim = queue.claim('worker-7', side='front')
    queue.ack(claim)                  # or queue.nack(claim) for gated retry
    queue.preview(side='back')

    # Admin side: isolate the pending-review body at its original coordinate.
    record = queue.isolate('msg-1', reason='manual-review')

    # Reopen the process later: the ledger and coordinates are durable.
    queue = DutyQueue('/var/lib/duty-queue', ledger_directory='/var/lib/duty-ledger')

    # Review approved: restore under the same ordered key.
    queue.release('msg-1', decision='approve')

Ordering proof
--------------

Each shard is a prefix namespace ``dutyq-<shard>``.  ``push`` allocates
monotonic 15-digit sequence coordinates (back pushes increment the maximum,
front pushes decrement the minimum) and stores keys of the form
``dutyq-<shard>-<seq>``.  The zero-padded suffix makes lexicographic key order
equal to queue order.

Isolation removes the queue row but records the exact ``queue_key`` and
``seq`` in the ledger.  Release writes the payload back with
``Cache.set`` under that same key.  The coordinate is a total order, so the
message reappears between exactly the same neighbours and the relative order
of every surviving original message is provable from the persisted keys:

.. code-block:: python

    proof = queue.coordinate_proof('msg-1')
    assert proof['origin_key'] == key
    assert proof['restored_at_origin'] is True
    assert queue.check_relative_order(['head', 'msg-1', 'tail'])

The merged coordinate view (``queue.coordinates()`` /
``queue.proven_order()``) includes active isolation records at their original
slots, while ``queue.worker_order()`` shows only what workers can pull.

Settlement of already-claimed items
-----------------------------------

A claimed message has already been pulled out of the queue and a durable
claim record is kept in the ledger.  If administration isolates it while it is
in flight, the isolation record links the claim and the claim is marked
``quarantined``.  Every return-to-queue path -- worker ``nack``/failure,
lease-expiry reclaim (``reclaim_expired_claims``) and the unified
``reinsert`` choke -- checks for an active isolation record first:

* active hold  -> the body stays in the isolation account and the claim
  settles as ``quarantined``; no queue push is performed;
* no hold      -> ``ack`` closes the claim, or a failure restores the message
  at its original coordinate (``position='origin'``, default) or pushes it to
  the back (``position='back'``).

This guarantees automatic retries can never release an unreviewed body.

Expiry and limits
-----------------

* Message TTL uses native DiskCache row expiry and is enforced lazily by
  ``peek``/``pull`` and by ``purge_expired``.
* Claim leases feed ``reclaim_expired_claims`` for stale-worker recovery,
  routed through the same isolation gate.
* Isolation holds may carry an advisory ``hold_ttl``; expiring a hold never
  auto-releases unreviewed content.  Operators opt in with
  ``sweep_expired_holds('release' | 'discard' | 'keep')``.
* ``max_queue_size`` rejects enqueue with ``QueueFull`` (default) or evicts
  the globally oldest front item (``on_full='evict_oldest'``);
  ``max_isolated`` raises ``IsolationFull``.
* ``recover`` (run automatically on open) finishes isolation intents
  interrupted between ledger commit and queue-row deletion.

API
---

The public API is exported from :mod:`diskcache` and from
:mod:`diskcache.quarantine` (with the compatibility modules
``diskcache.duty_queue`` and ``diskcache.isolation`` plus the root
``duty_queue`` shim).  Key
names: ``DutyQueue`` (aliases ``IsolationQueue``, ``IsolatedQueue``,
``QuarantineQueue``, ``ReviewQueue``, ``DutyMessageQueue``),
``IsolationLedger`` (aliases ``QuarantineLedger``, ``IsolationAccount``),
``DutyMessage``, ``Claim``, ``Preview``, ``IsolationRecord``,
``ClaimRecord`` and the exception hierarchy ``DutyQueueError`` /
``QueueEmpty`` / ``QueueFull`` / ``IsolationFull`` / ``MessageNotFound`` /
``ClaimNotFound`` / ``NotIsolated`` / ``InvalidIsolationState`` /
``PositionConflict``.

The end-to-end acceptance scenario (ordinary head and tail items with an
isolated middle item; reopen and pull never deliver the middle; release
restores the proven order) is encoded in
``tests/test_quarantine.py`` and can be run directly with
``python -m diskcache.quarantine``.
