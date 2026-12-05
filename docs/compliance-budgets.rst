Compliance-class connection budgets
===================================

``urllib3`` transports HTTP bytes; it does not assign compliance labels or
make authorization decisions. The optional :mod:`urllib3.compliance` layer
provides a small, explicit pattern for callers that already separate workloads
into compliance classes. Each class receives its own pool, connection queue,
retry history, clock, and event log. The same :class:`~urllib3.compliance.BudgetPolicy`
is used for every class, so equivalent classes receive equivalent attempt and
wait budgets.

This is a defensive isolation and observability pattern, not an operating-system
security boundary. Mutually distrusting principals should still run in separate
processes with separate credentials, network identities, logs, and retention
controls. The layer prevents accidental sharing and timing coupling in the
urllib3 call path; it does not protect against arbitrary code already running
inside the same process.

Budget and isolation rules
--------------------------

- Create one :class:`~urllib3.compliance.ComplianceCallLayer` per compliance
  class. Do not share a pool, queue, ``Retry`` history, clock, or event log
  between classes.
- Use one immutable :class:`~urllib3.compliance.BudgetPolicy` value for all
  classes. ``max_attempts`` bounds transport attempts for one public call;
  ``backoff_factor`` and ``backoff_max`` control the local retry schedule;
  ``pool_wait_timeout`` bounds a blocking wait for a pooled connection.
- Retry delays are calculated only from that call's local retry history and
  policy. The controlled retry does not inspect another class's queue depth,
  wait duration, clock, or events.
- Event records contain only coarse categories and scalar counts or timings.
  They intentionally omit URLs, exception messages, headers, request bodies,
  queue contents, connection representations, and compliance payloads.
- A low-privilege caller receives only its own layer handle and event log.
  A central audit sink may add the trusted class label when routing a stream,
  but that label must not be written into shared request state.

Observable events
-----------------

The following event kinds are emitted by
:class:`~urllib3.compliance.ComplianceEventLog`:

.. list-table::
   :header-rows: 1
   :widths: 28 34 38

   * - Event
     - Recorded fields
     - Observable reason

   * - ``call_started``
     - ``method``
     - A public call entered the class-local layer.

   * - ``transport_attempt_started``
     - ``attempt``
     - A connection/transport attempt is about to run.

   * - ``transport_failed``
     - ``attempt``, ``failure_kind``
     - A transport fallback occurred; ``failure_kind`` is a stable coarse
       category such as ``connection_reset`` or ``read_timeout``.

   * - ``transport_succeeded``
     - ``attempt``
     - A transport attempt returned a response.

   * - ``retry_scheduled``
     - ``attempt``, ``delay``, ``reason``
     - The local retry policy scheduled a clock-controlled wait.

   * - ``pool_wait_started``
     - ``timeout``
     - The pool began waiting for a connection slot.

   * - ``pool_wait_finished``
     - ``waited``, ``outcome``
     - The pool wait ended as ``acquired``, ``timeout``, or ``error``.

   * - ``budget_exhausted``
     - ``limit``, ``used``
     - The per-call transport attempt cap was reached.

   * - ``pool_budget_exhausted``
     - ``timeout``
     - The class-local pool wait timeout was reached before a connection.

These fields are JSON-serializable and are suitable for a class-specific audit
stream. They do not contain the detailed state that could reveal another class's
queue data.

Deterministic regression design
--------------------------------

``test/test_compliance_budget.py`` is the defensive regression suite for this
pattern. It uses:

- ``FakeClock`` to record and advance retry and pool-wait durations without
  calling the real sleep API;
- ``FakeConnection`` as a local connection double that scripts transport
  resets and returns an in-memory :class:`~urllib3.response.HTTPResponse`;
- a clock-driven ``queue.LifoQueue`` double to distinguish a successful pool
  wait from a pool timeout;
- separate layers for ``public``, ``internal``, ``restricted``, and
  ``privileged`` classes.

The suite keeps the three failure mechanisms separate:

- Transport fallback: two scripted connection resets are retried through the
  real :meth:`urllib3.connectionpool.HTTPConnectionPool.urlopen` path. With
  ``max_attempts=3`` and ``backoff_factor=0.1``, the deterministic delay
  sequence is ``[0.0, 0.2]`` seconds. The first retry has zero backoff because
  urllib3's backoff formula starts after the first completed retry history.
- Per-class budgets: every compliance level makes exactly three transport
  attempts and reaches the same exhaustion event. Counters, histories, events,
  queues, and clocks remain independent.
- Pool waits: a scripted queue wait of ``0.3`` seconds can release a slot and
  succeed; a ``0.73`` second timeout produces ``EmptyPoolError`` without a
  transport attempt. Both waits are advanced entirely by the fake clock.

The independence test runs the same public call twice: once alone and once after
a restricted task has completed a scripted ``0.73`` second pool wait. The
public response, attempt count, retry delays, sleep record, and complete event
signature are identical. A separate restricted-only test verifies that the
restricted task reaches its own three-attempt cap without consuming the public
budget.

The cross-class leak test places a unique marker and payload in a privileged
queue/response, then scans the low-privilege layer's object graph, event
serialization, queue items, exhausted exception text, and retry timing for
that marker. The distinctive restricted wait duration also never appears in
the public retry schedule.

Usage
-----

.. code-block:: python

    from urllib3 import BudgetPolicy, ComplianceCallLayer

    policy = BudgetPolicy(
        max_attempts=3,
        backoff_factor=0.1,
        backoff_max=1.0,
        pool_wait_timeout=1.0,
    )

    public = ComplianceCallLayer.create(
        "public",
        host="data.example.com",
        policy=policy,
    )
    restricted = ComplianceCallLayer.create(
        "restricted",
        host="data.example.com",
        policy=policy,
    )

    public_response = public.request("GET", "/public-status")
    restricted_response = restricted.request("GET", "/restricted-status")

For deterministic tests, pass a fake clock and event log into
:meth:`~urllib3.compliance.ComplianceCallLayer.create` and use the same clock
for the pool and retry scheduler. The regression suite is the executable
example of that setup.

Run only the offline regression suite with:

.. code-block:: console

    pytest -q test/test_compliance_budget.py

The tests do not open sockets or wait on wall-clock timers.
