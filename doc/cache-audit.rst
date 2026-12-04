.. _resolver-cache-audit:

Cache Audit Receipts
=====================

.. versionadded:: 2.10.0

The optional dns.cacheaudit module adds a receipt interface for auditing
DNS resolver cache reuse. It is opt-in and does not change the return
convention of dns.resolver.Resolver.resolve or dns.resolver.Answer.

The main entry point is AuditedResolver. It wraps any object with a
resolve() method, including a real dns.resolver.Resolver or a fake resolver
used in tests. AuditedResolver.resolve still returns an ordinary
dns.resolver.Answer; AuditedResolver.resolve_with_receipt returns an
AuditReceipt with the answer and audit metadata.

Each receipt records:

* The query key and audited time.
* The cache TTL, cache insertion time, expiration time, age, and remaining
  TTL.
* The records contained in the cached answer, or <none> for an empty answer.
* Whether the result came from a fresh cache hit, an upstream response, or a
  stale-cache fallback after an upstream failure.
* A stable diagnosis code and a human-readable explanation.
* The upstream response code/records or failure type and message.

Use ManualClock with a fake resolver to make TTL expiration deterministic.
The test suite contains the two required timelines in
tests/test_cache_audit.py: a positive cache entry that ages past its TTL and
is reused as a stale fallback after a fake upstream failure, and an empty
cache entry that ages before a later fake upstream explicitly returns no
records.

The post-incident report can distinguish:

* fresh_positive_cache_reuse: a still-valid positive cache hit.
* cached_empty_answer_reuse: a still-valid cached empty answer.
* cache_aging_after_upstream_failure: an expired old answer reused by an
  explicit stale-on-failure audit policy.
* upstream_explicit_empty_no_records: a current NOERROR response with no
  requested RRset (NODATA).
* upstream_explicit_nxdomain: a current authoritative NXDOMAIN response.

The expired cache snapshot is retained on the receipt as previous_cache
when an expired entry is followed by an upstream query. Thus a report can
show both that the old cache had aged and that the final conclusion came from
an explicit upstream no-record response.

.. code-block:: python

    from dns.cacheaudit import AuditedResolver, ManualClock

    clock = ManualClock()
    audit = AuditedResolver(
        resolver,
        clock=clock,
        allow_stale_on_failure=True,
    )
    receipt = audit.resolve_with_receipt("example.", "A")
    print(receipt.to_text())
    print(audit.report().to_text())

AuditCache also implements the get/put/flush protocol used by
dns.resolver.Resolver.cache. Use AuditCache.lookup when a cache-only receipt
snapshot is needed.

.. automodule:: dns.cacheaudit
   :members:
   :exclude-members: Clock
