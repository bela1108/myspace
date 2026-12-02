.. _leases-chapter:

==================================
Temporary Per-Tenant Policy Leases
==================================

During a report migration you may need to temporarily allow one tenant to
load specific extra resources (for example a new stylesheet host) without
relaxing the policy for every other tenant. django-csp models this as a
:class:`~csp.leases.Lease`: a time-boxed approval identified by a stable ID,
scoped to **one tenant** and **one resource directive**, with an explicit
start and end time.

Leases only affect the enforced ``Content-Security-Policy`` header. The
``Content-Security-Policy-Report-Only`` header keeps tracking the global
template unchanged, so violation reports continue to describe what the global
rule would have done on the same page.

Defining a lease
================

.. code-block:: python

    from datetime import datetime, timedelta, timezone
    from csp.leases import Lease

    lease = Lease(
        lease_id="TA-2026-0007",
        tenant="tenant-42",
        directive="style-src",
        sources=("styles.cdn.example.com",),
        valid_from=datetime(2026, 12, 1, tzinfo=timezone.utc),
        valid_until=datetime(2026, 12, 8, tzinfo=timezone.utc),
        granted_against_generation=11,
    )

Naive datetimes are interpreted as UTC. Always prefer timezone-aware UTC
datetimes. A lease is valid when ``valid_from <= evaluated_at <
valid_until``; the expiry instant itself is already considered expired, so a
response generated exactly at expiry falls back to the global policy.

Supplying leases
================

There are two ways to make leases candidates for a response. They can be
combined.

1. The :func:`~csp.decorators.csp_lease` decorator attaches leases directly
   to a view's responses. Decorators can be stacked.

   .. code-block:: python

       from csp.decorators import csp_lease


       @csp_lease(lease)
       def migrated_report_view(request): ...

2. A lease provider returns the currently relevant leases for the request's
   tenant. A provider is any object implementing
   :class:`csp.leases.LeaseProvider`::

       class LeaseProvider:
           def get_leases(self, request, tenant, at):
               return tuple(Lease.objects.active_for(tenant, at=at))

   Configure it with the dotted path of an instance, class or zero-argument
   factory::

       CSP_LEASE_PROVIDER = "myapp.csp.lease_provider"

   ``csp.leases.StaticLeaseProvider`` is bundled for tests and static
   configuration.

Tenant resolution
=================

The middleware reads the tenant from the ``request.csp_tenant`` attribute or
the ``X-Tenant-Id`` request header. Override
:meth:`~csp.middleware.CSPMiddleware.get_tenant` to connect it to your own
tenant model::

    class TenantCSPMiddleware(CSPMiddleware):
        def get_tenant(self, request):
            return getattr(request.tenant, "slug", None)

System pages without a tenant marker (login screens, health checks, internal
admin tooling) resolve to ``None``. They always receive the global policy and
their audit record is marked with the ``tenant-unmarked`` reason. A lease
granted to another tenant is never applied; the decision is recorded as
``lease-tenant-mismatch``.

Adjudication
============

For every response the middleware:

1. Reads the clock **once** via
   :meth:`~csp.middleware.CSPMiddleware.get_clock`.
2. Resolves the tenant and collects decorator and provider leases.
3. Evaluates every lease against the tenant, its resource directive and the
   single evaluation timestamp.
4. Appends the sources of each still-valid, matching lease to the enforced
   policy only. When several leases target the same directive, the first
   valid one wins and the others are recorded as ``lease-superseded``.

Because there is exactly one evaluation timestamp per response, a lease that
expires while a response is being generated cannot produce a mixed verdict,
and moving the test machine's clock backwards cannot change the record stored
on a response that was already emitted. Each response keeps its own frozen
timestamp and decisions.

The possible decision reasons are:

* ``lease-applied`` - the lease relaxed its directive on this response.
* ``lease-expired`` - ``valid_until`` had passed at evaluation time.
* ``lease-not-started`` - ``valid_from`` was still in the future.
* ``lease-tenant-mismatch`` - the lease belongs to another tenant.
* ``lease-superseded`` - an earlier valid lease already covered the directive.
* ``tenant-unmarked`` - no tenant could be resolved for the request.
* ``no-leases`` - the tenant had no candidate leases.
* ``global-only`` - no lease was applied, so only the global policy acted.

Audit records and report correlation
====================================

Every processed response gets an immutable
:class:`~csp.leases.PolicyAudit` on ``response._csp_policy_audit``. It stores:

* the frozen UTC evaluation timestamp and the resolved tenant;
* the global policy **generation** that acted on the enforced channel and the
  reason (including each lease ID and its decision);
* the global policy **generation** that acted on the report-only channel,
  which always remains ``global-only``.

Set ``CSP_POLICY_AUDIT_HEADER = True`` to additionally expose the same
record as compact JSON in the ``Content-Security-Policy-Audit`` response
header. Your reporting pipeline can persist this alongside the browser
violation report and then answer, for any page, which temporary approval ID
and which global rule generation were both in effect::

    {
      "tenant": "tenant-42",
      "evaluated_at": "2026-12-03T12:00:00+00:00",
      "enforced": {
        "generation": 11,
        "reason": "lease-applied",
        "lease_decisions": [
          {"lease_id": "TA-2026-0007", "directive": "style-src", ...}
        ]
      },
      "report_only": {"generation": 12, "reason": "global-only", ...}
    }

Policy generations are configured per policy with the optional
``POLICY_GENERATION`` key and default to ``1``::

    CONTENT_SECURITY_POLICY = {
        "POLICY_GENERATION": 11,
        "DIRECTIVES": {"default-src": ["'self'"]},
    }

Testing with a controllable clock
=================================

Override ``get_clock`` (or inject a fixed clock in a test middleware) instead
of monkeypatching the system clock. This makes expiry boundaries and clock
roll-back scenarios deterministic::

    class ClockMiddleware(CSPMiddleware):
        current = datetime(2026, 12, 3, tzinfo=timezone.utc)

        def get_clock(self):
            return self.current
