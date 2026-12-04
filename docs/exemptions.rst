.. _exemptions-chapter:

==============================
Time-Bounded CSP Exemptions
==============================

The exemption state machine adds short-lived, auditable CSP exemptions for
maintenance windows, such as a customer-service callback page that temporarily
needs a legacy script. It is opt-in and works through **both** integration
points of django-csp:

* the middleware, via ``EXEMPTIONS`` entries in
  ``CONTENT_SECURITY_POLICY`` /
  ``CONTENT_SECURITY_POLICY_REPORT_ONLY`` and grants issued
  through the runtime registry;
* the ``@csp_exemption`` view decorator, which attaches a grant
  to the response that the same machine evaluates in the middleware.

Old, unconditional declarations keep working unchanged: ``@csp_exempt()``,
the ``_csp_exempt`` / ``_csp_exempt_ro`` response
attributes and ``EXCLUDE_URL_PREFIXES`` are all still supported.

Operational lifecycle
=====================

The workflow maps directly onto the three states of the machine:

1. **Pre-deployment review.** A grant is issued with a ticket, owner, reason,
   path scope and a fixed window. ``python manage.py check``
   validates the declarations (``csp.E003`` for malformed grants,
   ``csp.W003`` for overly long windows), and
   ``python manage.py csp_exemptions --at ...`` renders the
   timeline before deployment.
2. **Alert-time verification.** Every evaluated request produces an
   :class:`~csp.exemptions.ExemptionDecision` with a stable reason
   code. Decisions are kept in ``exemption_registry.records``,
   forwarded to registered sinks, logged under the ``csp.exemptions``
   logger and stashed on ``request._csp_exemption_decisions``.
   The ``csp_exemptions --path`` command shows which grant
   matches a path at a given instant.
3. **Natural recovery.** At ``valid_until`` the grant becomes
   ``expired``; the middleware writes the long-term CSP header
   again on the next request. No manual cleanup or redeploy is required. A grant
   can also be revoked early (``revoked``) during an incident.

State machine and clock boundaries
===================================

Each grant is evaluated at an instant ``now`` against the
**half-open** window ``[valid_from, valid_until)``:

.. list-table::
   :header-rows: 1
   :widths: 16 30 54

   * - State
     - Condition
     - CSP behavior
   * - ``pending``
     - ``now < valid_from``
     - Long-term policy is enforced; reason ``exemption_pending``.
   * - ``active``
     - ``valid_from <= now < valid_until``
     - CSP header is withheld; reason ``exemption_active``.
   * - ``expired``
     - ``now >= valid_until``
     - Long-term policy is restored; reason ``exemption_expired``.
   * - ``revoked``
     - Grant revoked manually
     - CSP stays enforced; reason ``exemption_revoked``.

The boundaries are intentional and tested: at exactly ``valid_from``
the grant is already ``active`` (start inclusive), and at exactly
``valid_until`` it is already ``expired`` (end
exclusive).

Times may be ``datetime`` instances or ISO-8601 strings (for
example ``"2026-12-05T10:10:00+08:00"``). Aware values are
compared in UTC; naive values are interpreted in the active Django timezone. The
default clock is ``django.utils.timezone.now``. For tests and
reproducible verification, install a
:class:`~csp.exemptions.FakeClock` through
:func:`csp.exemptions.set_clock` or the
:class:`csp.exemptions.override_clock` context manager:

.. code-block:: python

    from datetime import datetime, timezone
    from csp.exemptions import FakeClock, override_clock

    clock = FakeClock(datetime(2026, 12, 5, 2, 40, tzinfo=timezone.utc))
    with override_clock(clock):
        # Every middleware evaluation now sees 2026-12-05 02:40 UTC.
        ...

Issuance rules
==============

A :class:`~csp.exemptions.ExemptionGrant` enforces these rules at
construction time (so invalid issuance fails loudly at import/deploy rather than
silently at runtime):

* ``id`` is required and non-empty; use the change/ticket
  reference (for example ``"CS-CALLBACK-20261205-01"``). Registry
  ids are unique unless ``replace=True`` is used.
* ``reason`` is required and non-empty; it is carried into every
  recorded decision and audit line.
* ``valid_from`` and ``valid_until`` are required
  and ``valid_until`` must be strictly after ``valid_from``.
* ``paths`` is a list/tuple of absolute URL prefixes (each must
  start with ``/``). A string is accepted as a single prefix. An
  empty tuple scopes the grant to the view that attached it (decorator usage).
* ``target`` is one of ``"enforced"`` (default),
  ``"report_only"`` or ``"both"``.
* ``ticket`` and ``issued_by`` are optional
  metadata used by the review command and reason text.

Grants longer than seven days trigger the ``csp.W003`` check
warning, because exemptions are meant to be short-lived; the cap is a review
signal, not a hard runtime limit.

Sub-path scope
==============

Path matching is **segment-aware**, not a raw string prefix:

* ``/support/callback/`` (or ``/support/callback``)
  matches ``/support/callback`` itself and every sub-path such as
  ``/support/callback/voice``.
* It does **not** match look-alike siblings such as
  ``/support/callback-evil`` or ``/support/callback2``.
* A trailing slash is normalized away (except the root prefix ``/``,
  which matches every path).
* Matching uses ``request.path_info``, so query strings are irrelevant.

When several grants match, an ``active`` grant always wins the
effect; among the candidates the winner is chosen by (1) decorator-attached grant
first, (2) longest matched scope (most specific prefix), (3) newest
``valid_from``, and (4) grant id. If no grant is active, the
highest-precedence matching grant still produces the recorded
``pending``/``expired``/``revoked``
reason.

Declaring grants in settings (middleware)
=========================================

Add an ``EXEMPTIONS`` list to either policy dictionary. Entries
accept the same keys as the grant fields (both ``UPPER_CASE``
settings keys and snake_case are accepted):

.. code-block:: python

    from datetime import datetime
    from zoneinfo import ZoneInfo

    CONTENT_SECURITY_POLICY = {
        "DIRECTIVES": {
            "default-src": ["'self'"],
            "script-src": ["'self'"],
        },
        "EXEMPTIONS": [
            {
                "id": "CS-CALLBACK-20261205-01",
                "reason": "客服回访页接入第三方回拨脚本，维护窗口内临时放行",
                "ticket": "OPS-20261205-07",
                "issued_by": "ops-oncall",
                "paths": ["/support/callback/"],
                "valid_from": datetime(2026, 12, 5, 10, 10, tzinfo=ZoneInfo("Asia/Shanghai")),
                "valid_until": datetime(2026, 12, 5, 11, 10, tzinfo=ZoneInfo("Asia/Shanghai")),
                # "target": "enforced",  # default; use "report_only" or "both"
            }
        ],
    }

The standard ``csp.middleware.CSPMiddleware`` evaluates these on
every response.
``csp.contrib.rate_limiting.RateLimitedCSPMiddleware`` inherits the
behavior because it only extends ``get_policy_parts``.

Grants declared in ``CONTENT_SECURITY_POLICY_REPORT_ONLY``
default to the report-only channel; a grant with ``"target": "both"``
routes to both headers regardless of which setting dictionary declares it.

Declaring a grant on a view (decorator)
========================================

Use ``@csp_exemption`` for a view-local window. It accepts
keyword arguments, a ready :class:`~csp.exemptions.ExemptionGrant`,
or a mapping:

.. code-block:: python

    from csp.decorators import csp_exemption


    @csp_exemption(
        id="CS-CALLBACK-20261205-01",
        reason="客服回访页第三方回拨脚本维护窗口",
        ticket="OPS-20261205-07",
        issued_by="ops-oncall",
        paths=["/support/callback/"],
        valid_from="2026-12-05T10:10:00+08:00",
        valid_until="2026-12-05T11:10:00+08:00",
    )
    def callback_visit(request):
        return render(request, "support/callback.html")

The decorator attaches the validated grant to the response
(``_csp_exemption``; ``_csp_exemption_ro`` with
``REPORT_ONLY=True``), and the middleware runs the shared state
machine at response time. The bare ``@csp_exemption`` form is
rejected with a helpful error, matching ``@csp_exempt()``.

Runtime registry and audit trail
================================

The process-wide ``csp.exemptions.exemption_registry`` can issue,
inspect and revoke grants at runtime, and holds the append-only decision log:

.. code-block:: python

    from csp.exemptions import exemption_registry

    exemption_registry.issue(
        id="HOTFIX-001",
        reason="紧急放行",
        valid_from="2026-12-05T12:00:00+08:00",
        valid_until="2026-12-05T12:30:00+08:00",
        paths=["/support/callback/"],
    )
    exemption_registry.revoke("HOTFIX-001", "告警核查异常，紧急收回")

    for decision in exemption_registry.records:
        print(decision.path, decision.state, decision.reason_code, decision.exempt)

    exemption_registry.add_sink(lambda decision: audit_log.write(decision.as_dict()))

Each :class:`~csp.exemptions.ExemptionDecision` exposes
``exempt``, ``state``,
``reason_code``, human-readable ``reason``,
``grant_id``, ``source``, ``path``,
``target``, ``evaluated_at`` and
``matched_prefix``; ``as_dict()`` is JSON
serializable for log pipelines.

Override and precedence order
=============================

For each policy channel (enforced and report-only independently), the middleware
decides whether to write the header in this order:

1. **Debug error bypass** — a ``500``/``404``
   response with ``DEBUG=True`` is left without a CSP header
   (existing behavior).
2. **Pre-existing header** — if the response already carries the CSP header,
   django-csp never overwrites it.
3. **Legacy per-view exemption marker** —
   ``response._csp_exempt`` /
   ``_csp_exempt_ro`` (set by ``@csp_exempt()``
   or manually) unconditionally suppresses that channel. Old declarations keep
   their exact behavior.
4. **Time-bound exemption state machine** — an ``active`` grant
   from the decorator, the settings ``EXEMPTIONS`` lists or the
   registry suppresses the header and records the reason;
   ``pending``/``expired``/``revoked``
   do not.
5. **Legacy static prefix exclusion** — ``EXCLUDE_URL_PREFIXES``
   still excludes matching paths unconditionally.
6. **Normal policy construction** — otherwise the header is built from the
   policy ``DIRECTIVES`` and the per-view ``@csp`` /
   ``@csp_update`` / ``@csp_replace`` parts,
   exactly as before.

The temporary exemption is therefore a short-lived override of the long-term
configuration: while active it withholds the header, and after expiry the
ordinary settings/decorator policy takes over again automatically.

Review and verification tooling
===============================

The security check validates all ``EXEMPTIONS`` entries during
``python manage.py check`` (and CI):

* ``csp.E003`` — an ``EXEMPTIONS`` list is
  malformed or a grant fails the issuance rules.
* ``csp.W003`` — a grant window is longer than seven days.

The ``csp_exemptions`` management command reviews the live timeline:

.. code-block:: bash

    # Current state of every grant
    python manage.py csp_exemptions

    # Pre-deployment what-if at a future instant, only for the callback path, as JSON
    python manage.py csp_exemptions --at 2026-12-05T10:40:00+08:00 \
        --path /support/callback/ --json

A complete, runnable three-point verification with a fake clock and one route
ships as ``examples/callback_exemption_demo.py``. It issues one
real Django test-client request to ``/support/callback/`` at
10:00 (before), 10:40 (during) and 11:20 (after) Asia/Shanghai, plus the exact
boundary instants, and asserts that the observed
``Content-Security-Policy`` header presence matches the recorded
decision:

.. code-block:: bash

    .venv/bin/python examples/callback_exemption_demo.py

The same scenario is covered by ``csp/tests/test_exemptions.py``,
including boundary semantics, segment-aware scope, channel targeting, precedence
with legacy declarations and the check and command outputs.
