==============================
Explaining an Effective Policy
==============================

A browser only shows the final ``Content-Security-Policy`` header. When a
restriction is wrong, it is not immediately obvious whether it came from a
page-specific decorator, inheritance from ``default-src``, or a missing entry
in the Django settings.

``csp.explain.explain_policy()`` rebuilds that decision offline from objects
already in memory. It does not make an HTTP request or open a socket, so it is
safe to use in local diagnostics, tests, and incident investigations.

.. code-block:: python

    from csp.explain import explain_policy

    explanation = explain_policy(request, response)
    print(explanation.explain_directive("script-src").render_tree())

The explanation replays the same sources used by
``CSPMiddleware.process_response()``:

1. The ``CONTENT_SECURITY_POLICY`` or ``CONTENT_SECURITY_POLICY_REPORT_ONLY``
   setting, including the built-in defaults.
2. Response attributes written by ``@csp``, ``@csp_update`` and
   ``@csp_replace``.
3. The request nonce, when one was created before the response was processed.
4. The header write guards: exemptions, excluded prefixes, debug responses,
   manually pre-existing headers, and empty policies.

Pass ``report_only=True`` to explain the report-only header. If a project uses
a middleware subclass that overrides ``get_policy_parts()``, pass an instance
of that subclass as ``middleware=`` so the explanation follows the same
customized decision path.

Reason trees
============

Each directive has a :class:`~csp.explain.DirectiveExplanation`:

* ``present`` means the rebuilt policy contains an effective value.
* ``not_applicable`` means this directive type has no fallback relationship and
  no layer configured it. Document, navigation, reporting and boolean
  directives do not inherit from ``default-src``.
* ``missing_evidence`` means the directive type could inherit, but every
  directive on its CSP fallback chain is absent or explicitly removed.

Fetch directives walk the CSP Level 3 fallback chain. For example, an
unconfigured ``script-src`` inherits ``default-src``; the resulting tree keeps
the inherited value while recording that ``script-src`` itself had no direct
evidence.

.. code-block:: text

    script-src: 'self' https://cdn.example.com/scripts/ [present]
      default-src: 'self' https://cdn.example.com/scripts/ [present]
        - settings.CONTENT_SECURITY_POLICY[DIRECTIVES]: default-src 'self' https://cdn.example.com/scripts/

Evidence is recorded separately for each layer, so a view-level replacement,
appended update, complete ``@csp`` policy, or settings value can be
distinguished even when they produce the same final header.

Offline three-view example
==========================

``examples/offline_explanation/`` contains a runnable, local-only example with
three views. The views produce the same effective script sources, but their
reason trees point respectively to a page-specific directive,
``default-src`` inheritance, and an explicit Django setting. The example also
prints the difference between ``not_applicable`` and ``missing_evidence``.
