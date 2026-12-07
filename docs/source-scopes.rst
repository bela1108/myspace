.. _source-scopes-chapter:

======================
Scoping Policy Sources
======================

Some views can embed sources before those sources have completed an approval workflow. The
optional ``csp.contrib.source_scope`` module keeps those sources out of formal report policies
while allowing them on preview views.

Use ``csp_source_scope`` to describe the sources used by a view. The decorator hands that scope
to ``SourceScopeCSPMiddleware`` through both the request and the response. Keeping a copy on the
request means the same policy rule remains available when Django catches an exception, converts
it into an error response, and reruns response middleware. Streaming responses receive the same
header before their body is submitted.

.. code-block:: python

    from csp.contrib.source_scope import SourceScopeCSPMiddleware, csp_source_scope


    chart_sources = {
        "img-src": [
            "https://charts.example.com/approved.png",
            "https://charts.example.com/preview-only.png",
        ],
    }
    approved_sources = ("https://charts.example.com/approved.png",)


    @csp_source_scope(
        directives=chart_sources,
        approved_sources=approved_sources,
        preview=True,
    )
    def preview_report(request):
        ...


    @csp_source_scope(
        directives=chart_sources,
        approved_sources=approved_sources,
    )
    def published_report(request):
        ...

Replace the default middleware with ``SourceScopeCSPMiddleware``:

.. code-block:: python

    MIDDLEWARE = [
        # ...
        "csp.contrib.source_scope.SourceScopeCSPMiddleware",
    ]

Preview views retain every source supplied to the scoped directives. Formal views retain CSP
keywords, nonces, non-string values, and only the URL sources listed in ``approved_sources``. The
same filtering is applied to enforced and report-only policies, and to configuration supplied by
settings, the standard CSP decorators, or view-specific replacements.
