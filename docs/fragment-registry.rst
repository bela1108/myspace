.. _fragment-registry-chapter:

===================================================
Fragment Requirement Registry and Permission Checks
===================================================

A page is often assembled from several Django fragments: some are rendered
inside the cache template tag and served from cache, while others are
rendered fresh on every request. Each fragment may need one or more script
sources, for example an internal static host approved by the security team.

django-csp provides an explicit fragment requirement registry. Fragments
register the CSP sources they require together with their own name. Before
the Content-Security-Policy header is published, the middleware runs a
permission check against the administrator-approved sources. Approved
sources are merged into the policy through the normal policy build path;
disputed sources are excluded from the header and a diagnostic is recorded
that names the fragment which introduced them.

The registry is request scoped. Declarations that arrive through the existing
policy channels (the DIRECTIVES settings and the csp_update / csp_config
response attributes, including those used by views that render cached
fragments) are still judged by build_policy exactly as before; the registry
adds the explicit registration and approval gate on top.

Configuration
=============

The approved sources are configured inside the policy settings dictionary.
The following example approves two internal script origins:

.. code-block:: python

    CONTENT_SECURITY_POLICY = {
        "DIRECTIVES": {
            "default-src": ["'self'"],
        },
        "FRAGMENT_ALLOWLIST": [
            "http://127.0.0.1:8000",
            "https://scripts.internal.example.com",
        ],
    }

The allowlist may also be given as a directive mapping so that only
script-src requirements are approved, and a violation mode can be selected:

.. code-block:: python

    CONTENT_SECURITY_POLICY = {
        "DIRECTIVES": {"default-src": ["'self'"]},
        "FRAGMENT_POLICY": {
            "ALLOWED_SOURCES": {
                "script-src": ["http://127.0.0.1:8000/static/"],
            },
            "ON_VIOLATION": "drop",
        },
    }

The top-level settings CSP_FRAGMENT_ALLOWED_SOURCES and
CSP_FRAGMENT_ON_VIOLATION are also recognised. A plain list of sources
applies to every directive; a mapping is interpreted as directive to
sources.

Source matching is conservative and CSP-like: scheme, host and port are
compared, so http://127.0.0.1:8000 does not approve
http://localhost:8000 or http://127.0.0.1:9000. Wildcard hosts such as
https://\*.internal.example.com are supported, and path entries use
boundary-aware prefix matching. CSP keywords such as 'self' are only
approved by an exact entry.

Two violation modes are available:

drop (default)
    Disputed sources are removed from the header, a structured report is
    attached to the request and response, and a warning is logged with the
    fragment name and source. The response is published with the approved
    policy. This is the production-safe behaviour.

raise
    A FragmentPermissionDenied exception carrying the full report is raised
    before the header is written. The middleware process_exception hook logs
    the attribution and returns None so Django normal exception handling
    produces a predictable response; applications can also handle the
    exception in a custom middleware.

Registering requirements from templates
=======================================

Load the csp library and use the csp_fragment tag. The short name fragment
and the separate fragments template library are aliases:

.. code-block:: django

    {% load csp %}
    {% csp_fragment name="internal-widget" directive="script-src"
                    sources="https://scripts.internal.example.com/app.js"
                    cached=True %}

The tag renders nothing. It records the requirement on the request registry
with the fragment name, directive, sources, the optional cached flag and the
template location (template name and line when available). The sources value
accepts one string or a list, including template variables.

Registering requirements from Python
====================================

Views and fragment helpers can register requirements directly:

.. code-block:: python

    from csp.fragments import register_fragment_requirement


    def fragment_view(request):
        register_fragment_requirement(
            request,
            fragment="internal-widget",
            sources=["http://127.0.0.1:8000/static/app.js"],
            directive="script-src",
            cached=True,
            location="templates/fragments/widget.html:4",
        )

For finer control use FragmentRegistry (available as
request._csp_fragment_registry after process_request), call
registry.check(allowed=...) to obtain a FragmentCheckReport, or use the pure
evaluate_requirements helper in tests. The csp.fragment_registry module
re-exports the same public API under the fragment_registry name.

Cached fragments
================

The body of a Django cache fragment is not re-rendered on a cache hit, so a
registration tag placed inside the cached block only executes on a cache
miss. Supported patterns keep cached fragment declarations reliable:

* Register the requirement from the view or from code that assembles the
  page on every request using the explicit Python API.
* Place the registration tag outside the cache block while keeping the
  cached markup inside it.
* Declare the fragment in the process-wide FragmentCatalog
  (declare_cached_fragment) and include it in the request registry while
  assembling the page.

Resource declarations that a cached fragment contributes through the
existing response policy channel, for example an update set by the view,
continue to be merged by build_policy under the current policy and are not
changed by this feature.

Diagnostics
===========

After CSPMiddleware.process_response runs, the report is available as
request._csp_fragment_report and response._csp_fragment_report. Each
DisputedSource records the introducing fragment, directive, source, reason
and optional location. The report provides diagnostics(), to_dict() and
findings_for(fragment), and the csp.fragments logger emits a warning per
denied source. A Django system check with id csp.E003 validates the
registry configuration shape and violation mode.

Streaming and exceptions
========================

StreamingHttpResponse responses pass through the same pre-header check; the
middleware never reads the response body, so the stream is left intact.
Requirements must be registered before the header is published (during view
execution or template rendering, or attached as
response._csp_fragment_requirements). If the check machinery itself raises
an unexpected error, the middleware logs the exception and publishes the
base policy without fragment sources instead of failing the response. View
exceptions are converted by Django handler and still flow through
process_response with the registry state for that request.

Testing two conflicting local fragments
=======================================

The repository ships csp/tests/test_fragments.py, which assembles one cached
local fragment approved for http://127.0.0.1:8000 and one dynamic local
fragment requiring http://localhost:8000. The tests assert that the approved
source reaches the header, the disputed source is absent from the
production header, and the report and log identify the dynamic fragment as
the source of the dispute.
