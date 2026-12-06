.. _reports-chapter:

=====================
CSP Violation Reports
=====================

When something on a page violates the Content-Security-Policy, and the policy defines a
``report-uri`` directive, the user agent may POST a report_. Reports are JSON blobs containing
information about how the policy was violated.

Note: django-csp no longer handles report processing itself, so you will need to stand up your own
app to receive them, or else make use of a third-party report processing service.


Throttling the number of reports
--------------------------------
To throttle the number of requests made to your ``report-uri`` endpoint, you can use
``csp.contrib.rate_limiting.RateLimitedCSPMiddleware`` instead of ``csp.middleware.CSPMiddleware``
and set the ``REPORT_PERCENTAGE`` option:

``REPORT_PERCENTAGE``
    Percentage of requests that should see the ``report-uri`` directive.  Use this to throttle the
    number of CSP violation reports made to your ``report-uri``. A **float** between 0.0 and 100.0
    (0.0 = no reports at all, 100.0 = always report).  Ignored if ``report-uri`` isn't set.

.. _report-purpose-chapter:

Report purpose constraints (audience-scoped recipients)
--------------------------------------------------------

Different pages sometimes have to send reports to different recipients with different
clearance levels. A restricted internal page may only report to the security team, while a
public page can keep the approved ordinary report address and an outsourced duty desk may be
cleared to receive only minimal-information reports.

django-csp provides an optional report-purpose constraint that sits between your settings and
the middleware. It is configured with the ``REPORT_GROUPS`` policy key (see
:ref:`configuration <configuration-chapter>`) and shared validation in ``csp.checks``. When no
report groups or audience routes are configured, django-csp behaves exactly as before.

Each report group is a named endpoint group that declares the audience/purpose it is cleared
for and the destinations it should receive reports at:

.. code-block:: python

    CONTENT_SECURITY_POLICY = {
        "DIRECTIVES": {
            "default-src": [SELF],
            # The approved ordinary address kept on public pages.
            "report-uri": "/csp-approved-report/",
        },
        "REPORT_GROUPS": [
            {
                "name": "csp-security",          # used by ``report-to`` / ``Report-To``
                "purpose": "internal",           # security team / restricted pages
                "report-uri": "https://security.example.internal/csp-report",
                "endpoints": [{"url": "https://security.example.internal/reporting"}],
                "max_age": 86400,
            },
            {
                "name": "csp-vendor",             # outsourced duty desk, minimal information
                "purpose": "external",
                "report-uri": "https://vendor.example.com/csp-report",
                "endpoints": [{"url": "https://vendor.example.com/ingest"}],
            },
        ],
        # Route pages by the audience of the response that is actually emitted.
        "REPORT_AUDIENCE_PREFIXES": {"/internal/": "internal"},
    }

The supported purpose labels are ``public`` (the approved ordinary recipient), ``internal``
(aliases ``security``, ``restricted``, ``private``, ``安全班``, ``受限`` ...) and ``external``
(aliases ``vendor``, ``outsourced``, ``contractor``, ``limited``, ``外协值班台`` ...).

Audience resolution, in order of precedence:

1. Per-view markers from :func:`csp.decorators.csp_report_purpose` /
   :func:`csp.decorators.csp_report_group`, or the ``_csp_report_audience`` /
   ``_csp_report_group`` response (and request) attributes.
2. ``REPORT_GROUP_PREFIXES`` (URL prefix -> group name) and ``REPORT_AUDIENCE_PREFIXES``
   (URL prefix -> purpose), longest prefix first.
3. ``REPORT_DEFAULT_AUDIENCE`` (defaults to ``public``).

For a resolved group the middleware replaces the final policy's ``report-uri`` and
``report-to`` directives with that group and emits a matching ``Report-To`` header containing
only the selected endpoint group. For the ``public`` audience without a matching group the
policy's ordinary ``report-uri`` is preserved. The reconciliation is applied to the real final
response header, so an exception page or a proxy/wrapper that modified the response cannot leave
a restricted page pointing at an external recipient: the restricted page's actual header points
only at the security group.

Duplicate and misdirected named groups
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

A ``report-to`` name and the ``Report-To`` ``group`` name must resolve to exactly one endpoint
group. The ``csp.E003`` system check (registered under the security checks) validates
``REPORT_GROUPS`` and reports:

- duplicate group names defined more than once ("identify duplicate endpoint groups");
- a duplicate name whose definitions disagree on purpose or destination, i.e. a misdirected
  named group that reuses e.g. the security group's name but points at the external desk;
- unknown purposes, groups without any destination or malformed URLs.

Run the checks with:

.. code-block:: bash

    python manage.py check

The same validation helpers are available as :func:`csp.reporting.validate_report_groups` and
:func:`csp.reporting.find_duplicate_group_names` for custom tooling.

.. _report: http://www.w3.org/TR/CSP/#sample-violation-report
