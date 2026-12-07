.. _reports-chapter:

=====================
CSP Violation Reports
=====================

When something on a page violates the Content-Security-Policy, and the policy defines a
``report-uri`` directive, the user agent may POST a report_. Reports are JSON blobs containing
information about how the policy was violated.

Note: django-csp no longer handles report processing itself, so you will need to stand up your own
app to receive them, or else make use of a third-party report processing service.

Offline canary coverage
-----------------------
A period with no alerts is only a zero-violation observation when the canary had complete report
coverage. ``csp.rollout_coverage`` checks the report-only policy, excluded routes, report delivery,
and sampling configuration before making an approval recommendation. Excluded routes count as covered
only when they are present in ``observed_excluded_routes`` from an offline collection source. Each
observation window must name a report endpoint, reconcile its covered and expected request counts, and
have successful report delivery. Sampling must remain unchanged at exactly 100% for the full canary
window.

Use ``evaluate_canary_coverage`` with a local canary record. The evaluation returns:

- ``approved`` / ``可审批`` when report-only collection covered the full scope, delivery succeeded,
  sampling remained at 100%, and no alerts were received.
- ``pending_sampling`` / ``待采样`` when zero alerts cannot be trusted because coverage is missing or
  incomplete.
- ``pending_fix`` / ``待修复`` when the covered canary received one or more violation alerts.

Three synthetic records demonstrating these outcomes are available in
``csp.local_canary_records.LOCAL_CANARY_RECORDS``. They are intended for local approval workflows and
do not send data to an external reporting service.


Throttling the number of reports
--------------------------------
To throttle the number of requests made to your ``report-uri`` endpoint, you can use
``csp.contrib.rate_limiting.RateLimitedCSPMiddleware`` instead of ``csp.middleware.CSPMiddleware``
and set the ``REPORT_PERCENTAGE`` option:

``REPORT_PERCENTAGE``
    Percentage of requests that should see the ``report-uri`` directive.  Use this to throttle the
    number of CSP violation reports made to your ``report-uri``. A **float** between 0.0 and 100.0
    (0.0 = no reports at all, 100.0 = always report).  Ignored if ``report-uri`` isn't set.

.. _report: http://www.w3.org/TR/CSP/#sample-violation-report
