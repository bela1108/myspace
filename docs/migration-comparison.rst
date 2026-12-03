.. _migration-comparison-chapter:

====================================================
Comparing Old and New CSP Settings Before Deployment
====================================================

django-csp 4.0 replaced the individual CSP_* settings with the dict-based
CONTENT_SECURITY_POLICY and CONTENT_SECURITY_POLICY_REPORT_ONLY settings (see
the migration-guide chapter). When upgrading a project that still uses the old
format, the rules have to be folded into the new format and the combined effect
on normal views and on views modified by the CSP decorators has to be checked
before deployment.

The module csp.migration_compare provides an in-process comparison workbench
for exactly that check. It drives both configurations through the real
csp.middleware.CSPMiddleware and the real csp.decorators using
django.test.RequestFactory and the existing test settings
(csp.tests.settings). It does not start a browser and makes no external
requests.

The Three Semantics That Must Not Be Confused
=============================================

The report classifies every directive slot into one of the following:

* Default (缺省项): the old project did not set CSP_X and the folded config
  omits x-src. The header does not contain the directive; for fetch directives
  the browser falls back to default-src. Directives such as base-uri and
  frame-ancestors do not fall back to default-src.
* Explicit empty policy (显式空策略): CSP_X = [] is folded to "x-src": [].
  The serializer emits a bare directive name (for example connect-src) with an
  empty source list. This is different from omitting the directive and it does
  not inherit default-src. Python None in the new format instead removes the
  directive from the header.
* Inheritance (继承): two mechanisms are compared. @csp_update appends to the
  sources already produced from the settings and stacks with @csp_replace /
  @csp, while the CSP specification applies the default-src fallback to absent
  fetch directives. Explicit directives, including empty ones, always win over
  the default list.

The Worked Example And Its Look-Alike Trap
==========================================

csp.migration_compare.LEGACY_CSP_SETTINGS is a realistic historical settings
block. It covers an explicit default-src, script/style/image/font directives,
an explicit empty CSP_CONNECT_SRC, boolean and reporting directives, URL prefix
exclusions, report percentage and CSP_INCLUDE_NONCE_IN = ["script-src"].

NAIVE_NEW_POLICY is a first-pass translation that a team might deploy. Its
script-src entry is textually identical to CSP_SCRIPT_SRC (the SELF constant is
exactly the string "'self'"), but the CSP_INCLUDE_NONCE_IN coupling was left as
an unrecognised top-level INCLUDE_NONCE_IN key instead of adding the NONCE
sentinel to script-src. The drift is invisible on a plain view that never
generates a nonce, but on a view that renders a nonced script the legacy header
contains 'nonce-<random>' in script-src while the translated header does not.
The comparator canonicalises the random nonce and reports exactly this one drift
in the nonce_view scenario.

CORRECTED_NEW_POLICY is the faithful fold produced by fold_legacy_to_new (it
appends NONCE to script-src and scales CSP_REPORT_PERCENTAGE from a 0..1
fraction to 0..100). It matches the legacy interpretation in all nine
scenarios: plain view, nonce view, csp_update, csp_replace, update on an
explicit empty directive, csp whole-config override, stacked decorators,
csp_exempt and the report-only pipeline.

Running The Comparison Report
=============================

From the repository root, with the project virtualenv active:

.. code-block:: bash

    # Faithful fold: green deployment gate (exit code 0, zero drifts).
    python -m csp.migration_compare --mode corrected

    # First-pass translation with the designed look-alike trap
    # (exit code 1 and a per-directive drift report).
    python -m csp.migration_compare --mode naive

    # Run both reports and emit machine-readable JSON.
    python -m csp.migration_compare --mode both --json

    # Restrict the matrix to one scenario, e.g. the decorator update case.
    python -m csp.migration_compare --mode corrected --scenario decorator_update

The module defaults DJANGO_SETTINGS_MODULE to csp.tests.settings, so no new
settings module is required. The text report is written to stdout and the
process exit code is 1 when the selected candidate has any directive drift,
otherwise 0.

The regression suite for the workbench lives in
csp/tests/test_migration_compare.py and runs under the existing pytest /
pytest-django configuration:

.. code-block:: bash

    pytest csp/tests/test_migration_compare.py

Using The Comparator For A Real Project
========================================

Pass the project's actual old settings mapping and the candidate new policy to
run_comparison. The legacy side interprets CSP_* rules with the historical
semantics (preserving explicit empty lists and folding CSP_INCLUDE_NONCE_IN),
while the candidate side is executed by the real 4.0 middleware:

.. code-block:: python

    from csp.migration_compare import fold_legacy_to_new, render_text, run_comparison

    old_settings = {
        "CSP_DEFAULT_SRC": ["'self'", "https://cdn.example.com"],
        "CSP_SCRIPT_SRC": ["'self'"],
        "CSP_INCLUDE_NONCE_IN": ["script-src"],
    }
    candidate = fold_legacy_to_new(old_settings).policy

    report = run_comparison(
        legacy_settings=old_settings,
        new_policy=candidate,
        candidate_name="staging-candidate",
    )
    print(render_text(report))
    if not report.all_match:
        raise SystemExit(report.drift_count)

The structured ComparisonReport (also available as JSON via --json) contains
one ScenarioReport per view/decorator combination with parsed directive token
maps and per-directive match/drift diffs, plus a provenance table that labels
every old directive slot as explicit, explicit empty, defaulted or inherited.

Relation To The Built-In Check Command
======================================

python manage.py check uses csp.checks.migrate_settings to draft the new
configuration. That draft only copies truthy values, so an explicit empty list
such as CSP_CONNECT_SRC = [] is omitted; the workbench's fold_legacy_to_new
keeps it because the bare directive is observable in the header. The test suite
asserts this difference explicitly so the migration review can decide whether
an empty policy was intentional.
