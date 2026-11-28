=====================
Release gate demo
=====================

An explainable, fully offline acceptance check that keeps debug
components out of production packages.

Background
----------

The release gate must spot debug components that leak into production
packages.  One packaging stage keeps *part* of the development
dependency declarations (AssemblyRef rows) while dropping the
referenced payloads, so a naive "references a dev component" check
would either cry wolf or stay silent for the wrong reason.

The gate (``dnfile.gate``) reads two pieces of evidence straight from
each assembly's metadata -- the Assembly table flags
(``afEnableJITcompileTracking`` / ``afDisableJITcompileOptimizer``) and
the ``DebuggableAttribute`` ``DebuggingModes`` value -- and evaluates
them against a named policy profile plus an explicit allowlist.
Findings are reported in three separate buckets:

* **Confirmed violations** -- hard debug-build evidence not covered by
  the allowlist (release policy only).
* **Missing information** -- assemblies without any build-configuration
  evidence, and dependency declarations retained by the packaging stage
  whose payload is absent (cannot be confirmed, must not be counted as
  violations).
* **Introduction sources** -- every finding is attributed to the
  packaged assemblies whose AssemblyRef declarations pull the component
  in (or ``<package-root>``).

Same field, different policy
----------------------------

``run_demo.py`` builds two synthetic packages that mimic normal build
output and evaluates each with its matching profile:

* ``output/dev-report.txt`` -- development build under the ``dev``
  policy: ``Contoso.Billing.Core`` carries
  ``DebuggableAttribute.DisableOptimizations`` and is *allowed*
  (expected in development).
* ``output/release-report.txt`` -- release build under the ``release``
  policy: the **same field with the same value** on the same component
  is a *confirmed violation*, attributed to
  ``Contoso.Billing.Service`` as its introduction source.  The retained
  ``Contoso.DevTools.TestHooks`` declaration (payload dropped by
  packaging) and the attribute-less ``Contoso.Legacy.Util`` are
  reported as missing information instead of violations.

Regenerate the samples from the repository root::

    PYTHONPATH=src python examples/release_gate/run_demo.py

Use the gate directly on a real package directory::

    PYTHONPATH=src python -m dnfile.gate /path/to/package --policy release
    PYTHONPATH=src python -m dnfile.gate /path/to/package --policy-file policy.json --format json

The exit status is 0 when no confirmed violations exist, so the command
drops straight into a CI gate.  A policy file looks like::

    {
      "profile": "release",
      "allow": [
        {"name": "Contoso.Billing.Core", "reason": "legacy, rebuild scheduled (SEC-1234)"}
      ]
    }

Allowlist entries require a reason so every suppressed violation stays
explainable in the report.
