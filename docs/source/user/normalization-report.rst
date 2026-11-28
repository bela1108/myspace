.. _normalization-report:

=====================================
 Normalization Compatibility Reports
=====================================

Before changing URI normalization rules it is useful to compare the current
rules with a candidate implementation.  The
:mod:`rfc3986.normalization_report` module builds that comparison locally and
deterministically.  It does not resolve host names, fetch links, or otherwise
use the network.

The report keeps every original input next to both interpretations, so a
normalized value can always be mapped back to the URI string that produced it.
This is important when reviewing an allowlist of internal documentation links:
two different inputs that normalize to the same value should be reviewed
together, while inputs that only the legacy rules rewrite need extra care.

Manifest Format
===============

The command-line interface reads a JSON manifest.  ``original`` is required for
every case.  If a case list has lost its original values, report generation
stops and asks for the missing data instead of producing a lossy report.

``approved_hosts`` accepts exact host names and ``*.example`` wildcards.  Use
reserved test domains such as ``example.com`` and ``*.internal.example``; the
report never performs DNS lookups or HTTP requests.

.. code-block:: json

    {
      "approved_hosts": [
        "docs.internal.example",
        "*.wiki.internal.example"
      ],
      "cases": [
        {
          "name": "docs-home-upper",
          "original": "HTTP://DOCS.INTERNAL.EXAMPLE:80/guide/./",
          "group": "docs-home"
        },
        {
          "name": "docs-home-canonical",
          "original": "http://docs.internal.example/guide/",
          "group": "docs-home"
        }
      ]
    }

Running the Report
==================

.. prompt:: bash

    python -m rfc3986.normalization_report manifest.json
    python -m rfc3986.normalization_report manifest.json --format json \
        --output report.json

The text output shows the original value, the legacy result, the candidate
result, and the approval decision for each case.  ``--fail-on-change`` returns
a non-zero status when the candidate changes a normalized value, which is
useful in a pre-upgrade review pipeline.

Exit statuses are:

``0``
    The report has no problems (and, with ``--fail-on-change``, no changes).

``1``
    A problem was found, or a change was found with ``--fail-on-change``.

``2``
    The manifest could not be read or a required original value is missing.

Python API
==========

The same report can be built in Python without reading a file:

.. code-block:: python

    from rfc3986.normalization_report import NormalizationCase
    from rfc3986.normalization_report import build_report

    report = build_report(
        [
            NormalizationCase(
                name="upper",
                original="HTTP://DOCS.INTERNAL.EXAMPLE:80/guide/./",
                group="docs",
            ),
            NormalizationCase(
                name="canonical",
                original="http://docs.internal.example/guide/",
                group="docs",
            ),
        ],
        approved_hosts=["docs.internal.example"],
    )
    assert report.ok
    assert report.originals_for(
        "http://docs.internal.example/guide/"
    ) == (
        "HTTP://DOCS.INTERNAL.EXAMPLE:80/guide/./",
        "http://docs.internal.example/guide/",
    )

``report.originals_for(value)`` defaults to the candidate interpretation and
accepts ``rule="legacy"`` for the old rules.  ``report.entry_for(original)``
returns the complete entry, including parsed components and any normalization
error.  ``report.to_json()`` produces a stable, machine-readable artifact for
the security review.

Candidate Rules
===============

The candidate normalizer
(:func:`rfc3986.normalization_report.strict_normalize_uri`) is deliberately
fail-closed:

* scheme and host casing are normalized;
* percent-encoded unreserved characters are decoded before dot segments are
  removed;
* reserved percent encodings are preserved;
* default ports and the empty root path are normalized for schemes that define
  them;
* trailing dots on reg-name hosts are removed;
* ambiguous authorities, encoded separators in hosts, invalid percent escapes,
  and relative references raise ``ValueError`` instead of being rewritten.

The legacy rules remain the default for :func:`rfc3986.normalize_uri`; this
module is an audit aid, not a silent behavior change.
