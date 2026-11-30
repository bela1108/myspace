Coverage-aware gate aggregation
===============================

``bandit.gate`` combines several Bandit reports from the same artifact into
one release decision.  It is intentionally not a finding-count aggregator.
The gate checks the scope the caller says it is responsible for, the number of
*independent* observation lenses behind that scope, and the provenance of
every blocking finding.

Why finding counts are not coverage
-----------------------------------

A report with ``"results": []`` says that the configured rules found nothing
in the files the run actually observed.  It does not say that every approved
release artifact was observed.  :mod:`bandit.gate` uses Bandit's ``metrics``
file keys as the observed coverage, so an artifact missing from every report
fails the gate even when all reports are clean.  Files listed in ``errors``
are removed from successful coverage because an unparseable file was not
observed reliably.

The fixture at ``tests/fixtures/gate/zero_alert`` demonstrates this.  A
file-side run and a configuration-entry run both have zero results, but the
approved ``scripts/publish.py`` artifact appears in neither report::

    python -m bandit.gate tests/fixtures/gate/zero_alert/gate.json

The command exits non-zero with ``scope_not_observed`` for that artifact.

Library use
-----------

Build :class:`bandit.gate.Observation` objects from native Bandit JSON and
evaluate them against a :class:`bandit.gate.ScopeSpec`::

    from bandit.gate import Observation, ScopeSpec, evaluate_gate

    first = Observation(
        observation_id="file-side",
        config={"tests": ["B101", "B602"]},
        domain="files",
        covered_paths=("src/app.py",),
        findings=(),
        source="reports/file-side.json",
    )
    second = Observation(
        observation_id="config-entry",
        config={"tests": ["B105", "B108"]},
        domain="config-entry",
        covered_paths=("setup.py",),
        findings=(),
        source="reports/config-entry.json",
    )
    result = evaluate_gate(
        ScopeSpec(required=("src/app.py", "setup.py")),
        [first, second],
    )
    assert result.passed
    print(result.to_dict())

For native reports, :func:`bandit.gate.observation_from_bandit_report` fills
``covered_paths`` from the ``metrics`` section and converts ``results`` and
``errors``.  :class:`bandit.gate.GateAggregator` is the incremental form of
the same operation and is itself callable.

Independence, duplicates and complementary coverage
---------------------------------------------------

Independence is defined by the effective rule configuration, not by run IDs,
timestamps, report paths or target selection.  Presentation-only settings
such as ``format`` and ``verbose`` are ignored; ``targets``, ``include``,
``exclude`` and ``exclude_dirs`` describe what was observed rather than which
checks were run, so they do not create a new lens either.  List-valued
settings such as ``tests`` and ``skips`` are order-insensitive.  Two runs with
the same fingerprint are one lens and are reported under ``duplicates``; they
do not satisfy a two-lens requirement, even if their target selections differ.
Different fingerprints are distinct lenses and may cover different parts of
the same scope.  When their union covers the scope and all lenses contribute,
the coverage mode is ``complementary``; identical scoped coverage from
distinct configurations is ``redundant``, and a second lens that adds no new
scope is ``overlapping``.

Consequently, splitting one rule configuration across two target selections
does not satisfy the two-lens requirement.  The runs provide complementary
coverage, but they are the same observation method; a genuinely different
configuration or a different independently configured scanner is needed.

Configuration files are parsed rather than fingerprinted by formatting or
path.  JSON and YAML files may contain Bandit settings directly; TOML uses
``[tool.bandit]`` and INI uses ``[bandit]``.  Two copies of the same rules with
different indentation, comments or target selections therefore remain one
lens.

By default each required artifact needs one observer and the environment
needs ``min_independent_observations`` distinct lenses.  Set
``min_observers_per_artifact`` to ``2`` when every artifact must itself be
observed twice rather than covered by complementary lenses.

Finding provenance
------------------

Findings are merged by file, line, test and severity so that duplicate
reports do not inflate the count.  Each merged finding keeps every
``FindingSource`` that produced it: observation ID, lens ID, configuration
fingerprint, responsibility domain, report source, scanner and scanner
version.  This is true for findings outside the declared scope as well.  A
HIGH severity finding always appears under ``findings.blocking`` with its
sources, and the failure reason repeats the keys and sources.

Gate specification
------------------

The CLI consumes a JSON specification::

    {
      "scope": ["src/app.py", "setup.py", "scripts/publish.py"],
      "policy": {
        "min_independent_observations": 2,
        "min_observers_per_artifact": 1,
        "blocking_severities": ["HIGH"]
      },
      "observations": [
        {
          "id": "file-side",
          "domain": "files",
          "config": {"tests": ["B101", "B602"]},
          "report": "file-side.json"
        },
        {
          "id": "config-entry",
          "domain": "config-entry",
          "config": {"tests": ["B105", "B108"]},
          "report": "config-entry.json"
        }
      ]
    }

``root`` defaults to the directory containing the specification; report paths
are resolved relative to the same directory.  Directory and glob entries in
``scope`` are expanded against ``root`` when it exists, so an over-broad
pattern cannot hide an unobserved file.  A scope entry that cannot be
expanded is retained verbatim and the gate fails closed.

The CLI writes the complete JSON result to stdout and exits ``0`` for a pass,
``1`` for a gate failure and ``2`` for an invalid specification.  Use
``--format text`` for a short summary and ``--root`` or
``--min-independent-observations`` to override the specification.
