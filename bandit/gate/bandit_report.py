"""Adapters from native Bandit JSON reports to gate observations."""

import json
import os
from collections.abc import Mapping

from bandit.gate.models import Finding
from bandit.gate.models import Observation
from bandit.gate.models import ScanError
from bandit.gate.scope import to_scope_path


def load_report(report):
    """Load a Bandit JSON report from a mapping, path or file object."""
    if isinstance(report, Mapping):
        return report
    if hasattr(report, "read"):
        return json.load(report)
    with open(os.path.expanduser(str(report)), encoding="utf-8") as stream:
        return json.load(stream)


def _result_entries(report):
    results = report.get("results") or []
    if isinstance(results, Mapping):
        entries = []
        for value in results.values():
            if isinstance(value, list):
                entries.extend(value)
            elif isinstance(value, Mapping):
                entries.append(value)
        return entries
    return list(results)


def _error_entries(report):
    entries = report.get("errors") or []
    if isinstance(entries, Mapping):
        return [
            {"filename": key, "reason": value}
            if isinstance(value, str)
            else dict(value, filename=key)
            for key, value in entries.items()
        ]
    return list(entries)


def _metric_paths(report, root):
    metrics = report.get("metrics") or {}
    if not isinstance(metrics, Mapping):
        return ()
    return tuple(
        to_scope_path(key, root)
        for key in metrics
        if key not in ("_totals", "total", "__totals__")
    )


def observation_from_bandit_report(
    report,
    observation_id,
    *,
    config=None,
    lens_id=None,
    domain="unspecified",
    source=None,
    scanner_version=None,
    covered_paths=None,
    root=None,
):
    """Build an :class:`Observation` from a native Bandit JSON report.

    When ``covered_paths`` is omitted, the file keys in Bandit's ``metrics``
    section are used as the observed coverage.  A file listed in ``errors`` is
    removed from successful coverage: an unparseable file must not be treated
    as observed merely because Bandit emitted a metric for it.
    """
    if isinstance(report, (str, os.PathLike)):
        source = source or str(report)
    report = load_report(report)
    if not isinstance(report, Mapping):
        raise TypeError("Bandit report must be a JSON object")

    errors = tuple(
        ScanError.from_mapping(entry) for entry in _error_entries(report)
    )
    error_paths = {
        to_scope_path(error.filename, root)
        for error in errors
        if error.filename
    }

    if covered_paths is None:
        observed = _metric_paths(report, root)
    else:
        observed = tuple(
            to_scope_path(path, root) for path in covered_paths
        )
    observed = tuple(path for path in observed if path not in error_paths)

    findings = tuple(
        Finding.from_mapping(entry) for entry in _result_entries(report)
    )
    if root:
        findings = tuple(
            Finding(
                filename=to_scope_path(finding.filename, root),
                test_id=finding.test_id,
                test_name=finding.test_name,
                severity=finding.severity,
                confidence=finding.confidence,
                line_number=finding.line_number,
                line_range=finding.line_range,
                issue_text=finding.issue_text,
                cwe_id=finding.cwe_id,
                col_offset=finding.col_offset,
            )
            for finding in findings
        )

    version = scanner_version
    if version is None:
        version = report.get("bandit_version")
        if version is None:
            version = report.get("scanner_version")

    return Observation(
        observation_id=observation_id,
        config=config,
        lens_id=lens_id,
        domain=domain,
        covered_paths=observed,
        findings=findings,
        errors=errors,
        source=source,
        scanner_version=version,
    )
