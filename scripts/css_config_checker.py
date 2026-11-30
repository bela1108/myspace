#!/usr/bin/env python3
"""Offline checker proving a tenant CSSSanitizer config only tightens a
department config.

Reads two CSSSanitizer config files (JSON) and compares them without
needing a running platform:

* HTML/SVG usage scope: 'allowed_css_properties' (HTML scope) and
  'allowed_svg_properties' (SVG scope) are compared per scope and as
  the effective union that 'CSSSanitizer.sanitize_css' actually
  enforces (it accepts a declaration when the name is in *either* set).
* Duplicate declarations: entries are normalized (trimmed, lowercased)
  and duplicates are reported instead of silently ignored.
* Supportable property categories: each property is classified as
  'html' (in bleach's shipped ALLOWED_CSS_PROPERTIES), 'svg' (in
  ALLOWED_SVG_PROPERTIES) or 'extension' (unknown to this bleach
  build). Differences on extensions cannot be proven safe, so they
  yield an explicit 'unknown' verdict.
* Cross-check: with --verify the predicted difference is replayed
  through the real 'CSSSanitizer.sanitize_css' when tinycss2 is
  importable, otherwise through a builtin reference implementation of
  the same keep/drop semantics, and the observed outputs must match
  the prediction.

Usage:

    python scripts/css_config_checker.py DEPARTMENT.json TENANT.json [--verify] [--json]

Exit codes: 0 = tightened/equal, 1 = loosened, 2 = unknown, 3 = usage error.
"""

import argparse
import ast
import json
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSS_SANITIZER_SOURCE = os.path.join(REPO_ROOT, "bleach", "css_sanitizer.py")

VERDICT_TIGHTENED = "tightened"
VERDICT_EQUAL = "equal"
VERDICT_LOOSENED = "loosened"
VERDICT_UNKNOWN = "unknown"

CATEGORY_HTML = "html"
CATEGORY_SVG = "svg"
CATEGORY_EXTENSION = "extension"


def load_known_property_sets(source_path=CSS_SANITIZER_SOURCE):
    """Extract ALLOWED_CSS_PROPERTIES / ALLOWED_SVG_PROPERTIES from
    bleach/css_sanitizer.py without importing it (tinycss2 may be absent)."""
    with open(source_path, "r", encoding="utf-8") as fp:
        tree = ast.parse(fp.read(), filename=source_path)
    wanted = {"ALLOWED_CSS_PROPERTIES", "ALLOWED_SVG_PROPERTIES"}
    found = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id in wanted:
                values = []
                for elt in ast.walk(node.value):
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        values.append(elt.value)
                found[target.id] = frozenset(values)
    missing = wanted - set(found)
    if missing:
        raise ValueError("could not extract %s from %s" % (sorted(missing), source_path))
    return found["ALLOWED_CSS_PROPERTIES"], found["ALLOWED_SVG_PROPERTIES"]


def normalize_properties(raw_entries, scope_name, config_name, report):
    """Normalize a raw config list: coerce, trim, lowercase, dedupe.

    Duplicate declarations are recorded in the report and collapsed.
    """
    if raw_entries is None:
        raw_entries = []
    if not isinstance(raw_entries, list):
        raise ValueError(
            "%s: %s must be a list, got %s" % (config_name, scope_name, type(raw_entries).__name__)
        )
    seen = []
    duplicates = []
    for entry in raw_entries:
        if not isinstance(entry, str):
            raise ValueError(
                "%s: %s entries must be strings, got %r" % (config_name, scope_name, entry)
            )
        normalized = entry.strip().lower()
        if not normalized:
            continue
        if normalized in seen:
            duplicates.append(entry)
        else:
            seen.append(normalized)
    if duplicates:
        report["duplicates"].append(
            {
                "config": config_name,
                "scope": scope_name,
                "entries": duplicates,
                "note": "duplicate declarations collapsed during normalization",
            }
        )
    return frozenset(seen)


def load_config(path, report):
    config_name = os.path.basename(path)
    with open(path, "r", encoding="utf-8") as fp:
        data = json.load(fp)
    if not isinstance(data, dict):
        raise ValueError("%s: top-level JSON value must be an object" % config_name)
    unknown_keys = sorted(set(data) - {"allowed_css_properties", "allowed_svg_properties"})
    if unknown_keys:
        report["warnings"].append(
            "%s: ignoring unknown keys %s" % (config_name, unknown_keys)
        )
    return {
        "name": config_name,
        "html": normalize_properties(
            data.get("allowed_css_properties"), "allowed_css_properties", config_name, report
        ),
        "svg": normalize_properties(
            data.get("allowed_svg_properties"), "allowed_svg_properties", config_name, report
        ),
    }


def categorize(prop, known_html, known_svg):
    in_html = prop in known_html
    in_svg = prop in known_svg
    if in_html and in_svg:
        return CATEGORY_HTML + "+" + CATEGORY_SVG
    if in_html:
        return CATEGORY_HTML
    if in_svg:
        return CATEGORY_SVG
    return CATEGORY_EXTENSION


def is_extension(category):
    return category == CATEGORY_EXTENSION


def compare_configs(department, tenant, known_html, known_svg):
    """Compare effective (union) capabilities and per-scope capabilities."""
    scopes = {
        "effective": (
            department["html"] | department["svg"],
            tenant["html"] | tenant["svg"],
        ),
        "html": (department["html"], tenant["html"]),
        "svg": (department["svg"], tenant["svg"]),
    }
    diffs = []
    for scope, (dept_set, tenant_set) in scopes.items():
        for prop in sorted(tenant_set - dept_set):
            diffs.append(
                {
                    "property": prop,
                    "scope": scope,
                    "direction": "added",
                    "category": categorize(prop, known_html, known_svg),
                }
            )
        for prop in sorted(dept_set - tenant_set):
            diffs.append(
                {
                    "property": prop,
                    "scope": scope,
                    "direction": "removed",
                    "category": categorize(prop, known_html, known_svg),
                }
            )
    return diffs


def verdict_from_diffs(diffs):
    effective = [d for d in diffs if d["scope"] == "effective"]
    if any(d["direction"] == "added" and not is_extension(d["category"]) for d in effective):
        return VERDICT_LOOSENED
    if any(is_extension(d["category"]) for d in effective):
        return VERDICT_UNKNOWN
    if any(d["direction"] == "added" for d in effective):
        return VERDICT_LOOSENED
    if any(d["direction"] == "removed" for d in effective):
        return VERDICT_TIGHTENED
    return VERDICT_EQUAL


def reference_sanitize(style, allowed_properties):
    """Reference re-implementation of CSSSanitizer.sanitize_css keep/drop
    semantics for plain declaration lists (no tinycss2 dependency).

    Declarations whose lowercased name is not in 'allowed_properties'
    are dropped; at-rules and unparseable fragments are dropped, matching
    the NOTE in bleach/css_sanitizer.py.
    """
    kept = []
    for chunk in style.split(";"):
        chunk = chunk.strip()
        if not chunk or ":" not in chunk:
            continue
        name, _, value = chunk.partition(":")
        name = name.strip().lower()
        value = value.strip()
        if not name or not value or name.startswith("@"):
            continue
        if name in allowed_properties:
            kept.append("%s: %s" % (name, value))
    return "; ".join(kept)


def sanitize_with_engine(style, allowed_properties):
    """Sanitize with the real CSSSanitizer when importable, else the
    builtin reference implementation. Returns (engine_name, output)."""
    try:
        from bleach.css_sanitizer import CSSSanitizer
    except ImportError:
        return "builtin-reference", reference_sanitize(style, allowed_properties)
    sanitizer = CSSSanitizer(
        allowed_css_properties=allowed_properties,
        allowed_svg_properties=frozenset(),
    )
    return "bleach.CSSSanitizer", sanitizer.sanitize_css(style)


def observed_properties(sanitized_style):
    observed = set()
    for chunk in sanitized_style.split(";"):
        name, sep, _ = chunk.partition(":")
        if sep and name.strip():
            observed.add(name.strip().lower())
    return observed


def cross_check(department, tenant, diffs):
    """Replay the predicted effective difference through an actual
    sanitizer and confirm the observed outputs match the prediction."""
    dept_effective = department["html"] | department["svg"]
    tenant_effective = tenant["html"] | tenant["svg"]
    probe_props = sorted(dept_effective | tenant_effective)
    if not probe_props:
        return {"engine": None, "ok": True, "mismatches": [], "probe_style": "",
                "department_output": "", "tenant_output": ""}
    probe_style = "; ".join("%s: inherit" % prop for prop in probe_props)

    engine, dept_out = sanitize_with_engine(probe_style, dept_effective)
    tenant_engine, tenant_out = sanitize_with_engine(probe_style, tenant_effective)
    assert tenant_engine == engine

    predicted_added = {
        d["property"]
        for d in diffs
        if d["scope"] == "effective" and d["direction"] == "added"
    }

    dept_observed = observed_properties(dept_out)
    tenant_observed = observed_properties(tenant_out)
    observed_removed = dept_observed - tenant_observed
    observed_added = tenant_observed - dept_observed

    # Extensions are not provable by static comparison; only require the
    # cross-check to match on known (non-extension) predictions.
    mismatches = []
    checkable_removed = {
        d["property"]
        for d in diffs
        if d["scope"] == "effective"
        and d["direction"] == "removed"
        and not is_extension(d["category"])
    }
    checkable_added = {
        d["property"]
        for d in diffs
        if d["scope"] == "effective"
        and d["direction"] == "added"
        and not is_extension(d["category"])
    }
    if not checkable_removed <= observed_removed:
        mismatches.append(
            "predicted-removed but still present in tenant output: %s"
            % sorted(checkable_removed - observed_removed)
        )
    if not checkable_added <= observed_added:
        mismatches.append(
            "predicted-added but missing from tenant output: %s"
            % sorted(checkable_added - observed_added)
        )
    unexpected_added = observed_added - predicted_added
    if unexpected_added:
        mismatches.append(
            "tenant output gained unpredicted properties: %s" % sorted(unexpected_added)
        )
    return {
        "engine": engine,
        "ok": not mismatches,
        "mismatches": mismatches,
        "probe_style": probe_style,
        "department_output": dept_out,
        "tenant_output": tenant_out,
    }


def build_report(department_path, tenant_path, verify=False):
    report = {"duplicates": [], "warnings": []}
    known_html, known_svg = load_known_property_sets()
    department = load_config(department_path, report)
    tenant = load_config(tenant_path, report)
    diffs = compare_configs(department, tenant, known_html, known_svg)
    verdict = verdict_from_diffs(diffs)
    report.update(
        {
            "department": department_path,
            "tenant": tenant_path,
            "verdict": verdict,
            "diffs": diffs,
            "known_categories": {
                "html": sorted(known_html),
                "svg": sorted(known_svg),
            },
        }
    )
    if verify:
        report["cross_check"] = cross_check(department, tenant, diffs)
    return report


def format_report(report):
    lines = []
    lines.append("department config: %s" % report["department"])
    lines.append("tenant config:     %s" % report["tenant"])
    lines.append("verdict:           %s" % report["verdict"].upper())
    for warning in report["warnings"]:
        lines.append("warning: %s" % warning)
    for dup in report["duplicates"]:
        lines.append(
            "duplicates: %s [%s] %s (%s)"
            % (dup["config"], dup["scope"], ", ".join(dup["entries"]), dup["note"])
        )
    if report["diffs"]:
        lines.append("differences:")
        for diff in report["diffs"]:
            lines.append(
                "  %-8s %-10s %-10s %s"
                % (diff["direction"], diff["scope"], diff["category"], diff["property"])
            )
    else:
        lines.append("differences: none")
    if report["verdict"] == VERDICT_UNKNOWN:
        lines.append(
            "note: differences involve extension properties outside this bleach"
            " build's known html/svg categories; cannot prove tightening -> UNKNOWN"
        )
    cross = report.get("cross_check")
    if cross:
        lines.append("cross-check engine: %s" % cross["engine"])
        lines.append("cross-check probe:  %s" % cross["probe_style"])
        lines.append("  department output: %s" % (cross["department_output"] or "(empty)"))
        lines.append("  tenant output:     %s" % (cross["tenant_output"] or "(empty)"))
        if cross["ok"]:
            lines.append("cross-check: OK (observed sanitizer output matches prediction)")
        else:
            lines.append("cross-check: FAILED")
            for mismatch in cross["mismatches"]:
                lines.append("  - %s" % mismatch)
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("department", help="department (baseline) config JSON")
    parser.add_argument("tenant", help="tenant (merged) config JSON")
    parser.add_argument(
        "--verify",
        action="store_true",
        help="replay the predicted diff through an actual sanitizer and compare",
    )
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)

    try:
        report = build_report(args.department, args.tenant, verify=args.verify)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 3

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_report(report))

    if report.get("cross_check") and not report["cross_check"]["ok"]:
        return 1
    return {
        VERDICT_TIGHTENED: 0,
        VERDICT_EQUAL: 0,
        VERDICT_LOOSENED: 1,
        VERDICT_UNKNOWN: 2,
    }[report["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
