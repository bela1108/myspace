#
# SPDX-License-Identifier: Apache-2.0
"""Group Bandit findings into audit cases.

The grouping is a presentation layer only.  It never merges or removes
Bandit findings: every input issue remains represented as an event.
"""

from __future__ import annotations

import collections
import datetime
import hashlib
import os
from importlib import metadata as importlib_metadata
from typing import Any

try:
    BANDIT_VERSION = importlib_metadata.version("bandit")
except importlib_metadata.PackageNotFoundError:
    BANDIT_VERSION = "unknown"

AUDIT_SCHEMA_VERSION = "1.0"

SHARED_CALL_ENTRY = "shared_call_entry"
SAME_MODULE_REPEATED_CALL = "same_module_repeated_call"
SINGLE_OCCURRENCE = "single_occurrence"

DUPLICATE_COPIES = "duplicate_copies"
MIXED_ENTRY_TOPOLOGY = "mixed_shared_entry_and_duplicate_copies"
SAME_ALERT_SIGNATURE = "same_alert_signature"


def normalize_relative_path(filename, base_dir=None):
    """Return a portable relative path without reading source files."""
    if not filename:
        return ""
    if filename == "<stdin>":
        return filename

    path = os.path.normpath(filename)
    if base_dir is not None:
        base = os.path.abspath(base_dir)
        target = path if os.path.isabs(path) else os.path.join(base, path)
        target = os.path.abspath(target)
    elif os.path.isabs(path):
        base = os.getcwd()
        target = os.path.abspath(path)
    else:
        return path

    try:
        return os.path.relpath(target, base)
    except ValueError:
        return path


def module_hierarchy(filename, module_qualname=None):
    """Return dotted module name and ordered hierarchy components."""
    if module_qualname:
        parts = [part for part in module_qualname.split(".") if part]
        if parts and parts[-1] == "__init__":
            parts.pop()
        if parts:
            return module_qualname, parts

    relative_file = normalize_relative_path(filename)
    if relative_file == "<stdin>":
        return "<stdin>", ["<stdin>"]

    module_path = os.path.splitext(relative_file)[0]
    parts = [
        part
        for part in module_path.replace(os.sep, "/").split("/")
        if part and part not in (".", "..")
    ]
    if parts and parts[-1] == "__init__":
        parts.pop()

    return ".".join(parts), parts


def entry_module(entry):
    """Split a qualified call entry into its defining module and name."""
    if not entry or "." not in entry:
        return "", []
    parts = entry.split(".")
    return ".".join(parts[:-1]), parts[:-1]


def _line_range(issue):
    line_range = list(getattr(issue, "linerange", None) or [])
    if not line_range and getattr(issue, "lineno", None) is not None:
        line_range = [issue.lineno]
    return line_range


def event_from_issue(issue, sequence, base_dir=None):
    relative_file = normalize_relative_path(issue.fname, base_dir)
    module_name, hierarchy = module_hierarchy(
        issue.fname, getattr(issue, "module_qualname", None)
    )
    operation_entry = (
        getattr(issue, "operation_qualname", None)
        or getattr(issue, "qualname", None)
        or ""
    )

    event = {
        "event_id": f"EVT-{sequence:04d}",
        "sequence": sequence,
        "relative_file": relative_file,
        "module": module_name,
        "module_hierarchy": hierarchy,
        "scope": getattr(issue, "scope_qualname", None) or "",
        "operation_entry": operation_entry,
        "operation_name": (
            operation_entry.rsplit(".", 1)[-1] if operation_entry else ""
        ),
        "line_number": issue.lineno,
        "line_range": _line_range(issue),
        "column_offset": issue.col_offset,
        "end_column_offset": issue.end_col_offset,
        "severity": issue.severity,
        "confidence": issue.confidence,
    }

    observed_at = getattr(issue, "observed_at", None)
    if observed_at:
        event["observed_at"] = observed_at

    return event


def _event_span(events):
    sequences = [event["sequence"] for event in events]
    line_numbers = [
        event["line_number"]
        for event in events
        if isinstance(event["line_number"], int)
    ]
    observed_times = [
        event["observed_at"] for event in events if event.get("observed_at")
    ]

    span = {
        "event_count": len(events),
        "sequence_start": min(sequences),
        "sequence_end": max(sequences),
        "scan_order_span": max(sequences) - min(sequences),
        "first_event_id": events[0]["event_id"],
        "last_event_id": events[-1]["event_id"],
    }

    if line_numbers:
        span["line_start"] = min(line_numbers)
        span["line_end"] = max(line_numbers)
        span["line_span"] = max(line_numbers) - min(line_numbers) + 1

    if observed_times:
        span["observed_start"] = min(observed_times)
        span["observed_end"] = max(observed_times)
        try:
            start = datetime.datetime.fromisoformat(min(observed_times))
            end = datetime.datetime.fromisoformat(max(observed_times))
            span["observed_duration_seconds"] = max(
                0.0, (end - start).total_seconds()
            )
        except ValueError:
            pass

    return span


def _case_classification(case):
    events = case["events"]
    if len(events) == 1:
        return SINGLE_OCCURRENCE

    files = {event["relative_file"] for event in events}
    entries = {event["operation_entry"] for event in events}

    if len(files) == 1:
        return SAME_MODULE_REPEATED_CALL
    if len(entries) == 1 and len(files) > 1:
        return SHARED_CALL_ENTRY
    return SAME_MODULE_REPEATED_CALL


def _review_disposition(classification):
    if classification == SHARED_CALL_ENTRY:
        return (
            "One resolved call entry supplies multiple events across "
            "modules; review as one case while retaining each finding."
        )
    if classification == SAME_MODULE_REPEATED_CALL:
        return (
            "Multiple events in one module are retained as separate "
            "findings."
        )
    return "A single finding forms its own audit case."


def _case_key(rule_id, rule_name, message, rule_version, event):
    entry = event["operation_entry"] or event["scope"] or event["module"]
    return (rule_id, rule_name, message, rule_version, entry)


def build_case_groups(issues, base_dir=None):
    """Build stable case groups from an ordered list of Bandit issues."""
    cases_by_key = {}
    key_order = []

    for sequence, issue in enumerate(issues, start=1):
        event = event_from_issue(issue, sequence, base_dir=base_dir)
        rule_version = getattr(issue, "rule_version", None) or BANDIT_VERSION
        key = _case_key(
            issue.test_id or "",
            issue.test or "",
            issue.text or "",
            rule_version,
            event,
        )

        if key not in cases_by_key:
            fingerprint = hashlib.sha256(
                "\x1f".join(str(part) for part in key).encode("utf-8")
            ).hexdigest()[:12]
            cases_by_key[key] = {
                "fingerprint": fingerprint,
                "rule_id": key[0],
                "rule_name": key[1],
                "message": key[2],
                "rule_version": key[3],
                "operation_entry": key[4],
                "events": [],
            }
            key_order.append(key)

        cases_by_key[key]["events"].append(event)

    case_groups = []
    for case_index, key in enumerate(key_order, start=1):
        case = cases_by_key[key]
        events = case["events"]
        classification = _case_classification(case)
        defining_module, defining_hierarchy = entry_module(
            case["operation_entry"]
        )

        location_index = []
        seen_locations = set()
        for event in events:
            location_key = event["relative_file"]
            if location_key in seen_locations:
                continue
            seen_locations.add(location_key)
            location_index.append(
                {
                    "relative_file": event["relative_file"],
                    "module": event["module"],
                    "module_hierarchy": event["module_hierarchy"],
                }
            )

        case_groups.append(
            {
                "case_id": f"CASE-{case_index:03d}",
                "fingerprint": case["fingerprint"],
                "classification": classification,
                "review_disposition": _review_disposition(classification),
                "rule": {
                    "id": case["rule_id"],
                    "name": case["rule_name"],
                    "version": case["rule_version"],
                    "message": case["message"],
                },
                "operation": {
                    "entry": case["operation_entry"],
                    "name": (
                        case["operation_entry"].rsplit(".", 1)[-1]
                        if case["operation_entry"]
                        else ""
                    ),
                    "defining_module": defining_module,
                    "defining_module_hierarchy": defining_hierarchy,
                },
                "event_count": len(events),
                "finding_count": len(events),
                "individual_findings_retained": True,
                "distinct_relative_files": sorted(
                    {event["relative_file"] for event in events}
                ),
                "module_locations": location_index,
                "events": events,
                "event_span": _event_span(events),
            }
        )

    return case_groups


def build_comparison_families(case_groups):
    """Cluster cases with identical rule text and operation base name."""
    families_by_key = collections.OrderedDict()

    for case in case_groups:
        rule = case["rule"]
        operation_name = case["operation"]["name"]
        family_key = (
            rule["id"],
            rule["version"],
            rule["message"],
            operation_name,
        )
        families_by_key.setdefault(family_key, []).append(case)

    families = []
    family_index = 0
    for family_key, members in families_by_key.items():
        if len(members) < 2:
            continue

        family_index += 1
        entries = {member["operation"]["entry"] for member in members}
        has_shared_entry = any(
            member["classification"] == SHARED_CALL_ENTRY for member in members
        )

        if has_shared_entry and len(entries) > 1:
            relationship = MIXED_ENTRY_TOPOLOGY
            interpretation = (
                "The same alert text and operation name allow side-by-side "
                "review. A shared-entry case has multiple call events from "
                "one resolved target; distinct local entries are copied "
                "implementations and remain separate cases and findings."
            )
        elif len(entries) > 1:
            relationship = DUPLICATE_COPIES
            interpretation = (
                "Distinct module-qualified entries with the same operation "
                "name indicate duplicated copies. Compare the members side "
                "by side, but count and track each case separately."
            )
        else:
            relationship = SAME_ALERT_SIGNATURE
            interpretation = (
                "Members share an alert signature but do not establish a "
                "copy or shared-entry relationship from static metadata."
            )

        families.append(
            {
                "family_id": f"FAMILY-{family_index:03d}",
                "relationship": relationship,
                "side_by_side_review": True,
                "comparison_basis": {
                    "rule_id": family_key[0],
                    "rule_version": family_key[1],
                    "issue_text": family_key[2],
                    "operation_name": family_key[3],
                },
                "case_count": len(members),
                "finding_count": sum(
                    member["finding_count"] for member in members
                ),
                "members": [
                    {
                        "case_id": member["case_id"],
                        "classification": member["classification"],
                        "operation_entry": member["operation"]["entry"],
                        "distinct_relative_files": member[
                            "distinct_relative_files"
                        ],
                        "module_locations": member["module_locations"],
                        "event_count": member["event_count"],
                        "event_span": member["event_span"],
                    }
                    for member in members
                ],
                "interpretation": interpretation,
            }
        )

    return families


def _rule_version_index(case_groups):
    index = {}
    for case in case_groups:
        rule = case["rule"]
        key = (rule["id"], rule["name"], rule["version"])
        index[key] = {
            "test_id": rule["id"],
            "test_name": rule["name"],
            "rule_version": rule["version"],
        }
    return list(index.values())


def build_audit_report(
    issues,
    generated_at=None,
    base_dir=None,
    skipped=None,
    metrics=None,
):
    """Build the complete source-free audit grouping report."""
    case_groups = build_case_groups(issues, base_dir=base_dir)
    families = build_comparison_families(case_groups)
    classification_counts = collections.Counter(
        case["classification"] for case in case_groups
    )

    report: dict[str, Any] = {
        "audit_schema": f"bandit.audit_groups/{AUDIT_SCHEMA_VERSION}",
        "generated_at": generated_at
        or datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "policy": {
            "source_snippets_included": False,
            "findings_deduplicated": False,
            "grouping_is_representation_only": True,
        },
        "summary": {
            "finding_count": len(issues),
            "case_count": len(case_groups),
            "comparison_family_count": len(families),
            "classification_counts": dict(
                sorted(classification_counts.items())
            ),
            "shared_call_entry_event_count": sum(
                case["event_count"]
                for case in case_groups
                if case["classification"] == SHARED_CALL_ENTRY
            ),
            "standalone_case_event_count": sum(
                case["event_count"]
                for case in case_groups
                if case["classification"] == SINGLE_OCCURRENCE
            ),
        },
        "rule_versions": _rule_version_index(case_groups),
        "case_groups": case_groups,
        "comparison_families": families,
        "errors": [
            {"filename": filename, "reason": reason}
            for filename, reason in (skipped or [])
        ],
    }

    if metrics is not None:
        report["metrics"] = metrics

    return report


def render_audit_summary(report):
    """Render a compact, source-free text view for terminal demos."""
    lines = [
        f"Audit cases {report['audit_schema']} "
        f"at {report['generated_at']}",
        (
            f"Findings={report['summary']['finding_count']} "
            f"Cases={report['summary']['case_count']} "
            f"Families={report['summary']['comparison_family_count']}"
        ),
    ]

    for case in report["case_groups"]:
        rule = case["rule"]
        files = ", ".join(case["distinct_relative_files"])
        lines.append(
            f"{case['case_id']} [{case['classification']}] "
            f"{rule['id']}@{rule['version']} {rule['name']} "
            f"events={case['event_count']} files={files}"
        )
        lines.append(f"  entry: {case['operation']['entry']}")
        for event in case["events"]:
            lines.append(
                f"  - {event['event_id']} {event['relative_file']}:"
                f"{event['line_number']} scope={event['scope']}"
            )

    for family in report["comparison_families"]:
        lines.append(
            f"{family['family_id']} [{family['relationship']}] "
            f"cases={family['case_count']} findings="
            f"{family['finding_count']}"
        )
        for member in family["members"]:
            lines.append(
                f"  side-by-side {member['case_id']} "
                f"{member['operation_entry']} "
                f"files={', '.join(member['distinct_relative_files'])}"
            )

    return "\n".join(lines)
