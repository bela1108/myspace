# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
Optional path coverage review for in-toto supply chains.

The standard in-toto verifier enforces signed step thresholds and artifact
rules, but a final signature alone does not explain which legal branch produced
an artifact.  This module adds an opt-in ``path_coverage`` policy to a layout
and evaluates signed link evidence against declared routes.  It reports whether
each reviewed artifact has a complete legal path (``allowed``), evidence of an
illegal shortcut or rejected gate (``blocked``), or not-yet-available evidence
(``pending``).

The reviewer is deliberately evidence-oriented: it consumes reduced link
objects (or link-like metadata) and can be called after normal signature and
rule verification.  Sublayout reports attached to a summary link under
``link.path_coverage["path_review"]`` are included in the parent report.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import asdict, dataclass, field
from typing import Any

import securesystemslib.exceptions

from in_toto.exceptions import PathCoverageError
from in_toto.models.link import FILENAME_FORMAT

POLICY_VERSION = 1

STATUS_ALLOWED = "allowed"
STATUS_BLOCKED = "blocked"
STATUS_PENDING = "pending"
STATUS_NOT_SELECTED = "not_selected"

NODE_COVERED = "covered"
NODE_MISSING = "missing"
NODE_DENIED = "denied"
NODE_PENDING = "pending"

REASON_MISSING_ACCEPTANCE = "missing_internal_acceptance"
REASON_AWAITING_ACCEPTANCE = "awaiting_internal_acceptance"
REASON_DENIED_ACCEPTANCE = "internal_acceptance_rejected"
REASON_INCOMPLETE_ROUTE = "incomplete_route_evidence"
REASON_CHILD_BLOCKED = "sublayout_blocked"
REASON_CHILD_PENDING = "sublayout_pending"


@dataclass
class PathCoverageReport:
    """Serializable result of one path coverage review."""

    status: str
    targets: list[dict[str, Any]] = field(default_factory=list)
    convergence: list[dict[str, Any]] = field(default_factory=list)
    sublayout_reports: list[dict[str, Any]] = field(default_factory=list)
    policy_version: int = POLICY_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


def validate_path_coverage_policy(  # noqa: C901, PLR0912
    policy: dict[str, Any] | None, layout: Any = None
) -> dict[str, Any] | None:
    """Validate and normalize an optional layout ``path_coverage`` policy.

    Arguments:
      policy: The raw ``path_coverage`` dictionary from a layout.
      layout: Optional layout used to check that route nodes name known steps
          or inspections.

    Raises:
      securesystemslib.exceptions.FormatError: The policy is malformed or
          references unknown supply-chain items.

    Returns:
      A normalized policy dictionary, or ``None`` when the extension is absent.
    """
    if policy is None:
        return None

    if not isinstance(policy, dict):
        raise securesystemslib.exceptions.FormatError(
            "Invalid path_coverage policy: expected a dictionary."
        )

    version = policy.get("version", POLICY_VERSION)
    if version != POLICY_VERSION:
        raise securesystemslib.exceptions.FormatError(
            f"Unsupported path_coverage policy version: {version!r}."
            f" Expected {POLICY_VERSION}."
        )

    raw_targets = policy.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise securesystemslib.exceptions.FormatError(
            "Invalid path_coverage policy: 'targets' must be a non-empty list."
        )

    targets = []
    for target_index, raw_target in enumerate(raw_targets):
        if not isinstance(raw_target, dict):
            raise securesystemslib.exceptions.FormatError(
                f"path_coverage targets[{target_index}] must be a dictionary."
            )

        artifact = raw_target.get("artifact")
        if not isinstance(artifact, str) or not artifact:
            raise securesystemslib.exceptions.FormatError(
                "path_coverage target 'artifact' must be a non-empty string."
            )

        terminal_step = raw_target.get("terminal_step")
        if terminal_step is not None and (
            not isinstance(terminal_step, str) or not terminal_step
        ):
            raise securesystemslib.exceptions.FormatError(
                "path_coverage target 'terminal_step' must be a non-empty string."
            )

        raw_routes = raw_target.get("routes")
        if not isinstance(raw_routes, list) or not raw_routes:
            raise securesystemslib.exceptions.FormatError(
                f"path_coverage target '{artifact}' requires a non-empty"
                " 'routes' list."
            )

        routes = []
        route_names = set()
        for route_index, raw_route in enumerate(raw_routes):
            route = _validate_route(raw_route, artifact, route_index)
            if route["name"] in route_names:
                raise securesystemslib.exceptions.FormatError(
                    f"Duplicate path coverage route name '{route['name']}'"
                    f" for artifact '{artifact}'."
                )
            route_names.add(route["name"])

            if layout is not None:
                _assert_route_nodes_known(layout, route, artifact)

            routes.append(route)

        if (
            terminal_step is not None
            and layout is not None
            and not _item_exists(layout, terminal_step)
        ):
            raise securesystemslib.exceptions.FormatError(
                f"path_coverage target '{artifact}' references unknown"
                f" terminal step/inspection '{terminal_step}'."
            )

        targets.append(
            {
                "artifact": artifact,
                "terminal_step": terminal_step,
                "routes": routes,
            }
        )

    return {"version": POLICY_VERSION, "targets": targets}


def _validate_route(  # noqa: C901
    raw_route: Any, artifact: str, route_index: int
) -> dict[str, Any]:
    if not isinstance(raw_route, dict):
        raise securesystemslib.exceptions.FormatError(
            f"path_coverage routes[{route_index}] for '{artifact}' must be a"
            " dictionary."
        )

    name = raw_route.get("name")
    if not isinstance(name, str) or not name:
        raise securesystemslib.exceptions.FormatError(
            f"path_coverage route {route_index} for '{artifact}' requires a"
            " non-empty 'name'."
        )

    steps = raw_route.get("steps")
    if not isinstance(steps, list) or not steps:
        raise securesystemslib.exceptions.FormatError(
            f"path_coverage route '{name}' requires a non-empty 'steps' list."
        )
    if any(not isinstance(step, str) or not step for step in steps):
        raise securesystemslib.exceptions.FormatError(
            f"path_coverage route '{name}' contains an invalid step name."
        )
    if len(set(steps)) != len(steps):
        raise securesystemslib.exceptions.FormatError(
            f"path_coverage route '{name}' contains duplicate steps."
        )

    optional = raw_route.get("optional", False)
    if not isinstance(optional, bool):
        raise securesystemslib.exceptions.FormatError(
            f"path_coverage route '{name}' field 'optional' must be a boolean."
        )

    branch = raw_route.get("branch")
    if branch is not None and (not isinstance(branch, str) or not branch):
        raise securesystemslib.exceptions.FormatError(
            f"path_coverage route '{name}' field 'branch' must be a string."
        )

    third_party_steps = _validate_step_subset(
        raw_route.get("third_party_steps", []), steps, name, "third_party_steps"
    )
    acceptance_steps = _validate_step_subset(
        raw_route.get("acceptance_steps", []), steps, name, "acceptance_steps"
    )

    for third_party_step in third_party_steps:
        third_party_index = steps.index(third_party_step)
        for acceptance_step in acceptance_steps:
            if steps.index(acceptance_step) <= third_party_index:
                raise securesystemslib.exceptions.FormatError(
                    f"path_coverage route '{name}' requires acceptance step"
                    f" '{acceptance_step}' to occur after third-party step"
                    f" '{third_party_step}'."
                )

    return {
        "name": name,
        "steps": steps,
        "optional": optional,
        "branch": branch,
        "third_party_steps": third_party_steps,
        "acceptance_steps": acceptance_steps,
    }


def _validate_step_subset(
    values: Any, steps: list[str], route_name: str, field_name: str
) -> list[str]:
    if not isinstance(values, list):
        raise securesystemslib.exceptions.FormatError(
            f"path_coverage route '{route_name}' field '{field_name}' must be"
            " a list."
        )
    if any(not isinstance(value, str) or not value for value in values):
        raise securesystemslib.exceptions.FormatError(
            f"path_coverage route '{route_name}' field '{field_name}' contains"
            " an invalid step name."
        )
    unknown = [value for value in values if value not in steps]
    if unknown:
        raise securesystemslib.exceptions.FormatError(
            f"path_coverage route '{route_name}' {field_name} references steps"
            f" not in route steps: {unknown}."
        )
    return values


def _item_exists(layout: Any, name: str) -> bool:
    return (
        layout.get_step_by_name(name) is not None
        or layout.get_inspection_by_name(name) is not None
    )


def _assert_route_nodes_known(
    layout: Any, route: dict[str, Any], artifact: str
) -> None:
    unknown = [
        step for step in route["steps"] if not _item_exists(layout, step)
    ]
    if unknown:
        raise securesystemslib.exceptions.FormatError(
            f"path_coverage target '{artifact}' route '{route['name']}'"
            f" references unknown step/inspection(s): {unknown}."
        )


def review_path_coverage(
    layout: Any, links: dict[str, Any] | None = None
) -> PathCoverageReport | None:
    """Review available link evidence against a layout's path coverage policy.

    Arguments:
      layout: A validated ``Layout`` object, optionally containing a
          ``path_coverage`` policy.
      links: A mapping of step/inspection name to ``Link`` or ``Metadata``.
          In the verification flow this is the reduced verified chain link
          dictionary, supplemented by inspection links.

    Returns:
      A ``PathCoverageReport`` when the layout opts in, otherwise ``None``.

    The review does not replace signature verification.  Callers should pass
    only links whose signatures and thresholds have already been verified when
    making an enforcement decision.
    """
    policy = validate_path_coverage_policy(
        getattr(layout, "path_coverage", None), layout
    )
    if policy is None:
        return None

    evidence = _normalize_evidence(links)
    lineage = _build_lineage(evidence)
    convergence = _find_artifact_convergence(lineage)

    target_reports = []
    sublayout_reports = []
    overall_status = STATUS_ALLOWED

    for target in policy["targets"]:
        route_reports = []
        for route in target["routes"]:
            route_report = _review_route(
                target, route, evidence, lineage, sublayout_reports
            )
            route_reports.append(route_report)

        target_report = _summarize_target(target, route_reports)
        target_reports.append(target_report)
        overall_status = _merge_status(overall_status, target_report["status"])
        convergence.extend(target_report.pop("convergence", []))

    return PathCoverageReport(
        status=overall_status,
        targets=target_reports,
        convergence=convergence,
        sublayout_reports=sublayout_reports,
        policy_version=policy["version"],
    )


def load_available_path_links(
    layout: Any, link_dir_path: str = "."
) -> dict[str, Any]:
    """Load links that are present for layout steps without enforcing thresholds.

    This helper is intended for status review of incomplete or late evidence.
    It loads the conventional ``<step>.<keyid-prefix>.link`` files and returns
    their payloads keyed by step name.  Signature verification remains the
    responsibility of the caller or the normal in-toto verification flow.
    """
    from in_toto.models.link import Link  # noqa: PLC0415
    from in_toto.models.metadata import Metadata  # noqa: PLC0415

    links = {}
    for step in layout.steps:
        for keyid in step.pubkeys:
            filename = FILENAME_FORMAT.format(step_name=step.name, keyid=keyid)
            filepath = os.path.join(link_dir_path, filename)
            if not os.path.isfile(filepath):
                continue

            metadata = Metadata.load(filepath)
            payload = metadata.get_payload()
            if isinstance(payload, Link):
                links[step.name] = payload
            break
    return links


def _normalize_evidence(links: dict[str, Any] | None) -> dict[str, Any]:
    evidence = {}
    for step_name, metadata_item in (links or {}).items():
        if hasattr(metadata_item, "get_payload"):
            payload = metadata_item.get_payload()
        else:
            payload = metadata_item
        evidence[step_name] = payload
    return evidence


def _hash_values(hash_dict: Any) -> set[str]:
    if not isinstance(hash_dict, dict):
        return set()
    return {
        str(digest).lower()
        for digest in hash_dict.values()
        if isinstance(digest, str)
    }


def _build_lineage(
    evidence: dict[str, Any],
) -> dict[str, Any]:
    hash_producers: dict[str, list[tuple[str, str]]] = {}
    path_producers: dict[str, list[tuple[str, str]]] = {}

    for step_name, link in evidence.items():
        products = getattr(link, "products", {}) or {}
        for product_path, hashes in products.items():
            path_producers.setdefault(product_path, []).append(
                (step_name, product_path)
            )
            for digest in _hash_values(hashes):
                hash_producers.setdefault(digest, []).append(
                    (step_name, product_path)
                )

    edges = []
    for consumer_step, link in evidence.items():
        materials = getattr(link, "materials", {}) or {}
        for material_path, hashes in materials.items():
            producers = list(path_producers.get(material_path, []))
            for digest in _hash_values(hashes):
                producers.extend(hash_producers.get(digest, []))

            seen = set()
            for producer_step, producer_path in producers:
                if producer_step == consumer_step:
                    continue
                edge = (
                    producer_step,
                    consumer_step,
                    material_path,
                    producer_path,
                )
                if edge in seen:
                    continue
                seen.add(edge)
                edges.append(
                    {
                        "from": producer_step,
                        "to": consumer_step,
                        "material": material_path,
                        "produced_as": producer_path,
                    }
                )

    return {"edges": edges}


def _find_artifact_convergence(lineage: dict[str, Any]) -> list[dict[str, Any]]:
    upstream: dict[str, set[str]] = {}
    artifacts: dict[tuple[str, str], set[str]] = {}
    for edge in lineage["edges"]:
        upstream.setdefault(edge["to"], set()).add(edge["from"])
        artifacts.setdefault((edge["to"], edge["material"]), set()).add(
            edge["from"]
        )

    convergence = []
    for merge_step, producers in sorted(upstream.items()):
        if len(producers) < 2:
            continue
        merged_artifacts = sorted(
            material
            for (step, material), producer_set in artifacts.items()
            if step == merge_step and len(producer_set) >= 2
        )
        convergence.append(
            {
                "merge_step": merge_step,
                "upstream_steps": sorted(producers),
                "artifacts": merged_artifacts,
                "kind": "artifact_lineage",
            }
        )
    return convergence


def _review_route(  # noqa: C901, PLR0912, PLR0915
    target: dict[str, Any],
    route: dict[str, Any],
    evidence: dict[str, Any],
    lineage: dict[str, Any],
    sublayout_reports: list[dict[str, Any]],
) -> dict[str, Any]:
    route_steps = route["steps"]
    distinctive_steps = _distinctive_steps(target["routes"], route)
    node_reports = []
    missing_steps = []
    pending_steps = []
    denied_steps = []
    child_statuses = []

    for step_name in route_steps:
        link = evidence.get(step_name)
        if link is None:
            node_reports.append(
                {
                    "step": step_name,
                    "state": NODE_MISSING,
                    "detail": "No link or inspection evidence is available.",
                }
            )
            missing_steps.append(step_name)
            continue

        child_report = _child_report(link)
        if child_report is not None:
            sublayout_reports.append(child_report)
            child_status = child_report.get("status", STATUS_PENDING)
            child_statuses.append(child_status)
            state = {
                STATUS_ALLOWED: NODE_COVERED,
                STATUS_BLOCKED: NODE_DENIED,
            }.get(child_status, NODE_PENDING)
            node_reports.append(
                {
                    "step": step_name,
                    "state": state,
                    "detail": f"Sublayout path review status: {child_status}.",
                    "child_report": child_report,
                    "materials": sorted(getattr(link, "materials", {}) or {}),
                    "products": sorted(getattr(link, "products", {}) or {}),
                }
            )
            if child_status == STATUS_BLOCKED:
                denied_steps.append(step_name)
            elif child_status == STATUS_PENDING:
                pending_steps.append(step_name)
            continue

        evidence_state, detail = _link_review_state(link)
        node_report = {
            "step": step_name,
            "state": evidence_state,
            "detail": detail,
            "materials": sorted((getattr(link, "materials", {}) or {}).keys()),
            "products": sorted((getattr(link, "products", {}) or {}).keys()),
        }
        node_reports.append(node_report)
        if evidence_state == NODE_DENIED:
            denied_steps.append(step_name)
        elif evidence_state == NODE_PENDING:
            pending_steps.append(step_name)

    selected = bool(
        set(route_steps) & set(distinctive_steps) & set(evidence.keys())
    ) or any(step in evidence for step in route.get("third_party_steps", []))
    if not selected:
        return {
            "name": route["name"],
            "branch": route.get("branch"),
            "optional": route["optional"],
            "selected": False,
            "status": STATUS_NOT_SELECTED,
            "path": route_steps,
            "nodes": node_reports,
            "missing_steps": [],
            "pending_steps": [],
            "reasons": [
                "Optional route has no distinctive evidence and was not selected."
            ],
            "lineage_edges": _route_edges(route_steps, lineage),
        }

    reasons = []
    status = STATUS_ALLOWED

    if denied_steps:
        status = STATUS_BLOCKED
        for step_name in denied_steps:
            if step_name in route.get("acceptance_steps", []):
                reasons.append(
                    f"{REASON_DENIED_ACCEPTANCE}: internal acceptance step"
                    f" '{step_name}' rejected the branch."
                )
            elif any(
                report.get("child_report", {}).get("status") == STATUS_BLOCKED
                for report in node_reports
                if report["step"] == step_name
            ):
                reasons.append(
                    f"{REASON_CHILD_BLOCKED}: sublayout step '{step_name}'"
                    " has a blocked path review."
                )
            else:
                reasons.append(
                    f"Path evidence for step '{step_name}' reports rejection."
                )

    control_status, control_reasons = _review_controls(
        target,
        route,
        evidence,
        missing_steps,
        pending_steps,
        node_reports,
    )
    reasons.extend(control_reasons)
    status = _merge_status(status, control_status)

    if missing_steps and status != STATUS_BLOCKED:
        status = STATUS_PENDING
        reasons.append(
            f"{REASON_INCOMPLETE_ROUTE}: route '{route['name']}' is missing"
            f" evidence for steps {missing_steps}."
        )

    if pending_steps and status == STATUS_ALLOWED:
        status = STATUS_PENDING
        reasons.append(
            f"{REASON_INCOMPLETE_ROUTE}: route '{route['name']}' has pending"
            f" evidence for steps {pending_steps}."
        )

    if any(child_status == STATUS_PENDING for child_status in child_statuses):
        status = _merge_status(status, STATUS_PENDING)
        reasons.append(
            f"{REASON_CHILD_PENDING}: a nested sublayout still has pending"
            " path evidence."
        )

    if status == STATUS_ALLOWED and not reasons:
        reasons.append(
            "All declared route nodes and required controls have"
            " valid evidence."
        )

    return {
        "name": route["name"],
        "branch": route.get("branch"),
        "optional": route["optional"],
        "selected": True,
        "status": status,
        "path": route_steps,
        "nodes": node_reports,
        "missing_steps": missing_steps,
        "pending_steps": pending_steps,
        "reasons": reasons,
        "lineage_edges": _route_edges(route_steps, lineage),
    }


def _distinctive_steps(
    target_routes: list[dict[str, Any]], route: dict[str, Any]
) -> list[str]:
    other_steps = set()
    for other in target_routes:
        if other["name"] != route["name"]:
            other_steps.update(other["steps"])
    return [step for step in route["steps"] if step not in other_steps]


def _link_review_state(link: Any) -> tuple[str, str]:
    path_coverage = getattr(link, "path_coverage", None)
    if not isinstance(path_coverage, dict):
        return NODE_COVERED, "Signed link is available."

    decision = path_coverage.get("decision")
    approved = path_coverage.get("approved")
    if decision == "rejected" or approved is False:
        return NODE_DENIED, "Link path_coverage decision is rejected."
    if decision == "pending":
        return NODE_PENDING, "Link path_coverage decision is pending."
    return (
        NODE_COVERED,
        "Signed link and optional path coverage annotation are available.",
    )


def _child_report(link: Any) -> dict[str, Any] | None:
    path_coverage = getattr(link, "path_coverage", None)
    if not isinstance(path_coverage, dict):
        return None
    report = path_coverage.get("path_review")
    return report if isinstance(report, dict) else None


def _review_controls(  # noqa: PLR0913
    target: dict[str, Any],
    route: dict[str, Any],
    evidence: dict[str, Any],
    missing_steps: list[str],
    pending_steps: list[str],
    node_reports: list[dict[str, Any]],
) -> tuple[str, list[str]]:
    reasons = []
    status = STATUS_ALLOWED
    terminal_step = target.get("terminal_step") or route["steps"][-1]
    terminal_link = evidence.get(terminal_step)
    target_artifact = target["artifact"]

    def node_state(step_name: str) -> str | None:
        return next(
            (
                node["state"]
                for node in node_reports
                if node["step"] == step_name
            ),
            None,
        )

    for third_party_step in route.get("third_party_steps", []):
        if third_party_step in missing_steps:
            continue

        for acceptance_step in route.get("acceptance_steps", []):
            acceptance_state = node_state(acceptance_step)
            if (
                acceptance_state == NODE_PENDING
                or acceptance_step in pending_steps
            ):
                status = STATUS_PENDING
                reasons.append(
                    f"{REASON_AWAITING_ACCEPTANCE}: internal acceptance"
                    f" '{acceptance_step}' has pending evidence after"
                    f" third-party step '{third_party_step}'."
                )
                continue

            if acceptance_step not in missing_steps:
                continue

            after_acceptance = route["steps"][
                route["steps"].index(acceptance_step) + 1 :
            ]
            downstream_covered = all(
                node_state(step) == NODE_COVERED for step in after_acceptance
            )
            terminal_delivered = (
                terminal_link is not None
                and downstream_covered
                and node_state(terminal_step) == NODE_COVERED
                and _link_produces_artifact(terminal_link, target_artifact)
            )

            if terminal_delivered:
                status = STATUS_BLOCKED
                reasons.append(
                    f"{REASON_MISSING_ACCEPTANCE}: third-party step"
                    f" '{third_party_step}' feeds delivered artifact"
                    f" '{target_artifact}' through terminal '{terminal_step}'"
                    f" without internal acceptance '{acceptance_step}'."
                )
            else:
                status = STATUS_PENDING
                reasons.append(
                    f"{REASON_AWAITING_ACCEPTANCE}: waiting for internal"
                    f" acceptance '{acceptance_step}' after third-party step"
                    f" '{third_party_step}'."
                )

    for node in node_reports:
        if (
            node["step"] in route.get("acceptance_steps", [])
            and node["state"] == NODE_DENIED
        ):
            status = STATUS_BLOCKED
    return status, reasons


def _link_produces_artifact(link: Any, artifact_pattern: str) -> bool:
    products = getattr(link, "products", {}) or {}
    return any(
        product_path == artifact_pattern
        or fnmatch.fnmatch(product_path, artifact_pattern)
        for product_path in products
    )


def _route_edges(
    route_steps: list[str], lineage: dict[str, Any]
) -> list[dict[str, Any]]:
    route_set = set(route_steps)
    return [
        edge
        for edge in lineage["edges"]
        if edge["from"] in route_set and edge["to"] in route_set
    ]


def _summarize_target(
    target: dict[str, Any],
    route_reports: list[dict[str, Any]],
) -> dict[str, Any]:
    selected_routes = [route for route in route_reports if route["selected"]]
    convergence = [
        {
            "merge_step": target.get("terminal_step")
            or target["routes"][0]["steps"][-1],
            "kind": "declared_route_convergence",
            "routes": [route["name"] for route in selected_routes],
            "branches": [route.get("branch") for route in selected_routes],
        }
    ]

    if not selected_routes:
        status = STATUS_PENDING
        reasons = [
            "No route has evidence identifying the selected optional branch; "
            "artifact admission remains pending."
        ]
    elif any(route["status"] == STATUS_BLOCKED for route in selected_routes):
        status = STATUS_BLOCKED
        reasons = [
            reason
            for route in selected_routes
            if route["status"] == STATUS_BLOCKED
            for reason in route["reasons"]
        ]
    elif all(route["status"] == STATUS_ALLOWED for route in selected_routes):
        status = STATUS_ALLOWED
        reasons = [
            reason for route in selected_routes for reason in route["reasons"]
        ]
    else:
        status = STATUS_PENDING
        reasons = [
            reason
            for route in selected_routes
            if route["status"] == STATUS_PENDING
            for reason in route["reasons"]
        ]

    return {
        "artifact": target["artifact"],
        "terminal_step": target.get("terminal_step"),
        "status": status,
        "routes": route_reports,
        "reasons": reasons,
        "convergence": convergence,
    }


def _merge_status(current: str, next_status: str) -> str:
    precedence = {
        STATUS_ALLOWED: 0,
        STATUS_NOT_SELECTED: 1,
        STATUS_PENDING: 2,
        STATUS_BLOCKED: 3,
    }
    if precedence.get(next_status, 2) > precedence.get(current, 0):
        return next_status
    return current


def raise_if_path_coverage_blocked(report: PathCoverageReport) -> None:
    """Raise ``PathCoverageError`` when a review report is not admissible."""
    if report.status == STATUS_ALLOWED:
        return
    raise PathCoverageError(
        f"Path coverage review status '{report.status}' for"
        f" {len(report.targets)} target artifact(s).",
        report,
    )
