"""Command-line interface for offline Sigma retirement plans."""

from __future__ import annotations

import argparse
import json
from datetime import date, datetime
from pathlib import Path
from typing import Any

from sigma.retirement import RetirementPlan, build_plan, load_ledger

NEWLINE = chr(10)
MARKDOWN_CODE = chr(96)


def markdown_code(value: Any) -> str:
    return f"{MARKDOWN_CODE}{value}{MARKDOWN_CODE}"


def render_markdown(plan: RetirementPlan) -> str:
    lines: list[str] = [
        f"# Sigma Retirement Plan — {plan.package_name}",
        "",
        f"- Schema: {markdown_code(plan.schema_version)}",
        f"- As-of: {markdown_code(plan.as_of)}",
        f"- Generated: {markdown_code(plan.generated_at)}",
        f"- Package rules: {markdown_code(plan.package_path)}",
        "",
        "## Acceptance Output",
        "",
    ]

    retained = plan.acceptance_examples.get("retainable_related_rule")
    paused = plan.acceptance_examples.get("paused_related_rule")
    if retained is not None:
        lines.append(
            "- Retainable related rule: "
            f"{markdown_code(retained['rule_id'])} — {retained['title']} "
            f"({markdown_code(retained['path'])})"
        )
    if paused is not None:
        lines.append(
            "- Must pause related rule: "
            f"{markdown_code(paused['rule_id'])} — {paused['title']} "
            f"({markdown_code(paused['path'])})"
        )
    if retained is None and paused is None:
        lines.append("- No acceptance examples were produced.")

    lines.extend(
        [
            "",
            "## Summary",
            "",
            "| Metric | Value |",
            "| --- | ---: |",
        ]
    )
    for key, value in plan.summary.items():
        if isinstance(value, dict):
            value_text = ", ".join(f"{backend_id}: {count}" for backend_id, count in value.items())
        else:
            value_text = str(value)
        lines.append(f"| {markdown_code(key)} | {value_text} |")

    lines.extend(
        [
            "",
            "## Retirement Cases",
            "",
            "| Case | Classification | Active refs | Outcome |",
            "| --- | --- | ---: | --- |",
        ]
    )
    for finding in plan.findings:
        outcome = "; ".join(finding.signals) or "No reference signals."
        lines.append(
            f"| {markdown_code(finding.case_id)}<br>{finding.title} | "
            f"{markdown_code(finding.primary_classification)} | "
            f"{finding.active_reference_count} | {outcome.replace('|', '/')} |"
        )

    if plan.deployable_sets:
        lines.extend(["", "## Deployable Sets By Backend", ""])
        for backend_id, rule_ids in plan.deployable_sets.items():
            lines.append(f"### {backend_id}")
            if rule_ids:
                lines.extend(f"- {markdown_code(rule_id)}" for rule_id in rule_ids)
            else:
                lines.append("- _No deployable output artifacts._")
            lines.append("")

    if plan.paused_sets_by_backend:
        lines.extend(["", "## Paused Sets By Backend", ""])
        for backend_id, rule_ids in plan.paused_sets_by_backend.items():
            lines.append(f"### {backend_id}")
            if rule_ids:
                lines.extend(f"- {markdown_code(rule_id)}" for rule_id in rule_ids)
            else:
                lines.append("- _No paused output artifacts._")
            lines.append("")

    lines.extend(
        [
            "## Rule Decisions",
            "",
            "| Rule | Kind/Role | Status | Blockers |",
            "| --- | --- | --- | ---: |",
        ]
    )
    for decision in plan.decisions:
        blocker_count = len(decision.reference_blockers) + sum(
            len(deployment.blockers) for deployment in decision.backend_deployments
        )
        rule_label = decision.rule_id or decision.path
        lines.append(
            f"| {markdown_code(rule_label)}<br>{decision.title}<br>"
            f"{markdown_code(decision.path)} | "
            f"{decision.rule_kind}/{decision.artifact_role} | "
            f"{markdown_code(decision.status)} | {blocker_count} |"
        )

    blocker_sections: list[str] = []
    for decision in plan.decisions:
        blockers = list(decision.reference_blockers)
        blockers.extend(
            blocker
            for deployment in decision.backend_deployments
            for blocker in deployment.blockers
        )
        if not blockers:
            continue
        blocker_sections.append(
            f"### {markdown_code(decision.rule_id or decision.path)} — {decision.title}"
        )
        for blocker in blockers:
            scope = f" ({markdown_code(blocker.backend_id)})" if blocker.backend_id else ""
            blocker_sections.append(
                f"- **{markdown_code(blocker.code)}**{scope}: {blocker.message}"
            )
            blocker_sections.append(f"  - Reason: {blocker.reason}")
            if blocker.migration is not None:
                migration = blocker.migration
                target = (
                    f" -> {markdown_code(migration.target_reference)}"
                    if migration.target_reference
                    else ""
                )
                approval = (
                    f" [approval {markdown_code(migration.approval_id)}]"
                    if migration.approval_id
                    else ""
                )
                migration_state = "manual" if migration.manual else "approved rewrite"
                blocker_sections.append(
                    f"  - Migration ({migration.action}, {migration_state}){target}{approval}: "
                    f"{migration.description}"
                )
        blocker_sections.append("")

    if blocker_sections:
        lines.extend(["", "## Blockers And Migration Reasons", ""] + blocker_sections)

    if plan.parse_errors:
        lines.extend(["## Package Parse Errors", ""])
        lines.extend(f"- {error}" for error in plan.parse_errors)
        lines.append("")

    return NEWLINE.join(lines) + NEWLINE


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sigma.retirement_cli",
        description="Compute an offline Sigma retirement deployment plan.",
    )
    parser.add_argument("--ledger", required=True, type=Path, help="Retirement ledger YAML file")
    parser.add_argument("--as-of", type=date.fromisoformat, help="Planning date (YYYY-MM-DD)")
    parser.add_argument(
        "--backend",
        action="append",
        dest="backends",
        help="Select a ledger backend profile; repeatable",
    )
    parser.add_argument("--output", type=Path, help="Write JSON plan to this file")
    parser.add_argument("--markdown-output", type=Path, help="Write Markdown plan to this file")
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Stdout format (default: json)",
    )
    parser.add_argument(
        "--generated-at", help="Fixed ISO-8601 generation timestamp for reproducible output"
    )
    parser.add_argument(
        "--fail-on-paused",
        action="store_true",
        help="Exit with status 2 when the plan contains paused rules or parse errors",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    generated_at = datetime.fromisoformat(args.generated_at) if args.generated_at else None
    ledger = load_ledger(
        args.ledger,
        as_of_override=args.as_of,
        backend_ids=args.backends,
    )
    plan = build_plan(ledger, generated_at=generated_at)
    json_payload = json.dumps(plan.to_dict(), ensure_ascii=False, indent=2) + NEWLINE
    markdown_payload = render_markdown(plan)

    if args.output is not None:
        args.output.write_text(json_payload, encoding="utf-8")
    if args.markdown_output is not None:
        args.markdown_output.write_text(markdown_payload, encoding="utf-8")

    if args.format == "markdown":
        print(markdown_payload, end="")
    else:
        print(json_payload, end="")

    if args.fail_on_paused and (plan.paused_rule_ids or plan.parse_errors):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
