"""Command line entry point for the coverage-aware Bandit gate."""

import argparse
import json
import os
import sys

from bandit.gate.aggregate import evaluate_gate
from bandit.gate.aggregate import resolve_report_path
from bandit.gate.bandit_report import load_report
from bandit.gate.bandit_report import observation_from_bandit_report
from bandit.gate.models import GatePolicy
from bandit.gate.scope import ScopeSpec


def _load_spec(path):
    with open(os.path.expanduser(path), encoding="utf-8") as stream:
        spec = json.load(stream)
    if not isinstance(spec, dict):
        raise ValueError("gate spec must be a JSON object")
    return spec


def run_spec(spec, base_dir=None):
    """Evaluate a gate spec and return a :class:`GateResult`."""
    required = spec.get("scope") or spec.get("required")
    if required is None:
        raise ValueError("gate spec requires a 'scope' list")

    root = spec.get("root")
    if root is None:
        root = base_dir or os.getcwd()
    elif base_dir and not os.path.isabs(root):
        root = os.path.join(base_dir, root)

    policy_data = spec.get("policy") or {}
    policy = GatePolicy.from_mapping(policy_data)
    scope = ScopeSpec(required=required, root=root)

    entries = spec.get("observations")
    if not isinstance(entries, list) or not entries:
        raise ValueError("gate spec requires a non-empty 'observations' list")

    observations = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("each observation must be a JSON object")
        observation_id = (
            entry.get("observation_id")
            or entry.get("id")
            or entry.get("run_id")
        )
        if not observation_id:
            raise ValueError("each observation requires an id")

        report = entry.get("report_data")
        report_path = entry.get("report") or entry.get("report_path")
        if report is None and report_path is None:
            raise ValueError(
                "observation %r requires 'report' or 'report_data'"
                % (observation_id,)
            )
        source = entry.get("source")
        if report is None:
            report_path = resolve_report_path(report_path, base_dir)
            report = load_report(report_path)
            source = source or report_path

        observations.append(
            observation_from_bandit_report(
                report,
                observation_id,
                config=entry.get("config"),
                lens_id=entry.get("lens_id"),
                domain=entry.get("domain", "unspecified"),
                source=source,
                scanner_version=entry.get("scanner_version"),
                covered_paths=entry.get("covered_paths"),
                root=root,
            )
        )

    return evaluate_gate(scope, observations, policy=policy)


def _text_summary(result):
    counts = result.counts_by_severity()
    observed = len(result.coverage.artifacts) - len(
        result.coverage.uncovered
    )
    lines = [
        "gate: %s" % result.status.upper(),
        "independent observations: %d/%d (%s)"
        % (
            result.independent_observation_count,
            result.policy.min_independent_observations,
            result.coverage.mode,
        ),
        "coverage: %d/%d artifacts observed"
        % (observed, len(result.coverage.artifacts)),
        "findings: HIGH %d, MEDIUM %d, LOW %d, UNDEFINED %d"
        % (
            counts["HIGH"],
            counts["MEDIUM"],
            counts["LOW"],
            counts["UNDEFINED"],
        ),
    ]
    if result.coverage.uncovered:
        lines.append(
            "uncovered: %s" % ", ".join(result.coverage.uncovered)
        )
    for reason in result.reasons:
        lines.append("reason %s: %s" % (reason.code, reason.detail))
    return "\n".join(lines)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="bandit-gate",
        description=(
            "Aggregate Bandit reports into a coverage-aware release gate."
        ),
    )
    parser.add_argument(
        "spec",
        help="JSON gate specification (scope plus Bandit report paths)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "text"),
        default="json",
        help="output format (default: json)",
    )
    parser.add_argument(
        "--root",
        help="override the scope root from the specification",
    )
    parser.add_argument(
        "--min-independent-observations",
        type=int,
        help="override the required number of distinct observation lenses",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    spec_path = os.path.expanduser(args.spec)
    try:
        spec = _load_spec(spec_path)
        if args.root:
            spec["root"] = args.root
        if args.min_independent_observations is not None:
            policy = spec.setdefault("policy", {})
            policy["min_independent_observations"] = (
                args.min_independent_observations
            )
        result = run_spec(spec, base_dir=os.path.dirname(spec_path))
    except (OSError, ValueError, TypeError) as exc:
        print("bandit-gate: %s" % exc, file=sys.stderr)
        return 2

    if args.format == "text":
        print(_text_summary(result))
    else:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(main())
