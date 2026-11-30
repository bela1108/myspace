"""
Command-line entrypoint for the offline environment-matrix checker.
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from packaging.version import InvalidVersion, Version

from pip_audit._remediation_matrix.engine import MatrixChecker, Scenario
from pip_audit._remediation_matrix.model import FixTarget, RemediationPlan
from pip_audit._remediation_matrix.sources import (
    SourceError,
    load_advisories,
    load_candidate_graph,
    load_environments,
    load_lock_branch,
    load_pyproject_declaration,
    load_requirements_branch,
)

logger = logging.getLogger(__name__)


def _parser() -> argparse.ArgumentParser:
    """Build the command-line parser."""

    parser = argparse.ArgumentParser(
        prog="pip-audit-matrix",
        description=(
            "Offline remediation planning over a candidate graph, local advisories, "
            "and explicitly prioritized lock branches."
        ),
    )
    parser.add_argument("--graph", required=True, type=Path, help="candidate graph JSON")
    parser.add_argument("--advisories", required=True, type=Path, help="local advisory JSON")
    parser.add_argument("--environments", required=True, type=Path, help="environment matrix JSON")
    parser.add_argument(
        "--before-pyproject",
        type=Path,
        help="pyproject declaration before the plan (defaults to the graph declaration)",
    )
    parser.add_argument(
        "--after-pyproject",
        type=Path,
        help="pyproject declaration after the plan (defaults to the before declaration)",
    )
    parser.add_argument(
        "--branch",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help="add a lock branch to both sides; .txt files are parsed as pinned requirements",
    )
    parser.add_argument(
        "--before-branch",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help="add a lock branch only to the before side",
    )
    parser.add_argument(
        "--after-branch",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help="add a lock branch only to the after side",
    )
    parser.add_argument(
        "--priority",
        default="",
        help="comma-separated branch priority order (defaults to declaration order)",
    )
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        metavar="PACKAGE==VERSION",
        help="record one remediation target in the report",
    )
    parser.add_argument(
        "--format",
        choices=("columns", "json"),
        default="columns",
        help="output format (default: columns)",
    )
    parser.add_argument("--output", type=Path, help="write the report to a file")
    parser.add_argument("-v", "--verbose", action="count", default=0, help="increase logging")
    return parser


def _load_branches(entries: list[str]) -> tuple:
    """Load named lock branches from ``NAME=PATH`` arguments."""

    branches = []
    for entry in entries:
        if "=" not in entry:
            raise SourceError(f"invalid --branch value {entry!r}; expected NAME=PATH")
        name, raw_path = entry.split("=", 1)
        if not name or not raw_path:
            raise SourceError(f"invalid --branch value {entry!r}; expected NAME=PATH")
        path = Path(raw_path)
        if path.suffix == ".txt":
            branches.append(load_requirements_branch(path, name=name))
        else:
            branches.append(load_lock_branch(path, name=name))
    return tuple(branches)


def _load_targets(entries: list[str]) -> RemediationPlan:
    """Parse repeatable ``PACKAGE==VERSION`` remediation targets."""

    targets = []
    for entry in entries:
        if "==" not in entry:
            raise SourceError(f"invalid --target value {entry!r}; expected PACKAGE==VERSION")
        package, raw_version = entry.split("==", 1)
        if not package or not raw_version:
            raise SourceError(f"invalid --target value {entry!r}; expected PACKAGE==VERSION")
        try:
            targets.append(FixTarget(package=package, version=Version(raw_version)))
        except InvalidVersion as exc:
            raise SourceError(f"invalid target version {raw_version!r}") from exc
    return RemediationPlan(targets=tuple(targets))


def main(argv: list[str] | None = None) -> int:
    """Run the offline matrix checker and return a process exit code."""

    parser = _parser()
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING)

    try:
        graph = load_candidate_graph(args.graph)
        advisories = load_advisories(args.advisories)
        environments = load_environments(args.environments)
        branches = _load_branches(args.branch)
        before_branches = branches + _load_branches(args.before_branch)
        after_branches = branches + _load_branches(args.after_branch)
        before_declaration = (
            load_pyproject_declaration(args.before_pyproject)
            if args.before_pyproject is not None
            else graph.declaration
        )
        after_declaration = (
            load_pyproject_declaration(args.after_pyproject)
            if args.after_pyproject is not None
            else before_declaration
        )
        priority = tuple(name.strip() for name in args.priority.split(",") if name.strip())
        if not priority:
            priority = tuple(branch.name for branch in after_branches)
        plan = _load_targets(args.target)
    except SourceError as exc:
        logger.error(str(exc))
        return 2

    checker = MatrixChecker(
        graph=graph,
        before=Scenario("before", before_declaration, before_branches),
        after=Scenario("after", after_declaration, after_branches),
        advisories=advisories,
        branch_order=priority,
        plan=plan,
    )
    report = checker.check(environments)
    rendered = report.render_json() if args.format == "json" else report.render_columns()
    if args.output is not None:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return report.exit_code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
