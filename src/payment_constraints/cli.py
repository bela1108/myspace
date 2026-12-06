"""Command-line query interface for the payment constraint graph.

Examples:
    python -m payment_constraints nodes
    python -m payment_constraints rules --access restricted
    python -m payment_constraints show INT-CASH-NOTE-PHONE-TAIL
    python -m payment_constraints for-method offline_cash
    python -m payment_constraints neighbors contact.phone
    python -m payment_constraints export-json payment_constraint_graph.json
    python -m payment_constraints export-md payment_constraint_graph.md
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import TYPE_CHECKING

from .catalog import build_payment_graph
from .graph import Access

if TYPE_CHECKING:
    from collections.abc import Sequence


def _write(text: str = "") -> None:
    sys.stdout.write(str(text) + "\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="payment_constraints",
        description="Query the payment-order cross-field constraint graph.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("nodes", help="list field nodes")

    rules_parser = subparsers.add_parser("rules", help="list constraint rules")
    rules_parser.add_argument(
        "--access",
        choices=[access.value for access in Access],
        help="filter by access level (public / restricted)",
    )

    show_parser = subparsers.add_parser("show", help="show one rule with provenance")
    show_parser.add_argument("rule_id")

    method_parser = subparsers.add_parser(
        "for-method", help="rules activated by a payment method/offline category"
    )
    method_parser.add_argument("method")

    neighbors_parser = subparsers.add_parser(
        "neighbors", help="list graph neighbors of a field"
    )
    neighbors_parser.add_argument("field")

    json_parser = subparsers.add_parser("export-json", help="export the graph as JSON")
    json_parser.add_argument("path", nargs="?", default="payment_constraint_graph.json")

    md_parser = subparsers.add_parser("export-md", help="export the graph as Markdown")
    md_parser.add_argument("path", nargs="?", default="payment_constraint_graph.md")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    graph = build_payment_graph()

    if args.command == "nodes":
        for node in graph.nodes:
            _write(
                f"{node.path}\t{node.label}\t{node.group.value}\t{node.access.value}"
            )
    elif args.command == "rules":
        for rule in graph.rules:
            if args.access is not None and rule.access.value != args.access:
                continue
            _write(
                f"{rule.rule_id}\t{rule.access.value}\t"
                f"{rule.responsible_field}\t{rule.label}"
            )
    elif args.command == "show":
        rule = graph.rule(args.rule_id)
        _write(json.dumps(rule.to_dict(), ensure_ascii=False, indent=2))
    elif args.command == "for-method":
        for rule in graph.rules_for_method(args.method):
            _write(f"{rule.rule_id}\t{rule.access.value}\t{rule.responsible_field}")
    elif args.command == "neighbors":
        for neighbor, relation in graph.neighbors(args.field):
            _write(f"{neighbor}\t{relation}")
    elif args.command == "export-json":
        with open(args.path, "w", encoding="utf-8") as handle:
            handle.write(graph.to_json())
        _write(f"wrote {args.path}")
    elif args.command == "export-md":
        with open(args.path, "w", encoding="utf-8") as handle:
            handle.write(graph.to_markdown())
        _write(f"wrote {args.path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
