"""Command line entry point: python -m notify_receipt demo or query."""

from __future__ import annotations

import argparse
import json
from typing import Sequence

from notify_receipt.demo import main as demo_main
from notify_receipt.store import ReceiptStore


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m notify_receipt")
    sub = parser.add_subparsers(dest="command", required=True)

    demo_parser = sub.add_parser("demo", help="run the local-domain comparison demo")
    demo_parser.add_argument("--out", default="artifacts", help="artifact directory")

    query_parser = sub.add_parser("query", help="query a saved receipts.json store")
    query_parser.add_argument("--store", default="artifacts/receipts.json")
    query_parser.add_argument("--article")
    query_parser.add_argument("--stage", choices=["preview", "publish"])
    query_parser.add_argument("--action-id")
    query_parser.add_argument("--kind")
    query_parser.add_argument("--route")
    query_parser.add_argument("--decision")
    query_parser.add_argument("--source", dest="reject_source")
    query_parser.add_argument("--host")
    query_parser.add_argument("--clickable", choices=["true", "false"])
    return parser


def query_from_args(args: argparse.Namespace) -> int:
    store = ReceiptStore.load_json(args.store)
    rendered: bool | None = None
    if args.clickable is not None:
        rendered = args.clickable == "true"
    hits = store.query(
        article_id=args.article,
        stage=args.stage,
        action_id=args.action_id,
        kind=args.kind,
        route=args.route,
        decision=args.decision,
        reject_source=args.reject_source,
        host=args.host,
        rendered_as_link=rendered,
    )
    print(
        json.dumps(
            [action.to_dict() for action in hits],
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "demo":
        return demo_main(["--out", args.out])
    if args.command == "query":
        return query_from_args(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
