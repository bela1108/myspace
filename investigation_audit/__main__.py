# -*- coding: utf-8 -*-
"""Command line entry point: ``python -m investigation_audit ...``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from signedjson.key import decode_verify_key_base64

from investigation_audit.core import (
    audit_pair,
    render_markdown_report,
)
from investigation_audit.fixtures import build_demo_workspace
from investigation_audit.runner import audit_root, expectation_failures, write_reports


def _print_case_line(case: dict) -> None:
    verdict = case["verdict"]
    print("[%s] %s"
          % (case["case_id"], verdict["code"]))
    print("    %s" % verdict["conclusion_zh"])
    if case.get("expected_verdict"):
        print("    期望判定 %s -> %s" % (
            case["expected_verdict"],
            "符合" if case["expectation_met"] else "不符合"))


def cmd_demo(args: argparse.Namespace) -> int:
    root = Path(args.root)
    if args.rebuild or not (root / "keys" / "key_meta.json").exists():
        built = build_demo_workspace(root)
        print("已生成临时密钥与演示证据: %s" % built["root"])
    bundle = audit_root(root)
    json_path, md_path = write_reports(root, bundle)
    print("报告已写出: %s" % md_path)
    print("结构化结果: %s" % json_path)
    print("-" * 72)
    for case in bundle["cases"]:
        _print_case_line(case)
    failures = expectation_failures(bundle)
    if failures:
        print("-" * 72)
        print("期望判定未通过: %s" % json.dumps(failures, ensure_ascii=False))
        return 4
    print("-" * 72)
    print("全部案例判定与预期一致。关键结论：case_02 批准字段改动后不能沿用签名。")
    return 0


def cmd_build_fixtures(args: argparse.Namespace) -> int:
    built = build_demo_workspace(args.root)
    print("workspace built at %s (%d cases)" % (
        built["root"], len(built["case_dirs"])))
    return 0


def cmd_audit_all(args: argparse.Namespace) -> int:
    root = Path(args.root)
    bundle = audit_root(root)
    json_path, md_path = write_reports(root, bundle)
    print("报告已写出: %s" % md_path)
    print("结构化结果: %s" % json_path)
    for case in bundle["cases"]:
        print("[%s] %s" % (case["case_id"], case["verdict"]["code"]))
    failures = expectation_failures(bundle)
    if failures and args.check_expectations:
        print("期望判定未通过: %s" % json.dumps(failures, ensure_ascii=False))
        return 4
    return 0


def cmd_audit_pair(args: argparse.Namespace) -> int:
    verify_b64 = Path(args.verify_key).read_text(encoding="utf-8").strip()
    verify_key = decode_verify_key_base64(
        args.key_alg, args.key_version, verify_b64)
    result = audit_pair(
        case_id=args.case_id,
        title=args.title or args.case_id,
        path_a=Path(args.copy_a),
        path_b=Path(args.copy_b),
        entity=args.entity,
        verify_key=verify_key,
        materials_dir=Path(args.materials_dir) if args.materials_dir else None,
    )
    report_md = render_markdown_report({
        "task_id": "manual-pair-audit",
        "generated_at": result["generated_at"],
        "trust": {"entity": args.entity, "key_id": "%s:%s" % (
            args.key_alg, args.key_version)},
        "cases": [result],
    })
    if args.out_json:
        Path(args.out_json).write_text(
            json.dumps(result, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8")
    if args.out_md:
        Path(args.out_md).write_text(report_md, encoding="utf-8")
    print("[%s] %s" % (result["case_id"], result["verdict"]["code"]))
    print(result["verdict"]["conclusion_zh"])
    if args.out_md:
        print("markdown report: %s" % args.out_md)
    if args.out_json:
        print("json result: %s" % args.out_json)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m investigation_audit",
        description="Offline consistency audit for signed JSON evidence copies.")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="build fixtures (temp keys) and run all audits")
    demo.add_argument("--root", default="audit_work")
    demo.add_argument("--rebuild", action="store_true",
                      help="regenerate keys and evidence even if the workspace exists")
    demo.set_defaults(func=cmd_demo)

    build = sub.add_parser("build-fixtures", help="generate the demo workspace")
    build.add_argument("--root", default="audit_work")
    build.set_defaults(func=cmd_build_fixtures)

    audit_all = sub.add_parser("audit-all", help="audit every case manifest under root")
    audit_all.add_argument("--root", default="audit_work")
    audit_all.add_argument("--check-expectations", action="store_true")
    audit_all.set_defaults(func=cmd_audit_all)

    pair = sub.add_parser("audit-pair", help="audit two arbitrary signed JSON copies")
    pair.add_argument("copy_a")
    pair.add_argument("copy_b")
    pair.add_argument("--entity", required=True, help="signing entity name")
    pair.add_argument("--verify-key", required=True,
                      help="file containing the verify key as unpadded base64")
    pair.add_argument("--key-alg", default="ed25519")
    pair.add_argument("--key-version", required=True)
    pair.add_argument("--materials-dir", default=None)
    pair.add_argument("--case-id", default="manual_pair")
    pair.add_argument("--title", default=None)
    pair.add_argument("--out-json", default=None)
    pair.add_argument("--out-md", default=None)
    pair.set_defaults(func=cmd_audit_pair)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
