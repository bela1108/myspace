"""Command line interface for the selectable sign-off round-trip check."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .audit import (build_ticket_report, default_fixtures_dir, load_approved,
                     run_roundtrip, run_yaml_file)
from .profiles import profiles_overview
from .report import render_audit_markdown, render_signoff_markdown


def _write_json(path: str | Path, payload: Any) -> None:
    Path(path).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=str) + "\n",
        encoding="utf-8")


def _write_text(path: str | Path, text: str) -> None:
    Path(path).write_text(text, encoding="utf-8")


def _has_blockers(results: list) -> bool:
    return any(r.blockers for r in results)


def _print_result_summary(result) -> None:
    print(f"[{result.status}] {result.name}")
    if result.emitted_yaml is not None:
        preview = result.emitted_yaml.rstrip("\n").splitlines()
        for line in preview[:12]:
            print(f"    | {line}")
        if len(preview) > 12:
            print(f"    | ... ({len(preview) - 12} more lines)")
    for line in result.ticket_lines():
        print(f"    - {line}")
    if result.error:
        print(f"    ! exception preserved: {result.error.get('type')}: "
              f"{result.error.get('message')}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m yaml_signoff",
        description="PyYAML resolver/representer/emitter 可选签审往返检查")
    sub = parser.add_subparsers(dest="command", required=True)

    ticket = sub.add_parser("ticket", help="运行工单完整场景并生成 JSON/Markdown 报告")
    ticket.add_argument("--fixtures-dir", default=str(default_fixtures_dir()))
    ticket.add_argument("--loader", default="safe",
                        help="目标 loader profile: base/safe/full/unsafe/csafe 或 dotted 类路径")
    ticket.add_argument("--dumper", default="safe",
                        help="dump profile: base/safe/unsafe 或 dotted 类路径")
    ticket.add_argument("--out-json", default=None)
    ticket.add_argument("--out-md", default=None)
    ticket.add_argument("--gate", action="store_true",
                        help="存在 blocker 差异时以退出码 1 结束")

    check = sub.add_parser("check", help="对一个对象文件(YAML/JSON)做 dump→load 往返")
    check.add_argument("object_file")
    check.add_argument("--dumper", default="safe")
    check.add_argument("--loader", default="safe")
    check.add_argument("--source-loader", default="safe",
                       help="读取对象文件所用 loader（仅 YAML 输入）")
    check.add_argument("--json-out", default=None)
    check.add_argument("--md-out", default=None)
    check.add_argument("--gate", action="store_true")

    load = sub.add_parser("load", help="用选定 loader 读取一个 YAML 文件并清点路径/类型")
    load.add_argument("yaml_file")
    load.add_argument("--loader", default="safe")
    load.add_argument("--approved", default=None, help="已审批对象文件(YAML/JSON)")
    load.add_argument("--json-out", default=None)
    load.add_argument("--md-out", default=None)
    load.add_argument("--gate", action="store_true")

    pair = sub.add_parser("pair", help="把两份近似 YAML 交给同一选定 loader 对比")
    pair.add_argument("yaml_a")
    pair.add_argument("yaml_b")
    pair.add_argument("--loader", default="safe")
    pair.add_argument("--approved", default=None)
    pair.add_argument("--json-out", default=None)
    pair.add_argument("--md-out", default=None)
    pair.add_argument("--gate", action="store_true")

    sub.add_parser("profiles", help="列出可选 loader/dumper profile")
    return parser


def _load_object_file(path: str, source_loader: str):
    file_path = Path(path)
    if file_path.suffix.lower() == ".json":
        return json.loads(file_path.read_text(encoding="utf-8"))
    return load_approved(file_path, loader=source_loader)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "profiles":
        for row in profiles_overview():
            flag = "OK " if row["available"] else "NA "
            print(f"[{flag}] {row['component']:6} {row['key']:8} "
                  f"{row['class']:28} {row['label']}")
            if not row["available"]:
                print(f"       unavailable: {row['unavailable_reason']}")
        return 0

    if args.command == "ticket":
        fixtures_dir = Path(args.fixtures_dir)
        report = build_ticket_report(
            fixtures_dir, loader=args.loader, dumper=args.dumper)
        out_json = Path(args.out_json) if args.out_json else \
            fixtures_dir / "roundtrip_report.json"
        out_md = Path(args.out_md) if args.out_md else \
            fixtures_dir / "SIGNOFF_REPORT.md"
        _write_json(out_json, report.to_dict())
        _write_text(out_md, render_signoff_markdown(report))
        print(f"Ticket {report.ticket_id} sign-off audit complete.")
        print(f"Selected loader=yaml.{args.loader} dumper={args.dumper}")
        for line in report.ticket_lines:
            print(f"  ticket-path: {line}")
        print(f"Wrote JSON: {out_json}")
        print(f"Wrote Markdown: {out_md}")
        if args.gate and _has_blockers(report.runs):
            print("GATE: blocker findings present → exit 1", file=sys.stderr)
            return 1
        return 0

    if args.command == "check":
        original = _load_object_file(args.object_file, args.source_loader)
        result = run_roundtrip(
            original,
            name=f"round-trip {Path(args.object_file).name} "
                 f"({args.dumper}→{args.loader})",
            dumper=args.dumper, loader=args.loader)
        _print_result_summary(result)
        if args.json_out:
            _write_json(args.json_out, result.to_dict())
            print(f"Wrote JSON: {args.json_out}")
        if args.md_out:
            _write_text(args.md_out, render_audit_markdown(result))
            print(f"Wrote Markdown: {args.md_out}")
        if args.gate and result.blockers:
            return 1
        return 0

    if args.command == "load":
        approved = None
        if args.approved:
            approved = _load_object_file(args.approved, args.loader)
        result = run_yaml_file(
            args.yaml_file, loader=args.loader, approved=approved)
        _print_result_summary(result)
        if args.json_out:
            _write_json(args.json_out, result.to_dict())
        if args.md_out:
            _write_text(args.md_out, render_audit_markdown(result))
        if args.gate and result.blockers:
            return 1
        return 0

    if args.command == "pair":
        approved = None
        if args.approved:
            approved = _load_object_file(args.approved, args.loader)
        result_a = run_yaml_file(
            args.yaml_a, name=f"A {Path(args.yaml_a).name}",
            loader=args.loader, approved=approved)
        result_b = run_yaml_file(
            args.yaml_b, name=f"B {Path(args.yaml_b).name}",
            loader=args.loader, approved=approved)
        _print_result_summary(result_a)
        _print_result_summary(result_b)
        if args.json_out:
            _write_json(args.json_out,
                        {"a": result_a.to_dict(), "b": result_b.to_dict()})
            print(f"Wrote JSON: {args.json_out}")
        if args.md_out:
            _write_text(
                args.md_out,
                render_audit_markdown(result_a) + "\n\n---\n\n"
                + render_audit_markdown(result_b))
            print(f"Wrote Markdown: {args.md_out}")
        if args.gate and _has_blockers([result_a, result_b]):
            return 1
        return 0

    parser.error(f"unknown command {args.command}")
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
