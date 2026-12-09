"""命令行入口：

- ``python -m archive_audit replay``：生成/读取 160 组离线数据并回放、
  写出 JSON/CSV 产物与《归档报告.md》；
- ``python -m archive_audit audit --input material.json --limit 1%``：
  对单份抽查材料执行裁决并输出 JSON。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .replay import (
    DEFAULT_OUTDIR,
    DEFAULT_REPORT,
    build_dataset,
    run_replay,
    write_dataset,
)
from .verdict import audit_material


def _load_json(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _cmd_replay(args: argparse.Namespace) -> int:
    outdir = Path(args.outdir)
    data_path = Path(args.data)
    if args.data_exists or data_path.exists():
        dataset = _load_json(data_path)
        print(f"loaded offline dataset: {data_path} ({len(dataset.get('groups', []))} groups)")
    else:
        dataset = build_dataset()
        write_dataset(dataset, data_path)
        print(f"generated offline dataset: {data_path} ({len(dataset['groups'])} groups)")
    payload = run_replay(
        dataset,
        outdir=outdir,
        render_markdown=not args.no_report,
        report_path=args.report,
        reference_dps=args.dps,
    )
    summary = payload["summary"]
    print(
        json.dumps(
            {
                "groups": summary["groups_total"],
                "accuracy_pass_groups": summary["accuracy_pass_groups"],
                "max_overall_rel_error": summary["max_overall_rel_error"],
                "gate": summary["accuracy_gate"],
                "count_verdict_counts": summary["count_verdict_counts"],
                "status_counts": summary["status_counts"],
                "invariance_failures": summary["invariance_failures"],
                "elapsed_seconds": round(summary["replay_elapsed_seconds"], 2),
                "report": str(args.report) if not args.no_report else None,
                "artifacts_dir": str(outdir),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    if summary["accuracy_pass_groups"] != summary["groups_total"]:
        print("ERROR: 存在未通过 1e-8 参考误差门限的回放组。", file=sys.stderr)
        return 2
    if summary["invariance_failures"] != 0:
        print("ERROR: 存在分组/百分比裁决不一致。", file=sys.stderr)
        return 3
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    payload = _load_json(args.input)
    material = payload.get("material", payload)
    limit = args.limit or payload.get("limit")
    if limit is None:
        print("ERROR: 必须通过 --limit 或输入 JSON 的 limit 字段提供比例阈值。", file=sys.stderr)
        return 2
    verdict = audit_material(
        material,
        limit,
        population_total=args.population_total or payload.get("population_total"),
        population_defects=args.population_defects or payload.get("population_defects"),
        model=args.model,
        alpha=args.alpha,
        reference_dps=args.dps,
        group_id=payload.get("group_id"),
    )
    print(json.dumps(verdict.to_dict(), ensure_ascii=False, indent=2))
    if verdict.status == "inconclusive":
        return 4
    if verdict.status == "reference_unverified":
        return 5
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m archive_audit",
        description="归档抽查偏差的离散概率参考裁决与 160 组回放工具。",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    replay_parser = sub.add_parser("replay", help="生成并回放 160 组离线数据")
    replay_parser.add_argument("--data", default=str(DEFAULT_OUTDIR / "replay_data_160.json"))
    replay_parser.add_argument("--data-exists", action="store_true",
                               help="强制从 --data 读取已有数据集")
    replay_parser.add_argument("--outdir", default=str(DEFAULT_OUTDIR))
    replay_parser.add_argument("--report", default=str(DEFAULT_REPORT))
    replay_parser.add_argument("--dps", type=int, default=70, help="mpmath 参考精度位数")
    replay_parser.add_argument("--no-report", action="store_true", help="不渲染 Markdown 报告")
    replay_parser.set_defaults(func=_cmd_replay)

    audit_parser = sub.add_parser("audit", help="裁决单份抽查材料")
    audit_parser.add_argument("--input", required=True, help="材料 JSON 路径")
    audit_parser.add_argument("--limit", default=None, help="比例阈值，如 1%%、0.01、1/100")
    audit_parser.add_argument("--model", choices=["auto", "binomial", "hypergeometric"],
                              default="auto")
    audit_parser.add_argument("--population-total", type=int, default=None)
    audit_parser.add_argument("--population-defects", type=int, default=None)
    audit_parser.add_argument("--alpha", type=float, default=None)
    audit_parser.add_argument("--dps", type=int, default=70)
    audit_parser.set_defaults(func=_cmd_audit)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
