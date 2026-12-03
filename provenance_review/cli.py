"""provenance_review 命令行入口。

用法示例（在仓库根目录）：

    python -m provenance_review.cli build-case \
        --case-id CASE-DEMO-096 --root provenance_review/demo/runtime \
        --manifest build_manifest.json \
        --baseline evidence/source.baseline.json \
        --baseline evidence/artifacts.baseline.json \
        --lead historical_lead.json
    python -m provenance_review.cli review \
        --case-store provenance_review/demo/runtime/case_store/CASE-DEMO-096
    python -m provenance_review.cli add-supplement \
        --case-store .../CASE-DEMO-096 --target-type finding --target-id SUM-... \
        --kind build_chain_attestation --title "补录单" \
        --material materials/legacy_chain_attestation.json \
        --provided-by build-engineer --attests-chain
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List
from typing import Optional

from .hygiene import find_plaintext_leaks
from .review import console_summary
from .review import review_case
from .store import add_supplement
from .store import build_case
from .store import case_dir
from .store import load_case


def _add_common_case_store(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--case-store",
        required=True,
        help="案件目录，即 case_store/<case_id>（包含 case.json 的目录）",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="provenance_review",
        description="detect-secrets 发现对象 + baseline + 构建清单的来源关系与重审工具",
    )
    sub = parser.add_subparsers(dest="action", required=True)

    build = sub.add_parser("build-case", help="从清单、baseline 与线索建立案件并执行首次重审")
    build.add_argument("--case-id", required=True)
    build.add_argument("--title", default=None)
    build.add_argument("--root", default=".", help="案件工作根目录（清单与相对路径的基准）")
    build.add_argument("--manifest", required=True, help="调用方构建清单路径（相对 root 或绝对）")
    build.add_argument(
        "--baseline",
        action="append",
        required=True,
        help="detect-secrets baseline 路径，可多次传入（源/工件分开的 baseline）",
    )
    build.add_argument("--lead", action="append", default=[], help="历史线索 JSON，可多次传入")
    build.add_argument(
        "--case-store-root",
        default=None,
        help="案件存储根目录，默认 <root>/case_store",
    )
    build.add_argument("--no-initial-review", action="store_true", help="建案后不立即重审")

    review = sub.add_parser("review", help="对已有案件执行一次重审并生成报告")
    _add_common_case_store(review)
    review.add_argument("--root", default=None, help="覆盖案件记录中的工作根目录")
    review.add_argument("--note", default="", help="本次重审备注")

    supplement = sub.add_parser("add-supplement", help="补录哈希钉住的可追溯材料")
    _add_common_case_store(supplement)
    supplement.add_argument("--target-type", choices=["finding", "gap", "chain"], required=True)
    supplement.add_argument("--target-id", required=True)
    supplement.add_argument("--kind", required=True)
    supplement.add_argument("--title", required=True)
    supplement.add_argument("--material", required=True, help="材料文件路径（相对 root 或绝对）")
    supplement.add_argument("--provided-by", required=True)
    supplement.add_argument("--note", default="")
    supplement.add_argument("--attests-chain", action="store_true", help="材料用于佐证生成链")
    supplement.add_argument("--sha256", default=None, help="外部材料无文件时显式提供 SHA-256")
    supplement.add_argument("--root", default=None)

    hygiene = sub.add_parser("check-hygiene", help="扫描案件记录是否混入已知明文片段")
    _add_common_case_store(hygiene)
    hygiene.add_argument(
        "--forbidden-value",
        action="append",
        default=[],
        help="禁止出现在记录中的明文片段，可多次传入（演示用；生产中应由扫描发现对象内存值派生）",
    )

    show = sub.add_parser("show", help="打印案件当前等级摘要")
    _add_common_case_store(show)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    if args.action == "build-case":
        case_store_root = args.case_store_root or str(Path(args.root) / "case_store")
        directory = case_dir(case_store_root, args.case_id)
        case = build_case(
            case_id=args.case_id,
            root=args.root,
            manifest_path=args.manifest,
            baseline_paths=args.baseline,
            lead_paths=args.lead,
            title=args.title,
            case_store_root=case_store_root,
        )
        print(f"案件已建立: {directory}")
        print(f"  发现点 {len(case.occurrences)}个 / 清单链 {len(case.links)}条 / 线索 {len(case.leads)}条")
        if not args.no_initial_review:
            result = review_case(directory, note="建案后首次重审")
            print(console_summary(directory))
            print(f"报告: {Path(directory) / 'reports' / 'latest.md'}")
        return 0

    if args.action == "review":
        result = review_case(args.case_store, root_override=args.root, note=args.note)
        print(console_summary(args.case_store))
        print(f"Markdown 报告: {Path(args.case_store) / 'reports' / 'latest.md'}")
        print(f"JSON 报告: {Path(args.case_store) / 'reports' / 'latest.json'}")
        return 0 if result.summary["re_reviewable"] else 2

    if args.action == "add-supplement":
        supplement = add_supplement(
            args.case_store,
            target_type=args.target_type,
            target_id=args.target_id,
            kind=args.kind,
            title=args.title,
            material_path=args.material,
            provided_by=args.provided_by,
            note=args.note,
            attests_chain=args.attests_chain,
            sha256_override=args.sha256,
            root_override=args.root,
        )
        print(f"补录材料已登记: {supplement.supplement_id} sha256={supplement.sha256[:16]}…")
        return 0

    if args.action == "check-hygiene":
        leaks = find_plaintext_leaks(args.case_store, args.forbidden_value)
        if leaks:
            print("保密检查失败：以下记录文件命中明文片段：", file=sys.stderr)
            for path in leaks:
                print(f"  - {path}", file=sys.stderr)
            return 1
        print(f"保密检查通过：{args.case_store} 中未发现传入的明文片段")
        return 0

    if args.action == "show":
        case = load_case(args.case_store)
        print(console_summary(args.case_store))
        print(f"案件: {case.case_id} 历史重审 {len(case.review_history)} 次")
        return 0

    return 0

if __name__ == "__main__":
    raise SystemExit(main())
