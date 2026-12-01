"""Command line interface for the offline dual-point evidence service.

Examples
--------
Generate the deterministic dual-point synthetic fixture::

    python -m session_merge.cli generate --out fixtures/dual_point

Analyse two collection-point pcaps with explicit mapping events::

    python -m session_merge.cli analyze \
        --point cp-lan=fixtures/dual_point/cp_lan.pcap \
        --point cp-wan=fixtures/dual_point/cp_wan.pcap \
        --mappings fixtures/dual_point/mapping_events.jsonl \
        --json output/evidence_report.json \
        --markdown output/evidence_report.md
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional, Tuple

from .models import WindowPolicy
from .report import write_json, write_markdown
from .service import analyze_files
from .synthetic import build_fixture

DEFAULT_FIXTURE_DIR = Path("fixtures/dual_point")
DEFAULT_LAN_PCAP = DEFAULT_FIXTURE_DIR / "cp_lan.pcap"
DEFAULT_WAN_PCAP = DEFAULT_FIXTURE_DIR / "cp_wan.pcap"
DEFAULT_MAPPINGS = DEFAULT_FIXTURE_DIR / "mapping_events.jsonl"
DEFAULT_JSON = Path("output/evidence_report.json")
DEFAULT_MD = Path("output/evidence_report.md")


def _parse_point(value: str) -> Tuple[str, Path]:
    if "=" not in value:
        raise argparse.ArgumentTypeError(
            f"--point expects ID=PATH, got {value!r}"
        )
    point_id, path = value.split("=", 1)
    point_id = point_id.strip()
    if not point_id:
        raise argparse.ArgumentTypeError("collection point id must not be empty")
    return point_id, Path(path.strip())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m session_merge.cli",
        description="Mapping-event-constrained dual-point session evidence merger (dpkt)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="generate synthetic dual-point pcaps + mappings")
    gen.add_argument("--out", type=Path, default=DEFAULT_FIXTURE_DIR,
                     help=f"output directory (default: {DEFAULT_FIXTURE_DIR})")

    ana = sub.add_parser("analyze", help="merge/analyse dual-point pcaps")
    ana.add_argument(
        "--point", dest="points", action="append", type=_parse_point, default=[],
        help="collection point as ID=PCAP_PATH; repeat for each point",
    )
    ana.add_argument("--lan", type=Path, help="shortcut for cp-lan pcap path")
    ana.add_argument("--wan", type=Path, help="shortcut for cp-wan pcap path")
    ana.add_argument("--mappings", type=Path, default=DEFAULT_MAPPINGS,
                     help=f"mapping events JSONL/JSON file (default: {DEFAULT_MAPPINGS})")
    ana.add_argument("--json", type=Path, default=DEFAULT_JSON,
                     help=f"JSON report path (default: {DEFAULT_JSON})")
    ana.add_argument("--markdown", type=Path, default=DEFAULT_MD,
                     help=f"Markdown report path (default: {DEFAULT_MD}); pass '-' to skip")
    ana.add_argument("--capture-skew", type=float, default=WindowPolicy.capture_skew)
    ana.add_argument("--incarnation-idle-gap", type=float,
                     default=WindowPolicy.incarnation_idle_gap)
    ana.add_argument("--session-max-span", type=float,
                     default=WindowPolicy.session_max_span)
    ana.add_argument("--leg-time-gap", type=float, default=WindowPolicy.leg_time_gap)
    ana.add_argument("--min-similarity", type=float,
                     default=WindowPolicy.min_similarity_for_review)
    ana.add_argument("--no-markdown", action="store_true", help="do not write Markdown")

    return parser


def _resolve_points(args: argparse.Namespace) -> List[Tuple[str, Path]]:
    points: List[Tuple[str, Path]] = list(args.points)
    ids = {point_id for point_id, _ in points}
    if args.lan and "cp-lan" not in ids:
        points.append(("cp-lan", args.lan))
    if args.wan and "cp-wan" not in ids:
        points.append(("cp-wan", args.wan))
    if not points:
        if DEFAULT_LAN_PCAP.exists() and DEFAULT_WAN_PCAP.exists():
            points = [("cp-lan", DEFAULT_LAN_PCAP), ("cp-wan", DEFAULT_WAN_PCAP)]
        else:
            raise SystemExit(
                "error: provide at least one --point ID=PATH (or --lan/--wan); "
                "generate the fixture with `python -m session_merge.cli generate`"
            )
    missing = [str(path) for _, path in points if not path.exists()]
    if missing:
        raise SystemExit(f"error: pcap file(s) not found: {', '.join(missing)}")
    if not args.mappings.exists():
        raise SystemExit(f"error: mapping file not found: {args.mappings}")
    return points


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "generate":
        manifest = build_fixture(args.out)
        print(f"[generate] fixture written to {args.out}")
        for name, path in [
            ("lan pcap", manifest["lan_pcap_path"]),
            ("wan pcap", manifest["wan_pcap_path"]),
            ("mapping events", manifest["mappings_path"]),
            ("manifest", manifest["manifest_path"]),
        ]:
            print(f"  - {name}: {path}")
        print(f"[generate] counts: {manifest['counts']}")
        return 0

    if args.command == "analyze":
        points = _resolve_points(args)
        policy = WindowPolicy(
            capture_skew=args.capture_skew,
            incarnation_idle_gap=args.incarnation_idle_gap,
            session_max_span=args.session_max_span,
            leg_time_gap=args.leg_time_gap,
            min_similarity_for_review=args.min_similarity,
        )
        report = analyze_files(points, args.mappings, policy=policy)
        json_path = write_json(report, args.json)
        md_path: Optional[Path] = None
        if not args.no_markdown and str(args.markdown) != "-":
            md_path = write_markdown(report, args.markdown)
        summary = report.summary()
        print("[analyze] evidence report:")
        print(f"  - JSON:     {json_path}")
        if md_path is not None:
            print(f"  - Markdown: {md_path}")
        print(f"  - packets per point: {summary['packets_per_point']}")
        print(f"  - evidence sessions: {summary['evidence_sessions']}")
        print(f"  - decisions: {summary['correlation_decisions']}")
        print(f"  - relations: {summary['relations']}")
        rejected_negative = [
            decision for decision in report.decisions
            if decision.reason == "no_mapping_proof"
        ]
        if rejected_negative:
            print(f"  - negative-control rejections: {len(rejected_negative)} "
                  "(sequence similarity without mapping proof kept separate)")
        return 0

    parser.error(f"unknown command {args.command!r}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
