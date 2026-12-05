"""Command line interface for offline forensic slice queries.

Examples (all offline, against the generated sample scenario):

    python -m forensic_slice build-samples
    python -m forensic_slice inspect \
        --manifest samples/forensic_scenario/collection_manifest.json
    python -m forensic_slice query \
        --manifest samples/forensic_scenario/collection_manifest.json \
        --session SES-FIC-0001 --out samples/forensic_scenario/query_output
    python -m forensic_slice query \
        --pcap samples/forensic_scenario/stitched/alpha_bravo_naive_concat.pcap \
        --manifest samples/forensic_scenario/collection_manifest.json \
        --session SES-FIC-0001 --sample systematic:3 --out /tmp/concat-slice
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

from forensic_slice.corpus import build_corpus
from forensic_slice.export import (
    write_concat_artifacts,
    write_query_outputs,
    write_report_json,
)
from forensic_slice.manifest import CollectionManifest, ManifestError, discover_manifest
from forensic_slice.model import QuerySpec, SampleSpec
from forensic_slice.query import UNATTESTED_POINT_TOKEN, ForensicQueryEngine
from forensic_slice.scenario import build_scenario


def parse_time(value: Optional[str]) -> Optional[float]:
    if value is None:
        return None
    text = value.strip()
    try:
        return float(text)
    except ValueError:
        pass
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"invalid time {value!r}; use epoch seconds or ISO-8601"
        ) from exc


def parse_path_mapping(items: Optional[list[str]]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for item in items or []:
        if "=" not in item:
            raise argparse.ArgumentTypeError(
                f"--map expects PATH=COLLECTION_POINT, got {item!r}"
            )
        path_text, point = item.split("=", 1)
        mapping[str(Path(path_text).expanduser().resolve())] = point.strip()
    return mapping


def _load_manifest(path: Optional[str]) -> Optional[CollectionManifest]:
    if path:
        return CollectionManifest.load(path)
    discovered = discover_manifest(Path.cwd())
    if discovered is not None:
        return CollectionManifest.load(discovered)
    return None


def _add_common_corpus_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--manifest", help="collection manifest JSON (采集说明)")
    parser.add_argument(
        "--pcap",
        action="append",
        default=[],
        help="additional offline pcap file (repeatable); may be a naive concatenation",
    )
    parser.add_argument(
        "--map",
        action="append",
        default=[],
        metavar="PATH=COLLECTION_POINT",
        help="explicit operator attribution for a pcap path (repeatable)",
    )


def _build_corpus_from_args(args: argparse.Namespace):
    manifest = _load_manifest(getattr(args, "manifest", None))
    mappings = parse_path_mapping(getattr(args, "map", []))
    return build_corpus(
        manifest=manifest,
        paths=getattr(args, "pcap", []) or [],
        explicit_mappings=mappings,
    ), manifest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forensic_slice",
        description="Offline forensic slice queries over pypcapfile captures",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("build-samples", help="generate the two-segment offline scenario")
    build_samples = sub.choices["build-samples"]
    build_samples.add_argument("--out", help="output directory (default: samples/forensic_scenario)")

    inspect = sub.add_parser("inspect", help="list sources, attribution and mirror links")
    _add_common_corpus_args(inspect)
    inspect.add_argument("--json", action="store_true", help="print machine-readable summary")

    query = sub.add_parser("query", help="run a forensic slice query")
    _add_common_corpus_args(query)
    query.add_argument("--session", help="fictional session id to slice (exact)")
    query.add_argument(
        "--session-regex",
        help="custom regex with one capture group for session id extraction",
    )
    query.add_argument(
        "--point",
        action="append",
        default=[],
        help=f"collection point to include (repeatable); token {UNATTESTED_POINT_TOKEN} for unattested",
    )
    query.add_argument("--start", type=parse_time, help="window start (epoch or ISO-8601, inclusive)")
    query.add_argument("--end", type=parse_time, help="window end (epoch or ISO-8601, exclusive by default)")
    query.add_argument("--end-inclusive", action="store_true", help="make --end inclusive")
    query.add_argument("--host", action="append", default=[], help="IP host match (repeatable)")
    query.add_argument("--port", action="append", type=int, default=[], help="TCP/UDP port match (repeatable)")
    query.add_argument("--protocol", action="append", default=[], help="protocol match tcp/udp (repeatable)")
    query.add_argument("--contains", help="payload must contain this UTF-8 text")
    query.add_argument("--regex", dest="payload_regex", help="payload regex")
    query.add_argument(
        "--sample",
        default="all",
        help="all|head:N|systematic:N|random:N[:SEED]|fraction:F[:SEED]",
    )
    query.add_argument("--limit", type=int, help="shorthand for --sample head:N")
    query.add_argument(
        "--dedupe-mirrors",
        action="store_true",
        help="collapse verified mirror duplicate records inside each slice",
    )
    query.add_argument(
        "--exclude-unattested",
        action="store_true",
        help="drop records without a reliable collection point",
    )
    query.add_argument("--out", help="directory for report JSON + slice pcaps/provenance")
    query.add_argument("--report", help="write the full report JSON to this path")
    query.add_argument(
        "--fail-on-ambiguity",
        action="store_true",
        help="exit with code 3 when cross-point/unattested ambiguity is reported",
    )

    concat = sub.add_parser("concat", help="merge pcaps into one pcap with provenance map")
    concat.add_argument("pcaps", nargs="+", help="pcap files to concatenate in order")
    concat.add_argument("--out", required=True, help="merged pcap output path")
    concat.add_argument("--provenance", required=True, help="provenance map JSON output path")

    verify = sub.add_parser("verify", help="verify manifest hashes and mirror associations")
    _add_common_corpus_args(verify)
    return parser


def _command_build_samples(args: argparse.Namespace) -> int:
    root = build_scenario(args.out)
    print(f"scenario written to {root}")
    print(f"manifest: {root / 'collection_manifest.json'}")
    return 0


def _command_inspect(args: argparse.Namespace) -> int:
    corpus, manifest = _build_corpus_from_args(args)
    if args.json:
        summary = {
            "manifest": str(manifest.manifest_path) if manifest else None,
            "manifest_note": manifest.note if manifest else None,
            "sources": [item.to_dict() for item in corpus.source_summaries()],
            "mirror_associations": [item.to_dict() for item in corpus.associations],
            "warnings": corpus.warnings,
        }
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0
    if manifest is not None:
        print(f"manifest: {manifest.manifest_path}")
        if manifest.note:
            print(f"note: {manifest.note}")
    print("sources:")
    for source in corpus.source_summaries():
        hash_state = source.hash_matches_manifest
        hash_text = "n/a" if hash_state is None else ("OK" if hash_state else "MISMATCH")
        point = source.collection_point or "<unattested>"
        print(
            f"  - {source.source_id} [{source.role}] point={point} "
            f"records={source.record_count} segments={source.segment_count} "
            f"sha256={source.sha256[:16]}... manifest-hash={hash_state and 'OK' or hash_text}"
        )
        if source.custody_note:
            print(f"      custody: {source.custody_note}")
    if corpus.associations:
        print("mirror associations:")
        for association in corpus.associations:
            print(
                f"  - {association.mirror_source_id} -> {association.origin_source_id} "
                f"verified={association.verified} "
                f"(manifest={association.manifest_attested}, "
                f"hash={association.hash_verified}, content={association.content_match})"
            )
            print(f"      {association.detail}")
    if corpus.warnings:
        print("warnings:")
        for warning in corpus.warnings:
            print(f"  ! {warning}")
    return 0


def _build_query_spec(args: argparse.Namespace) -> QuerySpec:
    sample_text = args.sample
    if args.limit is not None:
        sample_text = f"head:{args.limit}"
    points = list(args.point or [])
    normalized_points = [
        None if point == UNATTESTED_POINT_TOKEN else point for point in points
    ]
    return QuerySpec(
        session_id=args.session,
        collection_points=normalized_points or None,
        time_start=args.start,
        time_end=args.end,
        end_inclusive=args.end_inclusive,
        hosts=args.host or None,
        ports=args.port or None,
        protocols=args.protocol or None,
        payload_contains=args.contains,
        payload_regex=args.payload_regex,
        session_regex=args.session_regex,
        sample=SampleSpec.parse(sample_text),
        include_unattested=not args.exclude_unattested,
        dedupe_confirmed_mirrors=args.dedupe_mirrors,
    )


def _command_query(args: argparse.Namespace) -> int:
    corpus, _manifest = _build_corpus_from_args(args)
    spec = _build_query_spec(args)
    report = ForensicQueryEngine(corpus).query(spec)

    if args.out:
        artifacts = write_query_outputs(report, args.out)
        print(f"report: {artifacts['report']}")
        for slice_item in report.slices:
            identity = slice_item.identity
            pcap_path = artifacts[identity.slice_id]
            map_path = artifacts[f"{identity.slice_id}.provenance"]
            point = identity.collection_point or "<unattested>"
            print(
                f"slice {identity.slice_id} point={point} session={identity.session_id} "
                f"records={identity.boundary.selected_record_count}/"
                f"{identity.boundary.candidate_record_count} pcap={pcap_path} "
                f"provenance={map_path}"
            )
    elif args.report:
        path = write_report_json(report, args.report)
        print(f"report written to {path}")
    else:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))

    if not args.out and not args.report:
        # JSON already printed; nothing else to do.
        pass
    if report.ambiguities and args.fail_on_ambiguity:
        print(
            f"ambiguity: {len(report.ambiguities)} unresolved source-attribution "
            "finding(s); no unique source inferred",
            file=sys.stderr,
        )
        return 3
    return 0


def _command_concat(args: argparse.Namespace) -> int:
    corpus = build_corpus(paths=args.pcaps)
    pcap_path, map_path = write_concat_artifacts(
        corpus.records, args.out, args.provenance
    )
    print(f"merged pcap: {pcap_path} ({len(corpus.records)} records)")
    print(f"provenance map: {map_path}")
    return 0


def _command_verify(args: argparse.Namespace) -> int:
    corpus, _manifest = _build_corpus_from_args(args)
    failed = 0
    for source in corpus.source_summaries():
        if source.hash_matches_manifest is False:
            failed += 1
            print(f"HASH MISMATCH: {source.source_id}")
        else:
            print(f"HASH OK: {source.source_id} ({source.record_count} records)")
    for association in corpus.associations:
        status = "VERIFIED" if association.verified else "UNVERIFIED"
        if not association.verified:
            failed += 1
        print(f"MIRROR {status}: {association.mirror_source_id} -> {association.origin_source_id}")
    for warning in corpus.warnings:
        print(f"WARNING: {warning}")
    return 2 if failed else 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "build-samples":
            return _command_build_samples(args)
        if args.command == "inspect":
            return _command_inspect(args)
        if args.command == "query":
            return _command_query(args)
        if args.command == "concat":
            return _command_concat(args)
        if args.command == "verify":
            return _command_verify(args)
    except (ManifestError, ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    parser.error(f"unknown command {args.command!r}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
