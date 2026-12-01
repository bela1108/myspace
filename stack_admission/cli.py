"""Offline JSONL batch admission entry point.

Feed a JSONL stream of registration/ingestion records and produce an admission
report (and optionally the graph export). No network access is performed.

Usage:
    python -m stack_admission.cli --input records.jsonl --report report.json
    python -m stack_admission.cli --input records.jsonl --db admit.sqlite --graph graph.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .model import ForwardingRecord, ReceiptRecord
from .store import AdmissionStore

if TYPE_CHECKING:
    from collections.abc import Sequence


def build_store_from_records(
    records: Sequence[dict[str, Any]],
    db_path: str = ":memory:",
) -> AdmissionStore:
    """Replay a JSONL record stream into an admission store."""
    store = AdmissionStore(db_path)
    for index, record in enumerate(records):
        op = record.get("op")
        if op == "session":
            store.register_session(
                session_id=str(record["session_id"]),
                label=record.get("label"),
                created_at=record.get("created_at"),
            )
        elif op == "archive":
            store.register_archive(
                archive_id=str(record["archive_id"]),
                name=record.get("name"),
                created_at=record.get("created_at"),
            )
        elif op == "spec":
            store.register_spec(
                spec_id=str(record["spec_id"]),
                required_frame_ids=list(record["required_frame_ids"]),
                required_fields=list(record["required_fields"]),
                stack_ref=record.get("stack_ref"),
            )
        elif op == "original":
            store.admit_original(
                observation_id=str(record["observation_id"]),
                stack_ref=str(record["stack_ref"]),
                session_id=str(record["session_id"]),
                frames=list(record["frames"]),
                session_label=record.get("session_label"),
                created_at=record.get("created_at"),
            )
        elif op == "copy":
            store.admit_copy(
                observation_id=str(record["observation_id"]),
                stack_ref=str(record["stack_ref"]),
                frames=list(record["frames"]),
                archive_id=str(record["archive_id"]),
                receipt_id=str(record["receipt_id"]),
                credential=str(record["credential"]),
                source_observation_id=str(record["source_observation_id"]),
                origin_session_id=record.get("origin_session_id"),
                archive_name=record.get("archive_name"),
                forward_id=record.get("forward_id"),
                dispatch_id=record.get("dispatch_id"),
                forwarded_at=record.get("forwarded_at"),
                received_at=record.get("received_at"),
                created_at=record.get("created_at"),
                ingest_batch=record.get("ingest_batch"),
                note=record.get("note"),
            )
        elif op == "receipt":
            store.record_receipt(
                ReceiptRecord(
                    receipt_id=str(record["receipt_id"]),
                    archive_id=str(record["archive_id"]),
                    observation_id=str(record["observation_id"]),
                    credential=str(record["credential"]),
                    received_at=record.get("received_at"),
                    forward_id=record.get("forward_id"),
                    ingest_batch=record.get("ingest_batch"),
                )
            )
        elif op == "forward":
            store.register_forward(
                ForwardingRecord(
                    forward_id=str(record["forward_id"]),
                    dispatch_id=str(record["dispatch_id"]),
                    source_observation_id=str(record["source_observation_id"]),
                    target_archive_id=str(record["target_archive_id"]),
                    forwarded_at=record.get("forwarded_at"),
                    target_observation_id=record.get("target_observation_id"),
                    note=record.get("note"),
                )
            )
        else:
            raise ValueError(f"record {index}: unknown op {op!r}")
    return store


def read_jsonl(path: str | Path) -> list[dict[str, Any]]:
    """Read JSONL records, ignoring blank lines."""
    text = Path(path).read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="python -m stack_admission.cli",
        description="Offline stack-observation admission backend",
    )
    parser.add_argument("--input", required=True, type=Path, help="JSONL record stream")
    parser.add_argument("--db", default=":memory:", help="SQLite path (default: in-memory)")
    parser.add_argument("--report", type=Path, default=None, help="write JSON admission report")
    parser.add_argument("--graph", type=Path, default=None, help="write JSON observation graph")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    args = build_parser().parse_args(argv)
    try:
        records = read_jsonl(args.input)
        store = build_store_from_records(records, db_path=args.db)
        report_json = json.dumps(store.admission_report().to_dict(), ensure_ascii=False, indent=2)
        if args.report is not None:
            args.report.write_text(report_json + "\n", encoding="utf-8")
        else:
            sys.stdout.write(report_json + "\n")
        if args.graph is not None:
            graph_json = json.dumps(store.graph(), ensure_ascii=False, indent=2)
            args.graph.write_text(graph_json + "\n", encoding="utf-8")
        store.close()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"stack_admission CLI error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
