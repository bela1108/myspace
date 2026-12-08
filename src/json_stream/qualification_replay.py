#!/usr/bin/env python3
"""Offline replay harness for the approval-header-last scenario.

It places a large explanation before, after, and between qualification fields,
replays the same bytes through block sizes from one byte to 16 KiB, and checks
that decisions and public projections are order- and chunk-invariant.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import time
import tracemalloc
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from json_stream.qualification import (
    ALLOWED,
    DENIED,
    PENDING,
    QualificationPolicy,
    SpilledText,
    qualify_stream,
)

MIB = 1024 * 1024
MARKER = "APPROVAL_HEADER_LAST_REPLAY_MARKER"
ORDERS = ("qualification_first", "explanation_first", "mixed")
STATUSES = (ALLOWED, DENIED, PENDING)
DEFAULT_BLOCK_SIZES = (1, 16, 256, 4096, 16 * 1024)


def chunk_bytes(data: bytes, chunk_size: int) -> List[bytes]:
    return [data[index : index + chunk_size] for index in range(0, len(data), chunk_size)]


def build_record(order: str, status: str, explanation_size: int) -> Tuple[bytes, str]:
    explanation = MARKER + ("x" * max(0, explanation_size - len(MARKER)))
    expected_hash = hashlib.sha256(explanation.encode("utf-8")).hexdigest()
    qualification = {ALLOWED: True, DENIED: False, PENDING: "pending"}[status]
    fields = {
        "id": "approval-header-last",
        "public": 42,
        "title": "field order invariant replay",
        "explanation": explanation,
        "qualification": qualification,
    }
    order_keys = {
        "qualification_first": ("id", "qualification", "title", "explanation", "public"),
        "explanation_first": ("explanation", "id", "public", "title", "qualification"),
        "mixed": ("title", "explanation", "qualification", "id", "public"),
    }[order]
    ordered = {key: fields[key] for key in order_keys}
    raw = json.dumps(ordered, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return raw, expected_hash


def visible_signature(record: Any) -> Dict[str, Any]:
    signature: Dict[str, Any] = {}
    for key, value in record.visible_fields.items():
        if isinstance(value, SpilledText):
            signature[key] = {
                "streamed_text": True,
                "bytes": value.size,
                "sha256": value.sha256,
            }
        else:
            signature[key] = value
    return signature


def measure_memory(raw: bytes, chunk_size: int, policy: QualificationPolicy) -> int:
    chunks = chunk_bytes(raw, chunk_size)
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        record = list(qualify_stream(iter(chunks), policy))[0]
        _, peak = tracemalloc.get_traced_memory()
        record.close()
        return peak
    finally:
        tracemalloc.stop()


def run_replay_matrix(
    explanation_mib: int = 6,
    block_sizes: Sequence[int] = DEFAULT_BLOCK_SIZES,
    memory_limit_mib: int = 2,
    policy: Optional[QualificationPolicy] = None,
) -> Dict[str, Any]:
    explanation_size = explanation_mib * MIB
    policy = policy or QualificationPolicy()
    cases: List[Dict[str, Any]] = []
    reference_signatures: Dict[Tuple[str, int], Dict[str, Any]] = {}
    errors: List[str] = []

    for status in STATUSES:
        for order in ORDERS:
            raw, expected_hash = build_record(order, status, explanation_size)
            for chunk_size in block_sizes:
                started = time.perf_counter()
                records = list(qualify_stream(iter(chunk_bytes(raw, chunk_size)), policy))
                elapsed = round(time.perf_counter() - started, 4)
                if len(records) != 1:
                    errors.append(f"{status}/{order}/{chunk_size}: expected one record, got {len(records)}")
                    continue
                record = records[0]
                signature = visible_signature(record)
                key = (status, chunk_size)
                reference = reference_signatures.setdefault(key, signature)
                if signature != reference:
                    errors.append(
                        f"{status}/{order}/{chunk_size}: visible projection changed: {signature!r} != {reference!r}"
                    )
                if record.status != status:
                    errors.append(f"{status}/{order}/{chunk_size}: status {record.status} reasons={record.reasons}")
                if status == ALLOWED:
                    field = record.visible_fields.get("explanation")
                    if not isinstance(field, SpilledText):
                        errors.append(f"{order}/{chunk_size}: explanation was not streamed")
                    elif field.sha256 != expected_hash or field.size != explanation_size:
                        errors.append(f"{order}/{chunk_size}: explanation hash/size mismatch")
                else:
                    if "explanation" not in record.withheld_fields:
                        errors.append(f"{status}/{order}/{chunk_size}: explanation not withheld")
                    public_json = json.dumps(record.to_dict(), ensure_ascii=False)
                    if MARKER in public_json:
                        errors.append(f"{status}/{order}/{chunk_size}: restricted marker reached public result")
                cases.append(
                    {
                        "status": status,
                        "order": order,
                        "chunk_size": chunk_size,
                        "observed_status": record.status,
                        "reasons": list(record.reasons),
                        "visible_keys": sorted(record.visible_fields),
                        "withheld_fields": list(record.withheld_fields),
                        "seconds": elapsed,
                    }
                )
                record.close()

    memory_raw, _ = build_record("explanation_first", ALLOWED, explanation_size)
    peak_bytes = measure_memory(memory_raw, 16 * 1024, policy)
    memory_limit_bytes = memory_limit_mib * MIB
    memory_ok = peak_bytes < memory_limit_bytes
    if not memory_ok:
        errors.append(f"extra traced memory {peak_bytes} bytes exceeds {memory_limit_bytes}")

    return {
        "scenario": "approval-header-last",
        "explanation_bytes": explanation_size,
        "block_sizes": list(block_sizes),
        "orders": list(ORDERS),
        "statuses": list(STATUSES),
        "case_count": len(cases),
        "order_and_chunk_invariant": not any("visible projection changed" in error for error in errors),
        "memory": {
            "peak_traced_bytes": peak_bytes,
            "peak_traced_mib": round(peak_bytes / MIB, 4),
            "limit_bytes": memory_limit_bytes,
            "limit_mib": memory_limit_mib,
            "ok": memory_ok,
        },
        "ok": not errors,
        "errors": errors,
        "cases": cases,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--size-mib", type=int, default=6)
    parser.add_argument(
        "--block-sizes",
        default=",".join(str(size) for size in DEFAULT_BLOCK_SIZES),
        help="comma-separated read block sizes in bytes",
    )
    parser.add_argument("--memory-limit-mib", type=int, default=2)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)

    block_sizes = tuple(int(value) for value in args.block_sizes.split(",") if value)
    report = run_replay_matrix(
        explanation_mib=args.size_mib,
        block_sizes=block_sizes,
        memory_limit_mib=args.memory_limit_mib,
    )
    if args.output is not None:
        args.output.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    print(
        f"cases={report['case_count']} "
        f"invariant={report['order_and_chunk_invariant']} "
        f"peak_traced_mib={report['memory']['peak_traced_mib']} "
        f"memory_ok={report['memory']['ok']} "
        f"ok={report['ok']}"
    )
    for error in report["errors"]:
        print(f"ERROR: {error}")
    if args.output is not None:
        print(f"report={args.output}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
