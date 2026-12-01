#!/usr/bin/env python3
"""样本契约自检：锁定三个小样的逐出口判定、次数与关键证据链。"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import audit_review as ar  # noqa: E402

SAMPLES = HERE / "samples"

EXPECTED_ORDER = {
    "delegate.c": [
        "NOT_OWNED",
        "EXACTLY_ONE",
        "EXACTLY_ONE",
        "EXACTLY_ONE",
    ],
    "manual.c": [
        "NOT_OWNED",
        "MULTIPLE_CLEANUP",
        "EXACTLY_ONE",
        "ZERO_CLEANUP",
        "MULTIPLE_CLEANUP",
    ],
    "unknown_binding.c": [
        "NOT_OWNED",
        "INSUFFICIENT_EVIDENCE",
        "EXACTLY_ONE",
        "INSUFFICIENT_EVIDENCE",
        "INSUFFICIENT_EVIDENCE",
        "INSUFFICIENT_EVIDENCE",
    ],
}

EXPECTED_AT_LINE = {
    ("delegate.c", 41): ("EXACTLY_ONE", "delegated", 1),
    ("delegate.c", 46): ("EXACTLY_ONE", "delegated", 1),
    ("delegate.c", 50): ("EXACTLY_ONE", "delegated", 1),
    ("manual.c", 41): ("MULTIPLE_CLEANUP", None, 2),
    ("manual.c", 46): ("EXACTLY_ONE", "manual_free", 1),
    ("manual.c", 50): ("ZERO_CLEANUP", None, 0),
    ("manual.c", 55): ("MULTIPLE_CLEANUP", None, 2),
    ("unknown_binding.c", 45): ("INSUFFICIENT_EVIDENCE", "indirect_unknown", None),
    ("unknown_binding.c", 50): ("EXACTLY_ONE", "manual_free", 1),
    ("unknown_binding.c", 56): ("INSUFFICIENT_EVIDENCE", "indirect_unknown", None),
    ("unknown_binding.c", 66): ("INSUFFICIENT_EVIDENCE", "indirect_unknown", None),
    ("unknown_binding.c", 70): ("INSUFFICIENT_EVIDENCE", "indirect_unknown", None),
}


def main():
    paths = [str(SAMPLES / name) for name in EXPECTED_ORDER]
    result = ar.review_paths(paths)
    by_file = {file_result["file"]: file_result for file_result in result["files"]}
    failures = []

    for filename, expected_sequence in EXPECTED_ORDER.items():
        diagnostics = by_file[filename]["diagnostics"]
        actual_sequence = [diag["verdict"] for diag in diagnostics]
        if actual_sequence != expected_sequence:
            failures.append(
                f"{filename} 出口判定顺序不符: expected={expected_sequence} "
                f"actual={actual_sequence}"
            )
        if not by_file[filename]["contracts"]:
            failures.append(f"{filename} 未识别到 {ar.CONTRACT_MARKER} 合同注释")

    for (filename, line), (verdict, event_kind, count) in EXPECTED_AT_LINE.items():
        diag = next(
            (item for item in by_file[filename]["diagnostics"] if item["line"] == line),
            None,
        )
        if diag is None:
            failures.append(f"{filename}:{line} 缺少出口诊断")
            continue
        if diag["verdict"] != verdict:
            failures.append(f"{filename}:{line} 判定 {diag['verdict']} != {verdict}")
        if count is not None and diag["cleanup_count"] != count:
            failures.append(
                f"{filename}:{line} 清理次数 {diag['cleanup_count']} != {count}"
            )
        if event_kind is not None:
            kinds = [event["kind"] for event in diag["events"]]
            if event_kind not in kinds:
                failures.append(f"{filename}:{line} 事件类型 {kinds} 不含 {event_kind}")

    delegate_exit = next(
        diag for diag in by_file["delegate.c"]["diagnostics"] if diag["line"] == 41
    )
    chain = " | ".join(delegate_exit["evidence"])
    for fragment in (
        "可证明字段绑定",
        "audit_buf_release",
        "delegate.c:25:5",
        ar.CONTRACT_MARKER,
    ):
        if fragment not in chain:
            failures.append(f"delegate.c:41 证据链缺少 {fragment!r}: {chain}")

    ambiguous_exit = next(
        diag for diag in by_file["unknown_binding.c"]["diagnostics"] if diag["line"] == 66
    )
    merged_text = (
        ambiguous_exit["headline"]
        + " ".join(ambiguous_exit["reasons"])
        + " ".join(ambiguous_exit["evidence"])
    )
    if "歧义" not in merged_text:
        failures.append("unknown_binding.c:66 未报告分支合并后的绑定歧义")

    if result["summary"]["total_exits"] != 15:
        failures.append(f"出口总数 {result['summary']['total_exits']} != 15")

    if failures:
        print("SELFTEST FAILED:")
        for item in failures:
            print(" -", item)
        return 1
    print(
        "SELFTEST OK: 15 exits across 3 samples; "
        "verdict sequences, counts and evidence chains match the contract."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
