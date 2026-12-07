#!/usr/bin/env python3
# Copyright 2026, TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""End-to-end demo for the offline observation-extension approval entry.

The script builds the canonical image (two same-version 1.0.0 test firmwares
with distinct digests and one local extension record for the primary digest),
runs the TUF-coordinated approval entry for current evidence, and then shows
the separate historical read path on a frozen bundle while the live image is
mutated. The canonical run prints the two required independent conclusions:
the approved digest is granted an extended observation window and the other
same-version digest remains ``pending_re_review``.

Run from the repository root with the project virtualenv::

    python examples/offline_approval/run_demo.py
    python -m tuf.offline_approval evaluate \
        --image examples/offline_approval/sample_image \
        --node isolated-node-067 --json
"""

from __future__ import annotations

import argparse
import json
import shutil
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from image_builder import DEFAULT_DEADLINE, NODE_ID, build_approval_image

from tuf.offline_approval import (
    DispositionStatus,
    OfflineApprovalEntry,
    parse_datetime,
    render_text_report,
)

if TYPE_CHECKING:
    from datetime import datetime

    from image_builder import BuiltImage

    from tuf.offline_approval import ApprovalReport

# Scenario clock fixed to the task date so the printed conclusions are stable
# for reviewers and for the recorded run.
DEMO_NOW = "2026-12-08T12:00:00+08:00"
HISTORICAL_LATE = "2030-01-01T00:00:00+08:00"

STATUS_LABELS_ZH = {
    DispositionStatus.APPROVED_EXTENDED.value: (
        "批准: 延长安装观察期 (独立结论)"
    ),
    DispositionStatus.PENDING_RE_REVIEW.value: "待重新审查 (保留既有判断)",
    DispositionStatus.EXTENSION_EXPIRED.value: "延期观察截止已过",
    DispositionStatus.NODE_MISMATCH.value: "节点绑定不匹配",
    DispositionStatus.TRUST_SNAPSHOT_MISMATCH.value: "信任快照绑定不匹配",
    DispositionStatus.RECORD_REJECTED.value: "延期记录不予适用",
}


def _print_conclusions(report: ApprovalReport) -> None:
    print("\n== 处置结论 (按目标摘要独立给出) ==")
    for item in report.dispositions:
        label = STATUS_LABELS_ZH.get(item.status.value, item.status.value)
        digest_short = item.digest.identifier[:22] + "..."
        version = item.firmware_version or "?"
        print(f"- {item.target_path} | version={version} | {digest_short}")
        print(f"    status={item.status.value} 中文结论={label}")
        if item.record_id:
            print(
                f"    record={item.record_id} "
                f"deadline={item.observation_deadline}"
            )
        if item.reasons:
            print(f"    binding checks={'; '.join(item.reasons)}")


def _assert_canonical_outcome(report: ApprovalReport) -> None:
    statuses = {item.target_path: item.status for item in report.dispositions}
    primary = next(
        item for item in report.dispositions if "primary" in item.target_path
    )
    secondary = next(
        item for item in report.dispositions if "secondary" in item.target_path
    )
    assert primary.status is DispositionStatus.APPROVED_EXTENDED, (
        f"primary digest must be approved, got {primary.status}"
    )
    assert secondary.status is DispositionStatus.PENDING_RE_REVIEW, (
        "secondary same-version digest must stay pending re-review, "
        f"got {secondary.status}"
    )
    assert primary.digest != secondary.digest
    assert primary.firmware_version == secondary.firmware_version == "1.0.0"
    assert statuses[primary.target_path] is not statuses[secondary.target_path]


def _add_secondary_record(image_dir: Path, built: BuiltImage) -> None:
    records_path = image_dir / "approvals" / "extension-records.json"
    document = json.loads(records_path.read_text(encoding="utf-8"))
    document["records"].append(
        {
            "schema": "tuf-offline-observation-extension/v1",
            "record_id": "EXT-OBS-20261208-SECONDARY-002",
            "decision": "approved",
            "node_id": NODE_ID,
            "target": {
                "path": built.secondary_path,
                "firmware_version": "1.0.0",
                "digest": built.secondary_digest,
            },
            "observation_deadline": built.deadline.isoformat(),
            "approver_group": "firmware-observation-approval-group",
            "trust_snapshot": {
                "root_version": 1,
                "snapshot_version": 1,
                "targets_version": 1,
                "snapshot_digest": built.snapshot_digest,
            },
            "rationale": "Demo-only record added after the historical capture.",
        }
    )
    records_path.write_text(
        json.dumps(document, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def run_demo(output_dir: Path, now: datetime) -> int:
    built = build_approval_image(
        output_dir, node_id=NODE_ID, deadline=DEFAULT_DEADLINE
    )
    entry = OfflineApprovalEntry(NODE_ID)

    print("=" * 78)
    print("1) 当前证据: 规范镜像 (两个同版本 1.0.0 固件 + 一份本地延期记录)")
    print(f"   image={built.root_dir}")
    print(f"   evaluation clock={now.isoformat()}")
    report = entry.evaluate_current(built.root_dir, now=now)
    print(render_text_report(report))
    _print_conclusions(report)
    _assert_canonical_outcome(report)
    print(
        "\n[self-check] PASS: approved digest has its own extended-observation "
        "conclusion; the other 1.0.0 digest is pending_re_review."
    )

    with tempfile.TemporaryDirectory(prefix="offline-approval-demo-") as tmp:
        tmp_path = Path(tmp)

        print("\n" + "=" * 78)
        print("2) 历史读取: 先冻结证据包, 再改动活镜像, 历史结论不随之变化")
        bundle = entry.capture_history(built.root_dir, captured_at=now)
        bundle_dir = tmp_path / "history-bundle"
        bundle.write(bundle_dir)
        print(f"   frozen bundle={bundle_dir}")

        mutated_dir = tmp_path / "live-mutated"
        shutil.copytree(built.root_dir, mutated_dir)
        _add_secondary_record(mutated_dir, built)
        current_after_mutation = entry.evaluate_current(mutated_dir, now=now)
        print("   活镜像追加 secondary 延期记录后的当前结论:")
        for item in current_after_mutation.dispositions:
            print(f"     - {Path(item.target_path).name}: {item.status.value}")

        historical = entry.evaluate_historical(bundle_dir, as_of=now)
        print("   同一时刻重放冻结历史包的结论:")
        for item in historical.dispositions:
            print(f"     - {Path(item.target_path).name}: {item.status.value}")
        hist_secondary = next(
            item
            for item in historical.dispositions
            if "secondary" in item.target_path
        )
        hist_primary = next(
            item
            for item in historical.dispositions
            if "primary" in item.target_path
        )
        assert hist_primary.status is DispositionStatus.APPROVED_EXTENDED
        assert hist_secondary.status is DispositionStatus.PENDING_RE_REVIEW
        print(
            "\n[self-check] PASS: historical read keeps primary approved and "
            "secondary pending despite the later live record."
        )

        print("\n" + "=" * 78)
        print("3) 历史时间边界: 把同一冻结包重放到观察截止之后")
        late = entry.evaluate_historical(
            bundle_dir, as_of=parse_datetime(HISTORICAL_LATE, "as_of")
        )
        for item in late.dispositions:
            print(f"     - {Path(item.target_path).name}: {item.status.value}")
        late_primary = next(
            item for item in late.dispositions if "primary" in item.target_path
        )
        assert late_primary.status is DispositionStatus.EXTENSION_EXPIRED
        print(
            "\n[self-check] PASS: the approved digest becomes "
            "extension_deadline_passed when replayed after the bound deadline."
        )

    print("\nDemo complete. JSON report available via --json on the CLI.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    default_output = Path(__file__).resolve().parent / "sample_image"
    parser.add_argument(
        "--output",
        type=Path,
        default=default_output,
        help=(
            "Directory for the generated image "
            "(default: examples/offline_approval/sample_image)"
        ),
    )
    parser.add_argument(
        "--now",
        default=DEMO_NOW,
        help="Scenario evaluation clock as ISO-8601 (default: %(default)s)",
    )
    args = parser.parse_args(argv)
    now = parse_datetime(args.now, "--now")
    return run_demo(args.output, now)


if __name__ == "__main__":
    raise SystemExit(main())
