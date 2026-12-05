"""Canonical reconstructed incident dataset for the ds-073 review.

This module materializes the evidence bundle described by the task brief:

* batch-1: recovered Huey signal/audit records, the scheduling list, the
  revocation registry and two partial result-store exports; the short-lived
  worker's own log is missing;
* batch-2: supplementary logs from an *unrelated* long-lived worker that ran
  a task with the same display name but a different instance and item;
* batch-3: a recovered partial fragment of the missing short-lived worker
  log, which connects the exact confidential-item instance to that worker.

The data is deliberately self-contained (stdlib only) so tests and the demo
can run offline and the same narrative can be regenerated into a directory
for the CLI.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional


CASE_ID = "case-ds20261205-myspace-py140-073"

ITEM_CONFIDENTIAL = "CONF-2026-1204-007"
ITEM_OTHER = "CONF-2026-1204-099"

T1_CONFIDENTIAL = "11111111-1111-4111-8111-111111111101"
T2_REQUEUE = "22222222-2222-4222-8222-222222222202"
T3_REVOKE = "33333333-3333-4333-8333-333333333303"
T4_CHAIN_PARENT = "44444444-4444-4444-8444-444444444404"
T5_CHAIN_CHILD = "55555555-5555-4555-8555-555555555505"
T6_PROXIMITY = "66666666-6666-4666-8666-666666666606"
T7_RETRY = "77777777-7777-4777-8777-777777777707"
T8_SCHEDULED_ONLY = "88888888-8888-4888-8888-888888888808"
T9_SAME_NAME_OTHER = "99999999-9999-4999-8999-999999999909"

WORKER_SHORT = "worker-short-7f3a"
WORKER_LONG = "worker-long-9c21"
WORKER_STANDARD = "worker-standard-2b"

DIGEST_T1_CORROBORATED = (
    "sha256:a111111111111111111111111111111111111111111111111111111111111111"
)
DIGEST_T1_ALTERNATIVE = (
    "sha256:b222222222222222222222222222222222222222222222222222222222222222"
)


def at(clock: str, day: str = "2026-12-04") -> str:
    return "%sT%s+08:00" % (day, clock)


@dataclass
class SourceSpec:
    filename: str
    kind: str
    records: list[dict[str, Any]] = field(default_factory=list)
    json_document: Optional[Any] = None
    text: Optional[str] = None


@dataclass
class BatchSpec:
    batch_id: str
    label: str
    received_at: str
    sources: list[SourceSpec]


def _manifest(batch_id: str, label: str, note: str) -> dict[str, Any]:
    return {
        "manifest": True,
        "batch_id": batch_id,
        "case_id": CASE_ID,
        "label": label,
        "received_at": "2026-12-06T03:00:00+08:00",
        "note": note,
    }


def _batch1_sources() -> list[SourceSpec]:
    signals: list[dict[str, Any]] = [
        # --- T1 confidential brief: app-side enqueue with planned eta 08:05.
        {
            "ts": at("08:00:00.102"),
            "signal": "enqueued",
            "task_id": T1_CONFIDENTIAL,
            "task_name": "process_confidential_brief",
            "eta": at("08:05:00"),
            "queue": "huey",
            "process": "webapp",
            "pid": 4001,
            "host": "app-node-1",
            "kwargs": {
                "item_id": ITEM_CONFIDENTIAL,
                "classification": "confidential",
                "brief": "事故保密件复核摘要",
            },
        },
        {
            "ts": at("08:00:06.300"),
            "event": "dequeued",
            "task_id": T1_CONFIDENTIAL,
            "task_name": "process_confidential_brief",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
            "recorder": "queue-audit",
        },
        {
            "ts": at("08:00:06.410"),
            "signal": "scheduled",
            "task_id": T1_CONFIDENTIAL,
            "task_name": "process_confidential_brief",
            "eta": at("08:05:00"),
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
        },
        {
            "ts": at("08:05:00.820"),
            "signal": "enqueued",
            "task_id": T1_CONFIDENTIAL,
            "task_name": "process_confidential_brief",
            "reason": "schedule_due",
            "process": "scheduler",
            "pid": 4077,
            "host": "app-node-1",
        },
        {
            "ts": at("08:05:01.210"),
            "event": "dequeued",
            "task_id": T1_CONFIDENTIAL,
            "task_name": "process_confidential_brief",
            "worker_id": WORKER_SHORT,
            "pid": 8123,
            "host": "worker-node-3",
            "recorder": "queue-audit",
        },
        # No executing/complete signal for T1 survives in batch-1.
        # --- T2 export: dequeue by the short worker, then manual requeue.
        {
            "ts": at("08:10:00.050"),
            "signal": "enqueued",
            "task_id": T2_REQUEUE,
            "task_name": "requeue_export",
            "kwargs": {"export_id": "EXP-771", "format": "csv"},
        },
        {
            "ts": at("08:12:00.110"),
            "event": "dequeued",
            "task_id": T2_REQUEUE,
            "task_name": "requeue_export",
            "worker_id": WORKER_SHORT,
            "pid": 8123,
            "host": "worker-node-3",
            "recorder": "queue-audit",
        },
        {
            "ts": at("08:12:20.000"),
            "event": "requeued",
            "task_id": T2_REQUEUE,
            "task_name": "requeue_export",
            "reason": "incident_recovery_manual",
            "by": "ops-runbook",
            "note": "short worker node lost; task re-queued from audit record",
            "recorder": "queue-audit",
        },
        # --- T3 notice: revocation registry request then revoked signal.
        {
            "ts": at("08:20:00.000"),
            "signal": "enqueued",
            "task_id": T3_REVOKE,
            "task_name": "publish_notice",
            "kwargs": {"notice_id": "N-31"},
        },
        {
            "ts": at("08:22:00.400"),
            "event": "dequeued",
            "task_id": T3_REVOKE,
            "task_name": "publish_notice",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
            "recorder": "queue-audit",
        },
        {
            "ts": at("08:22:00.480"),
            "signal": "revoked",
            "task_id": T3_REVOKE,
            "task_name": "publish_notice",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
            "note": "is_revoked check at execute()",
        },
        # --- T4 -> T5 explicit chain; T6 is a time-adjacent decoy.
        {
            "ts": at("08:30:00.000"),
            "signal": "enqueued",
            "task_id": T4_CHAIN_PARENT,
            "task_name": "collect_manifest",
            "kwargs": {"batch_id": "B-42"},
        },
        {
            "ts": at("08:30:00.200"),
            "event": "dequeued",
            "task_id": T4_CHAIN_PARENT,
            "task_name": "collect_manifest",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
            "recorder": "queue-audit",
        },
        {
            "ts": at("08:30:01.000"),
            "signal": "executing",
            "task_id": T4_CHAIN_PARENT,
            "task_name": "collect_manifest",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
        },
        {
            "ts": at("08:30:05.400"),
            "signal": "complete",
            "task_id": T4_CHAIN_PARENT,
            "task_name": "collect_manifest",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
        },
        {
            "ts": at("08:30:05.500"),
            "signal": "enqueued",
            "task_id": T5_CHAIN_CHILD,
            "task_name": "enrich_records",
            "parent_task_id": T4_CHAIN_PARENT,
            "chain_id": "CHAIN-B42",
            "correlation": {
                "parent_task_id": T4_CHAIN_PARENT,
                "root_task_id": T4_CHAIN_PARENT,
                "chain_id": "CHAIN-B42",
                "depth": 1,
            },
            "kwargs": {"manifest_batch": "B-42"},
        },
        {
            "ts": at("08:30:05.600"),
            "signal": "enqueued",
            "task_id": T6_PROXIMITY,
            "task_name": "unrelated_tmp_scan",
            "kwargs": {"job": "scan_tmp"},
        },
        {
            "ts": at("08:30:05.700"),
            "event": "dequeued",
            "task_id": T5_CHAIN_CHILD,
            "task_name": "enrich_records",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
            "recorder": "queue-audit",
        },
        {
            "ts": at("08:30:06.000"),
            "signal": "executing",
            "task_id": T5_CHAIN_CHILD,
            "task_name": "enrich_records",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
        },
        {
            "ts": at("08:30:09.200"),
            "signal": "complete",
            "task_id": T5_CHAIN_CHILD,
            "task_name": "enrich_records",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
        },
        {
            "ts": at("08:30:06.100"),
            "event": "dequeued",
            "task_id": T6_PROXIMITY,
            "task_name": "unrelated_tmp_scan",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
            "recorder": "queue-audit",
        },
        {
            "ts": at("08:30:06.500"),
            "signal": "executing",
            "task_id": T6_PROXIMITY,
            "task_name": "unrelated_tmp_scan",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
        },
        {
            "ts": at("08:30:08.000"),
            "signal": "complete",
            "task_id": T6_PROXIMITY,
            "task_name": "unrelated_tmp_scan",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
        },
        # --- T7 flaky sync: one failed attempt, delay-scheduled retry,
        #     second and final failure (retries=1).
        {
            "ts": at("09:00:00.000"),
            "signal": "enqueued",
            "task_id": T7_RETRY,
            "task_name": "flaky_sync",
            "retries": 1,
            "retry_delay": 30,
            "kwargs": {"sync_id": "S-9"},
        },
        {
            "ts": at("09:00:01.000"),
            "event": "dequeued",
            "task_id": T7_RETRY,
            "task_name": "flaky_sync",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
            "recorder": "queue-audit",
        },
        {
            "ts": at("09:00:01.200"),
            "signal": "executing",
            "task_id": T7_RETRY,
            "task_name": "flaky_sync",
            "attempt": 1,
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
        },
        {
            "ts": at("09:00:03.000"),
            "signal": "error",
            "task_id": T7_RETRY,
            "task_name": "flaky_sync",
            "attempt": 1,
            "error_type": "ValueError",
            "error_message": "transient upstream 503",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
        },
        {
            "ts": at("09:00:03.100"),
            "signal": "retrying",
            "task_id": T7_RETRY,
            "task_name": "flaky_sync",
            "attempt": 1,
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
        },
        {
            "ts": at("09:00:03.200"),
            "signal": "scheduled",
            "task_id": T7_RETRY,
            "task_name": "flaky_sync",
            "eta": at("09:00:33"),
            "retry_delay": 30,
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
        },
        {
            "ts": at("09:00:33.050"),
            "signal": "enqueued",
            "task_id": T7_RETRY,
            "task_name": "flaky_sync",
            "reason": "schedule_due",
            "process": "scheduler",
            "pid": 4077,
            "host": "app-node-1",
        },
        {
            "ts": at("09:00:33.200"),
            "event": "dequeued",
            "task_id": T7_RETRY,
            "task_name": "flaky_sync",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
            "recorder": "queue-audit",
        },
        {
            "ts": at("09:00:33.400"),
            "signal": "executing",
            "task_id": T7_RETRY,
            "task_name": "flaky_sync",
            "attempt": 2,
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
        },
        {
            "ts": at("09:00:35.000"),
            "signal": "error",
            "task_id": T7_RETRY,
            "task_name": "flaky_sync",
            "attempt": 2,
            "error_type": "RuntimeError",
            "error_message": "upstream gave up",
            "worker_id": WORKER_STANDARD,
            "pid": 7002,
            "host": "worker-node-2",
        },
    ]

    schedule_document = {
        "exported_at": at("09:40:00", day="2026-12-06"),
        "source": "huey-schedule-storage-export",
        "timezone": "Asia/Shanghai",
        "entries": [
            {
                "task_id": T1_CONFIDENTIAL,
                "task_name": "process_confidential_brief",
                "planned_at": at("08:05:00"),
                "added_at": at("08:00:06"),
                "note": "eta schedule; planned time only",
            },
            {
                "task_id": T7_RETRY,
                "task_name": "flaky_sync",
                "planned_at": at("09:00:33"),
                "added_at": at("09:00:03"),
                "retry_delay": 30,
            },
            {
                "task_id": T8_SCHEDULED_ONLY,
                "task_name": "nightly_backup",
                "planned_at": at("23:00:00"),
                "added_at": at("00:00:00"),
                "cron": "0 23 * * *",
            },
        ],
    }

    revocations = [
        {
            "ts": at("08:21:00.000"),
            "action": "revoke",
            "revoke_key": "r:" + T3_REVOKE,
            "task_id": T3_REVOKE,
            "task_name": "publish_notice",
            "revoke_once": True,
            "revoke_until": None,
            "requested_by": "ops@console",
            "source": "huey-revoke-registry-export",
        },
    ]

    results_a = {
        "exported_at": at("08:40:00", day="2026-12-04"),
        "source": "partial-result-store-export-A (redis replica)",
        "records": [
            {
                "key": T4_CHAIN_PARENT,
                "task_id": T4_CHAIN_PARENT,
                "result_digest": "sha256:t4manifest00000000000000000000000000000000000000000000000000",
                "outcome": "success",
                "value": {"manifest_batch": "B-42", "files": 128, "status": "ok"},
            },
            {
                "key": T5_CHAIN_CHILD,
                "task_id": T5_CHAIN_CHILD,
                "result_digest": "sha256:t5enrich000000000000000000000000000000000000000000000000000",
                "outcome": "success",
                "value": {"manifest_batch": "B-42", "enriched": 128, "status": "ok"},
            },
            {
                "key": T1_CONFIDENTIAL,
                "task_id": T1_CONFIDENTIAL,
                "result_digest": DIGEST_T1_CORROBORATED,
                "outcome": "success",
                "recovered_from": "redis-export-A",
                "value": {
                    "item_id": ITEM_CONFIDENTIAL,
                    "status": "processed",
                    "pages": 12,
                    "brief_sha256": "sha256:7c1f000000000000000000000000000000000000000000000000000000000000",
                },
            },
            {
                "key": T7_RETRY,
                "task_id": T7_RETRY,
                "result_digest": "sha256:e7error0000000000000000000000000000000000000000000000000000",
                "outcome": "error",
                "value": {
                    "__huey_error__": True,
                    "task_id": T7_RETRY,
                    "error_type": "RuntimeError",
                    "message": "upstream gave up",
                },
            },
        ],
    }

    results_b = {
        "exported_at": at("11:05:00", day="2026-12-04"),
        "source": "partial-result-store-export-B (recovered WAL segment)",
        "records": [
            {
                "key": T1_CONFIDENTIAL,
                "task_id": T1_CONFIDENTIAL,
                "result_digest": DIGEST_T1_ALTERNATIVE,
                "outcome": "success",
                "recovered_from": "wal-segment-B",
                "value": {
                    "item_id": ITEM_CONFIDENTIAL,
                    "status": "processed",
                    "pages": 9,
                    "brief_sha256": "sha256:olddead000000000000000000000000000000000000000000000000000",
                    "candidate_note": "older partial write captured from WAL",
                },
            },
        ],
    }

    return [
        SourceSpec(
            "manifest.json",
            "manifest",
            records=[
                _manifest(
                    "batch-1",
                    "事故后首批清出证据",
                    "Huey 信号记录、调度列表、撤消登记与两份部分结果库；短命 worker 日志缺失。",
                )
            ],
        ),
        SourceSpec(
            "signals/huey_signals_20261204.jsonl", "signal_log", records=signals
        ),
        SourceSpec(
            "schedule/schedule_list_20261204.json",
            "schedule_list",
            records=schedule_document["entries"],
            json_document=schedule_document,
        ),
        SourceSpec(
            "controls/revocations.jsonl", "revocation_registry", records=revocations
        ),
        SourceSpec(
            "results/result_store_partial_a.json",
            "result_store",
            records=results_a["records"],
            json_document=results_a,
        ),
        SourceSpec(
            "results/result_store_partial_b.json",
            "result_store",
            records=results_b["records"],
            json_document=results_b,
        ),
    ]


def _batch2_sources() -> list[SourceSpec]:
    other_log = [
        {
            "ts": at("10:15:00.100"),
            "event": "dequeued",
            "task_id": T9_SAME_NAME_OTHER,
            "task_name": "process_confidential_brief",
            "worker_id": WORKER_LONG,
            "pid": 9090,
            "host": "worker-node-7",
            "queue": "huey",
            "item_id": ITEM_OTHER,
        },
        {
            "ts": at("10:15:02.300"),
            "event": "executing",
            "task_id": T9_SAME_NAME_OTHER,
            "task_name": "process_confidential_brief",
            "worker_id": WORKER_LONG,
            "pid": 9090,
            "host": "worker-node-7",
            "item_id": ITEM_OTHER,
        },
        {
            "ts": at("10:15:09.800"),
            "event": "complete",
            "task_id": T9_SAME_NAME_OTHER,
            "task_name": "process_confidential_brief",
            "worker_id": WORKER_LONG,
            "pid": 9090,
            "host": "worker-node-7",
            "item_id": ITEM_OTHER,
            "result_digest": "sha256:9999999999999999999999999999999999999999999999999999999999999999",
        },
    ]
    return [
        SourceSpec(
            "manifest.json",
            "manifest",
            records=[
                _manifest(
                    "batch-2",
                    "第一次补证：无关 worker 日志",
                    "找到长期运行 worker-long-9c21 的日志，内含同名任务记录，但实例与保密件均不同。",
                )
            ],
        ),
        SourceSpec(
            "worker_logs/worker-long-9c21.jsonl", "worker_log", records=other_log
        ),
    ]


def _batch3_sources() -> list[SourceSpec]:
    short_log_text = "\n".join(
        [
            at("08:04:50.113")
            + " INFO huey.consumer Worker "
            + WORKER_SHORT
            + " (pid=8123) on worker-node-3 starting (concurrency=1)",
            at("08:05:01.214")
            + " INFO huey.consumer dequeued task_id="
            + T1_CONFIDENTIAL
            + " name=process_confidential_brief item_id="
            + ITEM_CONFIDENTIAL,
            at("08:05:01.220")
            + " INFO huey.consumer executing task_id="
            + T1_CONFIDENTIAL
            + " name=process_confidential_brief",
            at("08:06:38.902")
            + " INFO huey.consumer complete task_id="
            + T1_CONFIDENTIAL
            + " name=process_confidential_brief "
            "result_digest=" + DIGEST_T1_CORROBORATED + " item_id=" + ITEM_CONFIDENTIAL,
            at("08:06:39.001") + " INFO huey.consumer idle",
            "# recovered fragment ends at 08:06:40; the 08:12 window (T2) is not present",
            "",
        ]
    )
    return [
        SourceSpec(
            "manifest.json",
            "manifest",
            records=[
                _manifest(
                    "batch-3",
                    "第二次补证：短命 worker 日志片段",
                    "从 worker-node-3 临时盘恢复 worker-short-7f3a 的部分文本日志，覆盖 T1 窗口。",
                )
            ],
        ),
        SourceSpec(
            "worker_logs/worker-short-7f3a.partial.log",
            "worker_log",
            text=short_log_text,
        ),
    ]


def build_batch_specs() -> list[BatchSpec]:
    return [
        BatchSpec(
            "batch-1",
            "事故后首批清出证据",
            "2026-12-06T02:30:00+08:00",
            _batch1_sources(),
        ),
        BatchSpec(
            "batch-2",
            "第一次补证：无关 worker 同名记录",
            "2026-12-06T03:20:00+08:00",
            _batch2_sources(),
        ),
        BatchSpec(
            "batch-3",
            "第二次补证：短命 worker 日志片段",
            "2026-12-06T03:50:00+08:00",
            _batch3_sources(),
        ),
    ]


def materialize(root: Any) -> dict[str, Path]:
    """Write all batches into root/<batch_id>/ and return batch id -> dir."""
    root_path = Path(root)
    roots: dict[str, Path] = {}
    for batch in build_batch_specs():
        batch_dir = root_path / batch.batch_id
        batch_dir.mkdir(parents=True, exist_ok=True)
        roots[batch.batch_id] = batch_dir
        for source in batch.sources:
            target = batch_dir / source.filename
            target.parent.mkdir(parents=True, exist_ok=True)
            if source.text is not None:
                target.write_text(source.text, encoding="utf-8")
            elif source.json_document is not None:
                target.write_text(
                    json.dumps(source.json_document, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
            else:
                lines = [
                    json.dumps(record, ensure_ascii=False) for record in source.records
                ]
                target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return roots


def expected_key_ids() -> dict[str, str]:
    return {
        "confidential": T1_CONFIDENTIAL,
        "requeue": T2_REQUEUE,
        "revoke": T3_REVOKE,
        "parent": T4_CHAIN_PARENT,
        "child": T5_CHAIN_CHILD,
        "proximity": T6_PROXIMITY,
        "retry": T7_RETRY,
        "scheduled_only": T8_SCHEDULED_ONLY,
        "same_name_other": T9_SAME_NAME_OTHER,
        "item_confidential": ITEM_CONFIDENTIAL,
        "item_other": ITEM_OTHER,
        "worker_short": WORKER_SHORT,
        "worker_long": WORKER_LONG,
        "worker_standard": WORKER_STANDARD,
        "digest_corroborated": DIGEST_T1_CORROBORATED,
        "digest_alternative": DIGEST_T1_ALTERNATIVE,
    }
