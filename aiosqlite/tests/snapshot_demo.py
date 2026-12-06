"""Runnable observation harness for snapshot rotation boundaries.

Run from the repository root:

    .venv/bin/python -m aiosqlite.tests.snapshot_demo

The script drives the same boundary semantics covered by the
aiosqlite.tests.snapshot unittest module and prints a timestamped event
timeline plus a PASS/FAIL report for the four observations requested by the
rotation design:

1. Controllable pauses are injected before and after ATTACH; a cursor opened
   on the old replica keeps reading the complete old dataset across the
   attach / switch boundary.
2. A candidate that is attached but not yet published never appears in
   analyst read-only queries, and direct reference to its staged alias is
   denied by the authorizer.
3. Cancelling the switch before the publish barrier detaches the candidate
   and leaves the old version serving; a later official version attaches.
4. A candidate failing the independent field check reports its table names to
   the administrator only, and the next official version rotates in.  Same
   version labels are handled as distinct epochs/aliases.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import sys
import tempfile
import traceback
from pathlib import Path
from typing import Any

from aiosqlite.snapshot import (
    AdmissionError,
    EventLog,
    FaultInjection,
    FieldContract,
    SnapshotManager,
    SwitchCancelled,
    quote_ident,
)

CONTRACT = FieldContract.from_mapping({"orders": ("id", "note")})

PRE_ATTACH_PAUSE = 0.08
POST_ATTACH_PAUSE = 0.08
CANCEL_PAUSE = 0.4

KEY_EVENTS = {
    "manager_started",
    "admission_checked",
    "admission_rejected",
    "duplicate_version_label",
    "rotation_noop_same_content",
    "attach_begin",
    "attach_pre_pause_begin",
    "attach_pre_pause_end",
    "attach_sql_begin",
    "attach_sql_done",
    "attach_post_pause_begin",
    "attach_post_pause_end",
    "attach_cancelled_after_sql",
    "attach_aborted_before_sql",
    "publish_gate_wait",
    "publish_gate_released",
    "facade_switched",
    "switch_committed",
    "cancel_requested",
    "authorizer_denied",
    "rotation_failed",
    "alias_detached",
}


class CheckReport:
    def __init__(self) -> None:
        self.results: list[tuple[str, bool, str]] = []

    def check(self, name: str, ok: bool, detail: str = "") -> None:
        self.results.append((name, bool(ok), detail))
        flag = "PASS" if ok else "FAIL"
        print(f"  [{flag}] {name}" + (f" -- {detail}" if detail else ""), flush=True)

    def finish(self) -> int:
        passed = sum(1 for _name, ok, _detail in self.results if ok)
        total = len(self.results)
        print("", flush=True)
        print("=" * 72, flush=True)
        print(f"OBSERVATION REPORT: {passed}/{total} checks passed", flush=True)
        if passed == total:
            print("ALL SNAPSHOT BOUNDARY OBSERVATIONS PASSED", flush=True)
            return 0
        for name, _ok, detail in self.results:
            if not _ok:
                print(f"  FAILED: {name} {detail}", flush=True)
        return 1


def make_replica(path: Path, tag: str, rows: int) -> Path:
    path = Path(path)
    if path.exists():
        path.unlink()
    connection = sqlite3.connect(path)
    try:
        connection.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, note TEXT)")
        connection.executemany(
            "INSERT INTO orders (id, note) VALUES (?, ?)",
            [(index, f"{tag}-{index}") for index in range(1, rows + 1)],
        )
        connection.commit()
    finally:
        connection.close()
    return path


def make_bad_replica(path: Path) -> Path:
    path = Path(path)
    if path.exists():
        path.unlink()
    connection = sqlite3.connect(path)
    try:
        connection.execute("CREATE TABLE widgets (sku TEXT PRIMARY KEY, label TEXT)")
        connection.execute(
            "INSERT INTO widgets (sku, label) VALUES ('SKU-1', 'candidate-only')"
        )
        connection.commit()
    finally:
        connection.close()
    return path


def live_log() -> EventLog:
    log = EventLog()

    def on_event(event: Any) -> None:
        if event.kind not in KEY_EVENTS:
            return
        data = {
            key: value
            for key, value in event.data.items()
            if key not in ("tables", "sql", "content_id")
        }
        print(
            f"      {event.seq:03d} +{event.at:6.3f}s {event.kind:<28} {data}",
            flush=True,
        )

    log.on_event = on_event
    return log


async def note_for(manager: SnapshotManager, item_id: int = 1) -> str:
    async with manager.session() as analyst:
        cursor = await analyst.execute(
            "SELECT note FROM orders WHERE id = ?", (item_id,)
        )
        row = await cursor.fetchone()
    return row[0] if row is not None else "<missing>"


async def scenario_boundary(workdir: Path, report: CheckReport) -> None:
    print("", flush=True)
    print(
        "Scenario 1: attach pauses, pinned old cursor, candidate isolation", flush=True
    )
    v1 = make_replica(workdir / "s1-old.db", "demo-old", rows=300)
    v2 = make_replica(workdir / "s1-new.db", "demo-new", rows=300)
    log = live_log()
    fault = FaultInjection(
        pre_attach_delay=PRE_ATTACH_PAUSE,
        post_attach_delay=POST_ATTACH_PAUSE,
    )
    try:
        async with SnapshotManager(CONTRACT, fault=fault, log=log) as manager:
            await manager.rotate(v1, label="official-1")
            old_alias = manager.current.alias

            analyst = manager.session()
            old_cursor = await analyst.execute(
                "SELECT id, note FROM orders ORDER BY id"
            )
            first_chunk = await old_cursor.fetchmany(40)
            report.check(
                "old cursor first chunk reads old replica",
                [row[1] for row in first_chunk][0] == "demo-old-1"
                and len(first_chunk) == 40,
            )

            gate = asyncio.Event()
            rotation = asyncio.create_task(
                manager.rotate(v2, label="official-2", publish_gate=gate)
            )
            await log.wait_for("publish_gate_wait", timeout=10)
            candidate_alias = log.events("attach_sql_done")[-1].data["alias"]

            pre_begin = log.events("attach_pre_pause_begin")[-1].at
            pre_end = log.events("attach_pre_pause_end")[-1].at
            post_begin = log.events("attach_post_pause_begin")[-1].at
            post_end = log.events("attach_post_pause_end")[-1].at
            print(
                f"    injected pauses measured: pre-attach "
                f"{pre_end - pre_begin:.3f}s, post-attach "
                f"{post_end - post_begin:.3f}s",
                flush=True,
            )
            report.check(
                "attach 前后可控停顿均已生效",
                log.events("attach_pre_pause_begin")[-1].data["delay"]
                == PRE_ATTACH_PAUSE
                and log.events("attach_post_pause_begin")[-1].data["delay"]
                == POST_ATTACH_PAUSE,
                "pause events carry configured delays",
            )

            middle_chunk = await old_cursor.fetchmany(40)
            expected_middle = [f"demo-old-{i}" for i in range(41, 81)]
            report.check(
                "attach 后、切换前旧游标继续完成读取",
                [row[1] for row in middle_chunk] == expected_middle,
                f"rows {middle_chunk[0][0]}..{middle_chunk[-1][0]}",
            )

            boundary = await analyst.execute("SELECT note FROM orders WHERE id = 1")
            boundary_row = await boundary.fetchone()
            await boundary.close()
            report.check(
                "门控窗口内只读查询仍命中旧版本",
                boundary_row[0] == "demo-old-1",
                str(boundary_row[0]),
            )

            sneak_denied = False
            try:
                sneak = await analyst.execute(
                    f"SELECT note FROM {quote_ident(candidate_alias)}.orders "
                    "WHERE id = 1"
                )
                await sneak.fetchall()
            except sqlite3.Error:
                sneak_denied = True
            report.check(
                "分析员直接引用候选别名被作者器拒绝",
                sneak_denied
                and any(
                    block["reason"] == "unpublished-alias"
                    for block in manager.authorizer.blocks
                ),
            )

            pre_commit = await analyst.execute("SELECT note FROM orders ORDER BY id")
            pre_rows = await pre_commit.fetchall()
            await pre_commit.close()
            leaked = [row[0] for row in pre_rows if str(row[0]).startswith("demo-new-")]
            report.check(
                "候选正文未出现在切换前的只读查询中",
                len(pre_rows) == 300 and not leaked,
                f"{len(pre_rows)} rows, leaked={len(leaked)}",
            )

            gate.set()
            outcome = await rotation
            report.check(
                "发布屏障后新版本成为可见句柄",
                outcome.changed and manager.current.label == "official-2",
                manager.current.alias,
            )
            fresh = await analyst.execute("SELECT note FROM orders WHERE id = 1")
            fresh_row = await fresh.fetchone()
            await fresh.close()
            report.check("切换后新查询命中候选内容", fresh_row[0] == "demo-new-1")

            remaining = await old_cursor.fetchall()
            consumed = [row[1] for row in first_chunk]
            consumed.extend(row[1] for row in middle_chunk)
            consumed.extend(row[1] for row in remaining)
            report.check(
                "旧游标完整读完旧副本全部 300 行",
                consumed == [f"demo-old-{i}" for i in range(1, 301)],
                f"{len(consumed)} rows",
            )
            await old_cursor.close()

            attach_seq = log.events("attach_sql_done")[-1].seq
            commit_seq = log.events("switch_committed")[-1].seq
            old_chunk_seqs = [
                event.seq
                for event in log.events("cursor_fetch")
                if 1 in event.data.get("epochs", [])
            ]
            report.check(
                "事件时序证明旧游标读取跨越 attach→commit 边界",
                any(attach_seq < seq < commit_seq for seq in old_chunk_seqs),
            )

            detached = await manager.reap_retired()
            aliases = [name for _seq, name, _file in await manager.database_list()]
            report.check(
                "旧游标关闭后旧别名可回收 detach",
                old_alias in detached
                and old_alias not in aliases
                and manager.current.alias in aliases,
                f"detached={detached}",
            )
            await analyst.close()
    except Exception:  # noqa BLE001 - harness reports and continues
        report.check(
            "Scenario 1 completed without unexpected error",
            False,
            traceback.format_exc()[-1200:],
        )


async def scenario_cancel(workdir: Path, report: CheckReport) -> None:
    print("", flush=True)
    print(
        "Scenario 2: cancel during post-attach pause, then next official version",
        flush=True,
    )
    v1 = make_replica(workdir / "s2-old.db", "cancel-old", rows=60)
    candidate = make_replica(workdir / "s2-candidate.db", "cancel-cand", rows=60)
    v3 = make_replica(workdir / "s2-next.db", "next-ok", rows=60)
    log = live_log()
    fault = FaultInjection()
    try:
        async with SnapshotManager(CONTRACT, fault=fault, log=log) as manager:
            await manager.rotate(v1, label="official-1")
            fault.post_attach_delay = CANCEL_PAUSE

            rotation = asyncio.create_task(manager.rotate(candidate, label="cancel-me"))
            await log.wait_for("attach_post_pause_begin", timeout=10)
            candidate_alias = log.events("attach_sql_done")[-1].data["alias"]
            cancel_requested = manager.cancel_active()

            cancelled = False
            try:
                await rotation
            except SwitchCancelled:
                cancelled = True
            report.check(
                "取消请求在发布屏障前终止切换",
                cancelled and cancel_requested,
            )
            report.check(
                "worker 执行了候选别名清理",
                bool(log.events("attach_cancelled_after_sql")),
            )
            aliases = [name for _seq, name, _file in await manager.database_list()]
            report.check(
                "被取消的候选别名已从连接移除",
                candidate_alias not in aliases
                and candidate_alias not in manager.authorizer.staged_aliases,
            )
            report.check(
                "取消后分析员仍读旧正式版本",
                await note_for(manager) == "cancel-old-1",
            )

            fault.post_attach_delay = 0.0
            outcome = await manager.rotate(v3, label="official-3")
            report.check(
                "取消后下一个正式版本可以正常接入",
                outcome.changed
                and manager.current.label == "official-3"
                and await note_for(manager) == "next-ok-1",
            )
    except Exception:  # noqa BLE001
        report.check(
            "Scenario 2 completed without unexpected error",
            False,
            traceback.format_exc()[-1200:],
        )


async def scenario_admission_failure(workdir: Path, report: CheckReport) -> None:
    print("", flush=True)
    print(
        "Scenario 3: independent field check rejects candidate; next version joins",
        flush=True,
    )
    v1 = make_replica(workdir / "s3-old.db", "admit-old", rows=40)
    bad = make_bad_replica(workdir / "s3-bad.db")
    v4 = make_replica(workdir / "s3-good.db", "admit-good", rows=40)
    log = live_log()
    try:
        async with SnapshotManager(CONTRACT, log=log) as manager:
            await manager.rotate(v1, label="official-1")

            admin_report = await manager.inspect_candidate(bad, label="bad-rc")
            print("    administrator-facing schema report:", flush=True)
            print(
                json.dumps(admin_report.admin_view(), ensure_ascii=False, indent=4),
                flush=True,
            )
            report.check(
                "待查副本表名可报给管理员",
                admin_report.table_names == ("widgets",)
                and admin_report.fields.get("widgets") == ("sku", "label"),
            )
            report.check(
                "字段核查判定不通过（缺少 orders 表与字段）",
                not admin_report.ok and admin_report.missing_tables == ("orders",),
            )

            rejected = False
            reported_names: tuple[str, ...] = ()
            try:
                await manager.rotate(bad, label="bad-rc")
            except AdmissionError as exc:
                rejected = True
                reported_names = exc.report.table_names if exc.report else ()
            report.check(
                "准入失败抛出 AdmissionError 且仍只含表名信息",
                rejected and reported_names == ("widgets",),
            )
            aliases = [name for _seq, name, _file in await manager.database_list()]
            report.check(
                "准入失败不产生 attach 别名，旧版本继续服务",
                len([name for name in aliases if name.startswith("snap_e")]) == 1
                and await note_for(manager) == "admit-old-1",
            )

            outcome = await manager.rotate(v4, label="official-good")
            report.check(
                "失败后下一个正式版本成功接入并可读",
                outcome.changed and await note_for(manager) == "admit-good-1",
            )
    except Exception:  # noqa BLE001
        report.check(
            "Scenario 3 completed without unexpected error",
            False,
            traceback.format_exc()[-1200:],
        )


async def scenario_same_name(workdir: Path, report: CheckReport) -> None:
    print("", flush=True)
    print("Scenario 4: same version label, distinct physical versions", flush=True)
    base = make_replica(workdir / "s4-base.db", "same-base", rows=12)
    first = make_replica(workdir / "s4-rel7a.db", "same-a", rows=12)
    second = make_replica(workdir / "s4-rel7b.db", "same-b", rows=12)
    log = live_log()
    try:
        async with SnapshotManager(CONTRACT, log=log) as manager:
            await manager.rotate(base, label="base")
            outcome_a = await manager.rotate(first, label="release-7")
            outcome_b = await manager.rotate(second, label="release-7")
            report.check(
                "同名版本标签被接受但分配不同 epoch/别名/内容标识",
                outcome_a.version.label == outcome_b.version.label == "release-7"
                and outcome_a.version.epoch != outcome_b.version.epoch
                and outcome_a.version.alias != outcome_b.version.alias
                and outcome_a.version.content_id != outcome_b.version.content_id,
            )
            report.check(
                "重复版本名有审计事件",
                bool(log.events("duplicate_version_label")),
            )
            report.check(
                "同名切换后分析员看到后接入的副本正文",
                await note_for(manager) == "same-b-1",
            )
            noop = await manager.rotate(second, label="release-7")
            aliases = [name for _seq, name, _file in await manager.database_list()]
            report.check(
                "同一内容重复提交按幂等 no-op 处理，不新增别名",
                not noop.changed
                and noop.version.epoch == outcome_b.version.epoch
                and len([name for name in aliases if name.startswith("snap_e")]) == 3,
            )
    except Exception:  # noqa BLE001
        report.check(
            "Scenario 4 completed without unexpected error",
            False,
            traceback.format_exc()[-1200:],
        )


async def main() -> int:
    workdir = Path(tempfile.mkdtemp(prefix="aiosqlite-snapshot-demo-"))
    print("Snapshot rotation observation harness", flush=True)
    print(f"workdir: {workdir}", flush=True)
    print(
        "boundary: independent schema probe -> staged attach with pauses "
        "-> gate -> transactional TEMP-view publish -> pointer commit",
        flush=True,
    )
    report = CheckReport()
    await scenario_boundary(workdir, report)
    await scenario_cancel(workdir, report)
    await scenario_admission_failure(workdir, report)
    await scenario_same_name(workdir, report)
    return report.finish()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
