"""Tests for snapshot admission, visible-handle switching and fault injection."""

import asyncio
import sqlite3
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from aiosqlite.snapshot import (
    AdmissionError,
    EventLog,
    FaultInjection,
    FieldContract,
    RotationError,
    SnapshotManager,
    SwitchCancelled,
    probe_candidate,
    quote_ident,
)

CONTRACT = FieldContract.from_mapping({"orders": ("id", "note")})


def make_replica(
    path: Path,
    tag: str,
    rows: int = 200,
    table: str = "orders",
    columns: str = "id INTEGER PRIMARY KEY, note TEXT",
    insert_columns: str = "id, note",
) -> Path:
    path = Path(path)
    if path.exists():
        path.unlink()
    connection = sqlite3.connect(path)
    try:
        connection.execute(f"CREATE TABLE {table} ({columns})")
        placeholders = ", ".join("?" for _ in insert_columns.split(","))
        if insert_columns == "id, note":
            payload = [(index, f"{tag}-{index}") for index in range(1, rows + 1)]
        else:
            payload = [("SKU-1", f"{tag}-label")]
        connection.executemany(
            f"INSERT INTO {table} ({insert_columns}) VALUES ({placeholders})",
            payload,
        )
        connection.commit()
    finally:
        connection.close()
    return path


class SnapshotRotationTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tempdir = TemporaryDirectory()
        self.addCleanup(self._tempdir.cleanup)
        self.dir = Path(self._tempdir.name)
        self.v1 = make_replica(self.dir / "v1.db", "old", rows=200)
        self.v2 = make_replica(self.dir / "v2.db", "new", rows=200)
        self.v4 = make_replica(self.dir / "v4.db", "official4", rows=50)
        self.bad = make_replica(
            self.dir / "bad.db",
            "bad",
            table="widgets",
            columns="sku TEXT PRIMARY KEY, label TEXT",
            insert_columns="sku, label",
        )
        self.rel7a = make_replica(self.dir / "rel7a.db", "dup-a", rows=10)
        self.rel7b = make_replica(self.dir / "rel7b.db", "dup-b", rows=10)

    async def analyst_note(self, manager: SnapshotManager, item_id: int = 1) -> str:
        async with manager.session() as analyst:
            cursor = await analyst.execute(
                "SELECT note FROM orders WHERE id = ?", (item_id,)
            )
            row = await cursor.fetchone()
        return row[0]

    def snap_aliases(self, rows: list[tuple]) -> list[str]:
        return [name for _seq, name, _file in rows if name.startswith("snap_e")]

    async def test_probe_reports_table_names_and_fields_but_never_rows(self) -> None:
        report = probe_candidate(self.v1, CONTRACT, label="v1")
        self.assertTrue(report.ok)
        self.assertEqual(report.table_names, ("orders",))
        self.assertEqual(report.fields["orders"], ("id", "note"))
        admin = report.admin_view()
        self.assertEqual(admin["tables"], ["orders"])
        self.assertEqual(admin["fields"], {"orders": ["id", "note"]})

        bad = probe_candidate(self.bad, CONTRACT, label="bad")
        self.assertFalse(bad.ok)
        self.assertEqual(bad.table_names, ("widgets",))
        self.assertEqual(bad.missing_tables, ("orders",))
        self.assertTrue(any("missing table 'orders'" in p for p in bad.problems()))

    async def test_first_rotation_serves_contract_tables(self) -> None:
        async with SnapshotManager(CONTRACT) as manager:
            outcome = await manager.rotate(self.v1, label="v1")
            self.assertTrue(outcome.changed)
            self.assertEqual(manager.current.epoch, 1)
            self.assertEqual(await self.analyst_note(manager), "old-1")
            self.assertIn(
                manager.current.alias, self.snap_aliases(await manager.database_list())
            )

    async def test_old_cursor_completes_across_switch_and_candidate_stays_hidden(
        self,
    ) -> None:
        gate = asyncio.Event()
        log = EventLog()
        fault = FaultInjection(pre_attach_delay=0.03, post_attach_delay=0.03)
        async with SnapshotManager(CONTRACT, fault=fault, log=log) as manager:
            await manager.rotate(self.v1, label="v1")
            old_alias = manager.current.alias

            analyst = manager.session()
            old_cursor = await analyst.execute(
                "SELECT id, note FROM orders ORDER BY id"
            )
            first = await old_cursor.fetchmany(25)
            self.assertEqual([row[1] for row in first][0], "old-1")
            self.assertEqual(len(first), 25)

            rotation = asyncio.create_task(
                manager.rotate(self.v2, label="v2", publish_gate=gate)
            )
            await log.wait_for("publish_gate_wait", timeout=5)
            candidate_alias = log.events("attach_sql_done")[-1].data["alias"]
            self.assertNotEqual(candidate_alias, old_alias)

            # The worker is free at the gated boundary: the old cursor keeps
            # reading the old replica while the candidate is attached but unpublished.
            middle = await old_cursor.fetchmany(25)
            self.assertEqual(
                [row[1] for row in middle],
                [f"old-{index}" for index in range(26, 51)],
            )

            boundary_probe = await analyst.execute(
                "SELECT note FROM orders WHERE id = 1"
            )
            self.assertEqual((await boundary_probe.fetchone())[0], "old-1")
            await boundary_probe.close()

            # Naming the staged alias directly is blocked by the authorizer.
            with self.assertRaises(sqlite3.Error):
                sneak = await analyst.execute(
                    f"SELECT note FROM {quote_ident(candidate_alias)}.orders "
                    "WHERE id = 1"
                )
                await sneak.fetchall()
            self.assertTrue(
                any(
                    block["reason"] == "unpublished-alias"
                    for block in manager.authorizer.blocks
                )
            )

            pre_commit = await analyst.execute("SELECT note FROM orders ORDER BY id")
            pre_commit_rows = await pre_commit.fetchall()
            self.assertEqual(len(pre_commit_rows), 200)
            self.assertTrue(
                all(not row[0].startswith("new-") for row in pre_commit_rows)
            )
            await pre_commit.close()

            gate.set()
            outcome = await rotation
            self.assertTrue(outcome.changed)
            self.assertEqual(manager.current.label, "v2")

            fresh = await analyst.execute("SELECT note FROM orders WHERE id = 1")
            self.assertEqual((await fresh.fetchone())[0], "new-1")
            await fresh.close()

            remaining = await old_cursor.fetchall()
            all_old_notes = [f"old-{index}" for index in range(1, 201)]
            consumed = [row[1] for row in first] + [row[1] for row in middle]
            consumed.extend(row[1] for row in remaining)
            self.assertEqual(consumed, all_old_notes)
            await old_cursor.close()

            attach_seq = log.events("attach_sql_done")[-1].seq
            commit_seq = log.events("switch_committed")[-1].seq
            old_chunk_seqs = [
                event.seq
                for event in log.events("cursor_fetch")
                if 1 in event.data.get("epochs", [])
            ]
            self.assertTrue(
                any(attach_seq < seq < commit_seq for seq in old_chunk_seqs),
                "expected an old-epoch cursor chunk between attach and commit",
            )

            detached = await manager.reap_retired()
            self.assertIn(old_alias, detached)
            aliases = self.snap_aliases(await manager.database_list())
            self.assertNotIn(old_alias, aliases)
            self.assertIn(manager.current.alias, aliases)
            await analyst.close()

    async def test_cancel_during_pre_attach_pause_keeps_old_and_retries(self) -> None:
        fault = FaultInjection()
        async with SnapshotManager(CONTRACT, fault=fault) as manager:
            await manager.rotate(self.v1, label="v1")
            fault.pre_attach_delay = 0.5
            rotation = asyncio.create_task(manager.rotate(self.v2, label="v2"))
            await manager.log.wait_for("attach_pre_pause_begin", timeout=5)
            self.assertTrue(manager.cancel_active())
            with self.assertRaises(SwitchCancelled):
                await rotation

            self.assertEqual(manager.current.epoch, 1)
            self.assertEqual(len(self.snap_aliases(await manager.database_list())), 1)
            self.assertEqual(await self.analyst_note(manager), "old-1")

            fault.pre_attach_delay = 0.0
            outcome = await manager.rotate(self.v2, label="v2")
            self.assertTrue(outcome.changed)
            self.assertEqual(await self.analyst_note(manager), "new-1")

    async def test_cancel_after_attach_detaches_candidate(self) -> None:
        fault = FaultInjection()
        async with SnapshotManager(CONTRACT, fault=fault) as manager:
            await manager.rotate(self.v1, label="v1")
            fault.post_attach_delay = 0.5
            rotation = asyncio.create_task(manager.rotate(self.v2, label="v2"))
            await manager.log.wait_for("attach_post_pause_begin", timeout=5)
            candidate_alias = manager.log.events("attach_sql_done")[-1].data["alias"]
            self.assertTrue(manager.cancel_active())
            with self.assertRaises(SwitchCancelled):
                await rotation
            self.assertTrue(
                manager.log.events("attach_cancelled_after_sql"),
                "expected attach-cancel cleanup event",
            )

            aliases = self.snap_aliases(await manager.database_list())
            self.assertNotIn(candidate_alias, aliases)
            self.assertNotIn(candidate_alias, manager.authorizer.staged_aliases)
            self.assertEqual(manager.current.label, "v1")
            self.assertEqual(await self.analyst_note(manager), "old-1")

            fault.post_attach_delay = 0.0
            outcome = await manager.rotate(self.v4, label="v4")
            self.assertTrue(outcome.changed)
            self.assertEqual(await self.analyst_note(manager), "official4-1")

    async def test_admission_failure_reports_table_names_and_next_version_connects(
        self,
    ) -> None:
        async with SnapshotManager(CONTRACT) as manager:
            await manager.rotate(self.v1, label="v1")
            with self.assertRaises(AdmissionError) as context:
                await manager.rotate(self.bad, label="bad")
            report = context.exception.report
            self.assertIsNotNone(report)
            self.assertEqual(report.table_names, ("widgets",))
            self.assertFalse(report.ok)

            self.assertEqual(manager.current.label, "v1")
            self.assertEqual(len(self.snap_aliases(await manager.database_list())), 1)
            outcome = await manager.rotate(self.v4, label="v4-official")
            self.assertTrue(outcome.changed)
            self.assertEqual(await self.analyst_note(manager), "official4-1")

    async def test_duplicate_version_labels_get_distinct_handles(self) -> None:
        async with SnapshotManager(CONTRACT) as manager:
            await manager.rotate(self.v1, label="base")
            first = await manager.rotate(self.rel7a, label="7.0")
            second = await manager.rotate(self.rel7b, label="7.0")

            self.assertEqual(first.version.label, "7.0")
            self.assertEqual(second.version.label, "7.0")
            self.assertNotEqual(first.version.alias, second.version.alias)
            self.assertNotEqual(first.version.content_id, second.version.content_id)
            self.assertTrue(manager.log.events("duplicate_version_label"))
            self.assertEqual(await self.analyst_note(manager), "dup-b-1")

            same_content = await manager.rotate(self.rel7b, label="7.0")
            self.assertFalse(same_content.changed)
            self.assertEqual(same_content.version.epoch, second.version.epoch)
            self.assertEqual(len(self.snap_aliases(await manager.database_list())), 3)

    async def test_injected_attach_failure_recovers_with_next_rotation(self) -> None:
        fault = FaultInjection()
        async with SnapshotManager(CONTRACT, fault=fault) as manager:
            await manager.rotate(self.v1, label="v1")
            fault.fail_attach = True
            with self.assertRaises(RotationError):
                await manager.rotate(self.v2, label="v2")
            self.assertEqual(manager.current.epoch, 1)

            fault.fail_attach = False
            outcome = await manager.rotate(self.v2, label="v2")
            self.assertTrue(outcome.changed)
            self.assertEqual(await self.analyst_note(manager), "new-1")

    async def test_injected_publish_failure_rolls_back_facade_and_recovers(
        self,
    ) -> None:
        fault = FaultInjection()
        async with SnapshotManager(CONTRACT, fault=fault) as manager:
            await manager.rotate(self.v1, label="v1")
            fault.fail_publish_mid = True
            with self.assertRaises(RotationError):
                await manager.rotate(self.v2, label="v2")

            self.assertEqual(await self.analyst_note(manager), "old-1")
            self.assertEqual(len(self.snap_aliases(await manager.database_list())), 1)

            fault.fail_publish_mid = False
            outcome = await manager.rotate(self.v2, label="v2")
            self.assertTrue(outcome.changed)
            self.assertEqual(await self.analyst_note(manager), "new-1")

    async def test_authorizer_blocks_writes_and_replica_file_stays_untouched(
        self,
    ) -> None:
        async with SnapshotManager(CONTRACT) as manager:
            await manager.rotate(self.v1, label="v1")
            async with manager.session() as analyst:
                with self.assertRaises(sqlite3.Error):
                    await analyst.execute(
                        "INSERT INTO orders(id, note) VALUES (999, 'hack')"
                    )
            self.assertTrue(
                any(
                    block["reason"] == "write-operation"
                    for block in manager.authorizer.blocks
                )
            )

        connection = sqlite3.connect(self.v1)
        try:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM orders").fetchone()[0], 200
            )
        finally:
            connection.close()

    async def test_attach_task_is_queued_after_prior_worker_tasks(self) -> None:
        log = EventLog()
        async with SnapshotManager(CONTRACT, log=log) as manager:
            await manager.rotate(self.v1, label="v1")

            def marker() -> str:
                log.record("fifo_marker_start")
                time.sleep(0.15)
                log.record("fifo_marker_done")
                return "ok"

            marker_task = asyncio.ensure_future(manager.bus._execute(marker))
            await log.wait_for("fifo_marker_start", timeout=5)
            rotation = asyncio.create_task(manager.rotate(self.v2, label="v2"))
            await marker_task
            await rotation

            marker_done_seq = log.events("fifo_marker_done")[0].seq
            attach_begin_seq = log.events("attach_begin")[-1].seq
            self.assertLess(marker_done_seq, attach_begin_seq)

    async def test_concurrent_rotations_are_serialized_by_manager_lock(self) -> None:
        async with SnapshotManager(CONTRACT) as manager:
            await manager.rotate(self.v1, label="v1")
            first = asyncio.create_task(manager.rotate(self.v2, label="v2"))
            second = asyncio.create_task(manager.rotate(self.v4, label="v4"))
            first_outcome, second_outcome = await asyncio.gather(first, second)
            self.assertTrue(first_outcome.changed)
            self.assertTrue(second_outcome.changed)
            self.assertNotEqual(
                first_outcome.version.alias, second_outcome.version.alias
            )
            self.assertEqual(await self.analyst_note(manager), "official4-1")
            self.assertEqual(len(self.snap_aliases(await manager.database_list())), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
