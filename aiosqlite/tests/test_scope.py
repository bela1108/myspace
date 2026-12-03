# Copyright Amethyst Reese
# Licensed under the MIT license

"""Tests for the optional check scope and cancellation cleanup contract.

The scenarios use an in-memory database and explicit synchronization points
to cancel an investigation while its cursor still has unconsumed rows, then
verify that the next investigation starts from a clean, complete
transaction of its own.
"""

import asyncio
import threading
import unittest

import aiosqlite
from aiosqlite.scope import current_scope


class CheckScopeTest(unittest.IsolatedAsyncioTestCase):
    async def seed(self, db: aiosqlite.Connection, rows: int = 200) -> None:
        await db.execute(
            "CREATE TABLE cases (id INTEGER PRIMARY KEY, seq INTEGER, note TEXT)"
        )
        await db.executemany(
            "INSERT INTO cases (seq, note) VALUES (?, ?)",
            [(index, f"row-{index}") for index in range(rows)],
        )
        await db.commit()
        await db.execute("CREATE TABLE audit (id INTEGER PRIMARY KEY, tag TEXT)")

    async def audit_tags(self, db: aiosqlite.Connection) -> list[str]:
        cursor = await db.execute("SELECT tag FROM audit ORDER BY id")
        return [row[0] for row in await cursor.fetchall()]

    async def test_cancel_mid_cursor_then_new_investigation_starts_clean(self):
        async with aiosqlite.connect(":memory:") as db:
            await self.seed(db)

            holder: dict[str, object] = {}
            first_row_consumed = asyncio.Event()
            park = asyncio.Event()

            async def investigation() -> None:
                async with db.check_scope(name="case-012") as scope:
                    holder["scope"] = scope
                    # The cancelled investigation owns an unfinished write txn.
                    await db.execute(
                        "INSERT INTO audit (tag) VALUES ('cancelled-write')"
                    )
                    # Direct execute usage is kept; the scope adopts the cursor.
                    cursor = await db.execute(
                        "SELECT id, seq, note FROM cases ORDER BY id"
                    )
                    row = await cursor.fetchone()
                    self.assertIsNotNone(row)
                    self.assertEqual(row[0], 1)
                    first_row_consumed.set()
                    # Synchronization point: cursor is open with unread rows.
                    await park.wait()

            task = asyncio.create_task(investigation())
            await asyncio.wait_for(first_row_consumed.wait(), timeout=5)
            await asyncio.sleep(0)
            self.assertFalse(task.done())

            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=10)

            scope = holder["scope"]
            assert isinstance(scope, aiosqlite.Scope)
            self.assertTrue(scope.closed)
            report = scope.report
            self.assertIsNotNone(report)
            assert report is not None
            self.assertEqual(report["scope"], "case-012")
            self.assertTrue(report["rolled_back"], report)
            self.assertGreaterEqual(report["cursors_tracked"], 2)
            # The worker-side barrier has completed before the task ended.
            self.assertFalse(db.in_transaction)
            self.assertEqual(db.active_scopes, ())
            # The shared cleanup program has no orphaned scope to reap.
            self.assertEqual(await db.check_scopes(), [])

            # A later investigation begins with its own complete transaction.
            async with db.check_scope(name="case-012-new") as fresh:
                self.assertFalse(fresh.in_transaction)
                await fresh.begin()
                await db.execute("INSERT INTO audit (tag) VALUES ('committed-write')")
                await fresh.commit()
                count_cursor = await db.execute("SELECT COUNT(*) FROM cases")
                count = (await count_cursor.fetchone())[0]

            self.assertEqual(count, 200)
            self.assertEqual(await self.audit_tags(db), ["committed-write"])

    async def test_worker_sync_point_cancel_during_partial_fetch(self):
        """Block the shared worker inside a later fetch via a SQL sync point."""
        async with aiosqlite.connect(":memory:") as db:
            await db.execute("CREATE TABLE cases (id INTEGER PRIMARY KEY, seq INTEGER)")
            await db.executemany(
                "INSERT INTO cases (seq) VALUES (?)",
                [(index,) for index in range(12)],
            )
            await db.commit()
            await db.execute("CREATE TABLE audit (id INTEGER PRIMARY KEY, tag TEXT)")

            calls = {"count": 0}
            blocked = threading.Event()
            gate = threading.Event()

            def gate_row() -> int:
                # execute() steps the first row (call 1); each fetchone steps
                # the next row, so the second fetchone blocks on call 3.
                calls["count"] += 1
                if calls["count"] >= 3:
                    blocked.set()
                    gate.wait(10)
                return calls["count"]

            await db.create_function("gate_row", 0, gate_row)

            holder: dict[str, object] = {}

            async def investigation() -> None:
                async with db.check_scope(name="gated-fetch") as scope:
                    holder["scope"] = scope
                    await db.execute(
                        "INSERT INTO audit (tag) VALUES ('gated-uncommitted')"
                    )
                    cursor = await db.execute(
                        "SELECT id, gate_row() FROM cases ORDER BY id"
                    )
                    await cursor.fetchone()
                    # This fetch drives the worker into the gated UDF call.
                    await cursor.fetchone()
                    await asyncio.Event().wait()

            task = asyncio.create_task(investigation())
            try:
                await asyncio.wait_for(asyncio.to_thread(blocked.wait, 5), timeout=10)
                self.assertGreaterEqual(calls["count"], 3)
                task.cancel()
                await asyncio.sleep(0.05)
                gate.set()
                with self.assertRaises(asyncio.CancelledError):
                    await asyncio.wait_for(task, timeout=10)
            finally:
                gate.set()

            scope = holder["scope"]
            assert isinstance(scope, aiosqlite.Scope)
            self.assertTrue(scope.closed)
            report = scope.report
            self.assertIsNotNone(report)
            assert report is not None
            self.assertTrue(report["rolled_back"], report)
            self.assertFalse(db.in_transaction)

            async with db.check_scope(name="after-gate") as following:
                self.assertFalse(following.in_transaction)
                await db.execute("INSERT INTO cases (seq) VALUES (777)")
                await db.commit()
            count_cursor = await db.execute("SELECT COUNT(*) FROM cases")
            self.assertEqual((await count_cursor.fetchone())[0], 13)
            self.assertEqual(await self.audit_tags(db), [])

    async def test_direct_execute_without_scope_keeps_legacy_behavior(self):
        async with aiosqlite.connect(":memory:") as db:
            cursor = await db.execute("SELECT 1, 2")
            self.assertEqual(await cursor.fetchall(), [(1, 2)])
            self.assertEqual(db.active_scopes, ())

            async with db.execute("SELECT 3") as context_cursor:
                self.assertEqual(await context_cursor.fetchone(), (3,))
            self.assertEqual(db.active_scopes, ())

    async def test_committed_transaction_survives_scope_exit(self):
        async with aiosqlite.connect(":memory:") as db:
            async with db.check_scope(name="committer") as scope:
                await scope.execute("CREATE TABLE t (id INTEGER)")
                await scope.execute("INSERT INTO t (id) VALUES (1)")
                await scope.commit()
                self.assertFalse(scope.in_transaction)

            self.assertTrue(scope.closed)
            assert scope.report is not None
            self.assertFalse(scope.report["rolled_back"])
            cursor = await db.execute("SELECT COUNT(*) FROM t")
            self.assertEqual((await cursor.fetchone())[0], 1)

    async def test_cleanup_program_check_scopes_reaps_live_scope(self):
        async with aiosqlite.connect(":memory:") as db:
            await db.execute("CREATE TABLE t (id INTEGER)")

            scope = db.check_scope(name="orphan-investigation")
            await scope.__aenter__()
            try:
                await db.execute("INSERT INTO t (id) VALUES (1)")
                self.assertTrue(db.in_transaction)

                reports = await db.check_scopes()
                self.assertEqual(len(reports), 1)
                self.assertTrue(reports[0]["rolled_back"])
                self.assertFalse(db.in_transaction)
            finally:
                await scope.__aexit__(None, None, None)

            self.assertEqual(db.active_scopes, ())
            # Finalization is idempotent for the cleanup program.
            self.assertEqual(await scope.close(), scope.report)

    async def test_public_aliases_and_context_reset(self):
        self.assertIs(aiosqlite.CheckScope, aiosqlite.Scope)

        async with aiosqlite.connect(":memory:") as db:
            async with aiosqlite.check_scope(db, name="module-factory") as module_scope:
                self.assertIsInstance(module_scope, aiosqlite.Scope)
                self.assertIs(current_scope(), module_scope)

            self.assertIsNone(current_scope())

            method_scope = db.scope(name="method-alias")
            async with method_scope:
                self.assertIs(current_scope(), method_scope)
                cursor = await db.execute("SELECT 1")
                self.assertIn(cursor, method_scope.cursors)
            self.assertTrue(method_scope.closed)
            self.assertIsNone(current_scope())

            async with db.check_scope(name="outer") as outer:
                async with db.check_scope(name="inner") as inner:
                    self.assertIs(current_scope(), inner)
                self.assertIs(current_scope(), outer)
            self.assertIsNone(current_scope())


if __name__ == "__main__":
    unittest.main()
