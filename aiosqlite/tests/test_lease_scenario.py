# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Scenario tests for the restricted-database lease.

The headline case uses two temporary databases (a public index and a
restricted review store), parks the aiosqlite worker on a gate after the
review read has been queued, cancels the lease-holding coroutine, and then
checks that the next caller can still query the public index while the late
review rows, the mount name, and the old cursors are all unreachable.
"""

import asyncio
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase

import aiosqlite
from aiosqlite.lease import (
    LeaseCleanupError,
    LeaseClosedError,
    LeaseError,
    LeasePool,
    RestrictedLease,
    WorkerGate,
)


class LeaseScenarioTest(IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        self.public_db = root / "public_index.db"
        self.review_db = root / "review.db"
        self._seed_databases()

    def _seed_databases(self) -> None:
        with sqlite3.connect(self.public_db) as public:
            public.execute(
                "CREATE TABLE public_index ("
                "id INTEGER PRIMARY KEY, label TEXT NOT NULL)"
            )
            public.executemany(
                "INSERT INTO public_index (id, label) VALUES (?, ?)",
                [
                    (1, "public-index-alpha"),
                    (2, "public-index-beta"),
                ],
            )

        with sqlite3.connect(self.review_db) as review:
            review.execute(
                "CREATE TABLE complaints ("
                "id INTEGER PRIMARY KEY, ticket TEXT NOT NULL, note TEXT NOT NULL)"
            )
            review.executemany(
                "INSERT INTO complaints (id, ticket, note) VALUES (?, ?, ?)",
                [
                    (1, "C-1001", "restricted review note alpha"),
                    (2, "C-1002", "restricted review note beta"),
                ],
            )

    async def test_cancelled_holder_late_read_does_not_leak(self) -> None:
        created: list[aiosqlite.Connection] = []

        def factory() -> aiosqlite.Connection:
            connection = aiosqlite.connect(self.public_db)
            created.append(connection)
            return connection

        gate = WorkerGate(timeout=10.0)
        stale_cursors: list[aiosqlite.Cursor] = []

        async def holder(pool: LeasePool) -> None:
            async with pool.lease(self.review_db, mount="review") as lease:
                cursor = await lease.execute(
                    "SELECT id, ticket, note FROM review.complaints " "ORDER BY id"
                )
                stale_cursors.append(cursor)
                # Park the worker after the review execute job and before the
                # fetch job that returns the late review rows.
                lease.connection._tx.put_nowait((None, gate.job))
                await cursor.fetchall()

        async with LeasePool(factory=factory, mount="review") as pool:
            holder_task = asyncio.ensure_future(holder(pool))

            self.assertTrue(
                await gate.wait_entered(10.0),
                "worker never reached the lease worker gate",
            )
            self.assertEqual(len(stale_cursors), 1)

            holder_task.cancel()
            gate.open()

            with self.assertRaises(asyncio.CancelledError):
                await holder_task

            self.assertTrue(
                await gate.wait_finished(10.0),
                "gated worker job did not drain",
            )

            # The next caller reuses the same connection for public work.
            async with pool.connection() as public_db:
                self.assertIs(public_db, created[0])

                rows = await public_db.execute_fetchall(
                    "SELECT id, label FROM public_index ORDER BY id"
                )
                self.assertEqual(
                    [tuple(row) for row in rows],
                    [(1, "public-index-alpha"), (2, "public-index-beta")],
                )

                database_list = await public_db.execute_fetchall("PRAGMA database_list")
                mount_names = [row[1] for row in database_list]
                self.assertIn("main", mount_names)
                self.assertNotIn("review", mount_names)

                with self.assertRaises(sqlite3.OperationalError):
                    await public_db.execute("SELECT id FROM review.complaints")

            self.assertEqual(pool.available_count, 1)

        # The abandoned lease cursor is invalidated and cannot fetch the
        # late-arriving review result any more.
        with self.assertRaises(LeaseClosedError):
            await stale_cursors[0].fetchall()
        await stale_cursors[0].close()  # idempotent after invalidation

    async def test_normal_lease_detaches_and_invalidates_cursors(self) -> None:
        async with LeasePool(factory=lambda: aiosqlite.connect(self.public_db)) as pool:
            held_cursor: aiosqlite.Cursor
            async with pool.lease(self.review_db, mount="review") as lease:
                self.assertEqual(lease.mount, "review")
                self.assertEqual(lease.mount_name, "review")
                self.assertTrue(lease.active)

                rows = await lease.fetchall(
                    "SELECT ticket, note FROM review.complaints ORDER BY id"
                )
                self.assertEqual(rows[0][0], "C-1001")
                self.assertIn("alpha", rows[0][1])

                held_cursor = await lease.execute(
                    "SELECT COUNT(*) FROM review.complaints"
                )
                count_row = await held_cursor.fetchone()
                assert count_row is not None
                self.assertEqual(count_row[0], 2)

                database_list = await lease.database_list()
                self.assertIn("review", [row[1] for row in database_list])

            self.assertFalse(lease.active)
            self.assertIsNone(lease.cleanup_error)

            with self.assertRaises(LeaseClosedError):
                await held_cursor.fetchone()

            async with pool.connection() as public_db:
                mount_names = [
                    row[1]
                    for row in await public_db.execute_fetchall("PRAGMA database_list")
                ]
                self.assertNotIn("review", mount_names)
                rows = await public_db.execute_fetchall(
                    "SELECT label FROM public_index WHERE id = 1"
                )
                self.assertEqual(rows[0][0], "public-index-alpha")

    async def test_failed_cleanup_quarantines_connection(self) -> None:
        class FailingTeardownLease(RestrictedLease):
            def _teardown_job(self):  # type: ignore[override]
                return {
                    "cursor_errors": [],
                    "detach_error": "injected cleanup failure",
                    "mount_present": True,
                }

        created: list[aiosqlite.Connection] = []

        def factory() -> aiosqlite.Connection:
            connection = aiosqlite.connect(self.public_db)
            created.append(connection)
            return connection

        async with LeasePool(factory=factory, lease_cls=FailingTeardownLease) as pool:
            with self.assertRaises(LeaseCleanupError):
                async with pool.lease(self.review_db) as lease:
                    await lease.execute("SELECT 1")

            self.assertEqual(pool.available_count, 0)
            self.assertIsNone(created[0]._connection)

            # The next caller gets a fresh connection, never the poisoned one.
            async with pool.connection() as public_db:
                self.assertIs(public_db, created[1])
                rows = await public_db.execute_fetchall(
                    "SELECT id FROM public_index ORDER BY id"
                )
                self.assertEqual(len(rows), 2)
                mount_names = [
                    row[1]
                    for row in await public_db.execute_fetchall("PRAGMA database_list")
                ]
                self.assertNotIn("review", mount_names)

        self.assertEqual(len(created), 2)

    async def test_standalone_connection_lease_context(self) -> None:
        db = await aiosqlite.connect(self.public_db)
        try:
            async with db.lease(self.review_db, mount="review") as lease:
                rows = await lease.fetchall(
                    "SELECT note FROM review.complaints ORDER BY id"
                )
                self.assertIn("beta", rows[1][0])

            mount_names = [
                row[1] for row in await db.execute_fetchall("PRAGMA database_list")
            ]
            self.assertNotIn("review", mount_names)

            count_rows = list(
                await db.execute_fetchall("SELECT COUNT(*) FROM public_index")
            )
            self.assertEqual(count_rows[0][0], 2)
        finally:
            await db.close()

    async def test_invalid_mount_name_rejected(self) -> None:
        db = await aiosqlite.connect(self.public_db)
        try:
            with self.assertRaises(LeaseError):
                RestrictedLease(db, self.review_db, mount="bad mount!")
        finally:
            await db.close()

    async def test_execute_context_manager_and_path_pool(self) -> None:
        async with LeasePool(database=self.public_db) as pool:
            async with pool.lease(self.review_db, mount_name="review") as lease:
                async with lease.execute(
                    "SELECT note FROM review.complaints ORDER BY id"
                ) as cursor:
                    first = await cursor.fetchone()
                    assert first is not None
                    self.assertEqual(first[0], "restricted review note alpha")

                # The cursor context only closed that cursor; the lease lives on.
                count_cursor = await lease.execute(
                    "SELECT COUNT(*) FROM review.complaints"
                )
                count_row = await count_cursor.fetchone()
                assert count_row is not None
                self.assertEqual(count_row[0], 2)

            async with pool.connection() as public_db:
                rows = await public_db.execute_fetchall(
                    "SELECT label FROM public_index ORDER BY id"
                )
                self.assertEqual(len(rows), 2)
                mount_names = [
                    row[1]
                    for row in await public_db.execute_fetchall("PRAGMA database_list")
                ]
                self.assertNotIn("review", mount_names)

    async def test_lease_module_aliases_are_same_class(self) -> None:
        from aiosqlite.lease import (
            ConnectionPool,
            DatabaseLease,
            Lease,
            LeaseManager,
            Pool,
            RestrictedDatabaseLease,
            RestrictedLeasePool,
        )

        self.assertIs(Lease, RestrictedLease)
        self.assertIs(DatabaseLease, RestrictedLease)
        self.assertIs(RestrictedDatabaseLease, RestrictedLease)
        self.assertIs(ConnectionPool, LeasePool)
        self.assertIs(LeaseManager, LeasePool)
        self.assertIs(Pool, LeasePool)
        self.assertIs(RestrictedLeasePool, LeasePool)
        self.assertIs(aiosqlite.LeasePool, LeasePool)
        self.assertIs(aiosqlite.RestrictedLease, RestrictedLease)
