# Copyright Amethyst Reese
# Licensed under the MIT license

import asyncio
import sqlite3
from unittest import IsolatedAsyncioTestCase

import aiosqlite


WRITE_ACTIONS = {
    sqlite3.SQLITE_INSERT,
    sqlite3.SQLITE_UPDATE,
    sqlite3.SQLITE_DELETE,
}


class AuthorizerTest(IsolatedAsyncioTestCase):
    async def test_scope_restores_after_denial(self):
        def reviewer(action, arg1, arg2, db_name, trigger_name):
            if action in WRITE_ACTIONS:
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        async with aiosqlite.connect(":memory:") as db:
            await db.execute("create table t (value text)")

            with self.assertRaises(sqlite3.DatabaseError):
                async with db.authorize(reviewer, name="reviewer"):
                    await db.execute("insert into t values ('denied')")

            cursor = await db.execute("insert into t values ('allowed')")
            self.assertIsNone(cursor.authorizer_name)

    async def test_nested_same_permission_is_reusable(self):
        def allow_all(action, arg1, arg2, db_name, trigger_name):
            return sqlite3.SQLITE_OK

        async with aiosqlite.connect(":memory:") as db:
            async with db.authorize(allow_all, name="reviewer"):
                self.assertEqual(db.authorizer_name, "reviewer")
                async with db.authorize(allow_all, name="nested-review"):
                    self.assertEqual(db.authorizer_name, "nested-review")
                    cursor = await db.execute("select 1")
                    self.assertEqual(cursor.authorizer_name, "nested-review")

                cursor = await db.execute("select 1")
                self.assertEqual(cursor.authorizer_name, "reviewer")

            cursor = await db.execute("select 1")
            self.assertIsNone(cursor.authorizer_name)

    async def test_nested_bound_method_is_reusable(self):
        class Reviewer:
            def allow(self, action, arg1, arg2, db_name, trigger_name):
                return sqlite3.SQLITE_OK

        reviewer = Reviewer()
        async with aiosqlite.connect(":memory:") as db:
            async with db.authorize(reviewer.allow, name="reviewer"):
                async with db.authorize(reviewer.allow, name="nested-review"):
                    cursor = await db.execute("select 1")
                    self.assertEqual(cursor.authorizer_name, "nested-review")

    async def test_overlapping_different_permissions_conflict_immediately(self):
        def reviewer(action, arg1, arg2, db_name, trigger_name):
            return sqlite3.SQLITE_OK

        def writer(action, arg1, arg2, db_name, trigger_name):
            return sqlite3.SQLITE_OK

        async with aiosqlite.connect(":memory:") as db:
            async with db.authorize(reviewer, name="reviewer"):
                with self.assertRaisesRegex(
                    aiosqlite.AuthorizerConflictError,
                    "'reviewer' is already active",
                ):
                    async with db.authorize(writer, name="writer"):
                        self.fail("conflicting scope should not be entered")

                cursor = await db.execute("select 1")
                self.assertEqual(cursor.authorizer_name, "reviewer")

    async def test_different_permissions_conflict_across_tasks(self):
        def reviewer(action, arg1, arg2, db_name, trigger_name):
            return sqlite3.SQLITE_OK

        def writer(action, arg1, arg2, db_name, trigger_name):
            return sqlite3.SQLITE_OK

        entered = asyncio.Event()
        release = asyncio.Event()

        async def hold_reviewer_scope():
            async with db.authorize(reviewer, name="reviewer"):
                entered.set()
                await release.wait()

        async with aiosqlite.connect(":memory:") as db:
            task = asyncio.create_task(hold_reviewer_scope())
            await entered.wait()
            try:
                with self.assertRaises(aiosqlite.AuthorizerConflictError):
                    async with db.authorize(writer, name="writer"):
                        self.fail("conflicting scope should not be entered")
            finally:
                release.set()
                await task

    async def test_cursor_batches_interleave_with_normal_write(self):
        review_seen = []
        business_seen = []

        def reviewer(action, arg1, arg2, db_name, trigger_name):
            identity = aiosqlite.get_current_authorizer()
            review_seen.append(identity.name if identity else None)
            if action in WRITE_ACTIONS:
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        def business(action, arg1, arg2, db_name, trigger_name):
            identity = aiosqlite.get_current_authorizer()
            business_seen.append(identity.name if identity else None)
            return sqlite3.SQLITE_OK

        async with aiosqlite.connect(":memory:", iter_chunk_size=2) as db:
            await db.execute("create table t (id integer primary key, value text)")
            await db.executemany(
                "insert into t (value) values (?)",
                [(f"row-{index}",) for index in range(6)],
            )
            await db.commit()
            await db.set_authorizer(business, name="business")

            async def write():
                cursor = await db.execute("insert into t (value) values ('writer')")
                await db.commit()
                return cursor

            async with db.authorize(reviewer, name="reviewer"):
                async with db.execute("select * from t order by id") as cursor:
                    rows = []
                    write_cursor = None
                    async for row in cursor:
                        rows.append(row)
                        if len(rows) == 1:
                            # No polling or sleep: the writer is queued while the
                            # reviewer is suspended between cursor fetch batches.
                            write_cursor = await asyncio.create_task(write())

                    self.assertEqual(cursor.authorizer_name, "reviewer")

            self.assertEqual(write_cursor.authorizer_name, "business")
            self.assertTrue(rows)
            self.assertEqual(set(review_seen), {"reviewer"})
            self.assertEqual(set(business_seen), {"business"})

    async def test_cursor_closed_midway_does_not_leak_authorizer(self):
        def reviewer(action, arg1, arg2, db_name, trigger_name):
            if action in WRITE_ACTIONS:
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        async with aiosqlite.connect(":memory:", iter_chunk_size=2) as db:
            await db.execute("create table t (id integer primary key, value text)")
            await db.executemany(
                "insert into t (value) values (?)",
                [(f"row-{index}",) for index in range(4)],
            )
            await db.commit()

            async with db.authorize(reviewer, name="reviewer"):
                cursor = await db.execute("select * from t")
                await cursor.fetchone()
                await cursor.close()

            cursor = await db.execute("insert into t (value) values ('allowed')")
            self.assertIsNone(cursor.authorizer_name)

    async def test_connection_closed_inside_scope(self):
        def reviewer(action, arg1, arg2, db_name, trigger_name):
            return sqlite3.SQLITE_OK

        db = await aiosqlite.connect(":memory:")
        async with db.authorize(reviewer, name="reviewer"):
            await db.execute("select 1")
            await db.close()

        self.assertIsNone(db._connection)

    async def test_body_exception_exits_scope(self):
        def reviewer(action, arg1, arg2, db_name, trigger_name):
            return sqlite3.SQLITE_OK

        async with aiosqlite.connect(":memory:") as db:
            with self.assertRaisesRegex(RuntimeError, "scope body failed"):
                async with db.authorize(reviewer, name="reviewer"):
                    raise RuntimeError("scope body failed")

            cursor = await db.execute("select 1")
            self.assertIsNone(cursor.authorizer_name)
