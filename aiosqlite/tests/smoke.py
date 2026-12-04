# Copyright Amethyst Reese
# Licensed under the MIT license

import asyncio
import sqlite3
import sys
from pathlib import Path
from sqlite3 import OperationalError
from tempfile import TemporaryDirectory
from threading import Thread
from unittest import IsolatedAsyncioTestCase, SkipTest
from unittest.mock import patch

import aiosqlite
from .helpers import setup_logger


class SmokeTest(IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        setup_logger()

    def setUp(self):
        td = TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.db = Path(td.name).resolve() / "test.db"

    async def test_connection_await(self):
        db = await aiosqlite.connect(self.db)
        self.assertIsInstance(db, aiosqlite.Connection)

        async with db.execute("select 1, 2") as cursor:
            rows = await cursor.fetchall()
            self.assertEqual(rows, [(1, 2)])

        await db.close()

    async def test_connection_context(self):
        async with aiosqlite.connect(self.db) as db:
            self.assertIsInstance(db, aiosqlite.Connection)

            async with db.execute("select 1, 2") as cursor:
                rows = await cursor.fetchall()
                self.assertEqual(rows, [(1, 2)])

    async def test_connection_locations(self):
        TEST_DB = self.db.as_posix()

        class Fake:  # pylint: disable=too-few-public-methods
            def __str__(self):
                return TEST_DB

        locs = (Path(TEST_DB), TEST_DB, TEST_DB.encode(), Fake())

        async with aiosqlite.connect(locs[0]) as db:
            await db.execute("create table foo (i integer, k integer)")
            await db.execute("insert into foo (i, k) values (1, 5)")
            await db.commit()

            cursor = await db.execute("select * from foo")
            rows = await cursor.fetchall()

        for loc in locs:
            async with aiosqlite.connect(loc) as db:
                cursor = await db.execute("select * from foo")
                self.assertEqual(await cursor.fetchall(), rows)

    async def test_multiple_connections(self):
        async with aiosqlite.connect(self.db) as db:
            await db.execute(
                "create table multiple_connections "
                "(i integer primary key asc, k integer)"
            )

        async def do_one_conn(i):
            async with aiosqlite.connect(self.db) as db:
                await db.execute("insert into multiple_connections (k) values (?)", [i])
                await db.commit()

        await asyncio.gather(*[do_one_conn(i) for i in range(10)])

        async with aiosqlite.connect(self.db) as db:
            cursor = await db.execute("select * from multiple_connections")
            rows = await cursor.fetchall()

        assert len(rows) == 10

    async def test_multiple_queries(self):
        async with aiosqlite.connect(self.db) as db:
            await db.execute(
                "create table multiple_queries "
                "(i integer primary key asc, k integer)"
            )

            await asyncio.gather(
                *[
                    db.execute("insert into multiple_queries (k) values (?)", [i])
                    for i in range(10)
                ]
            )

            await db.commit()

        async with aiosqlite.connect(self.db) as db:
            cursor = await db.execute("select * from multiple_queries")
            rows = await cursor.fetchall()

        assert len(rows) == 10

    async def test_iterable_cursor(self):
        async with aiosqlite.connect(self.db) as db:
            cursor = await db.cursor()
            await cursor.execute(
                "create table iterable_cursor " "(i integer primary key asc, k integer)"
            )
            await cursor.executemany(
                "insert into iterable_cursor (k) values (?)", [[i] for i in range(10)]
            )
            await db.commit()

        async with aiosqlite.connect(self.db) as db:
            cursor = await db.execute("select * from iterable_cursor")
            rows = []
            async for row in cursor:
                rows.append(row)

        assert len(rows) == 10

    async def test_multi_loop_usage(self):
        results = {}

        def runner(k, conn):
            async def query():
                async with conn.execute("select * from foo") as cursor:
                    rows = await cursor.fetchall()
                    self.assertEqual(len(rows), 2)
                    return rows

            with self.subTest(k):
                loop = asyncio.new_event_loop()
                rows = loop.run_until_complete(query())
                loop.close()
                results[k] = rows

        async with aiosqlite.connect(":memory:") as db:
            await db.execute("create table foo (id int, name varchar)")
            await db.execute(
                "insert into foo values (?, ?), (?, ?)", (1, "Sally", 2, "Janet")
            )
            await db.commit()

            threads = [Thread(target=runner, args=(k, db)) for k in range(4)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

        self.assertEqual(len(results), 4)
        for rows in results.values():
            self.assertEqual(len(rows), 2)

    async def test_context_cursor(self):
        async with aiosqlite.connect(self.db) as db:
            async with db.cursor() as cursor:
                await cursor.execute(
                    "create table context_cursor "
                    "(i integer primary key asc, k integer)"
                )
                await cursor.executemany(
                    "insert into context_cursor (k) values (?)",
                    [[i] for i in range(10)],
                )
                await db.commit()

        async with aiosqlite.connect(self.db) as db:
            async with db.execute("select * from context_cursor") as cursor:
                rows = []
                async for row in cursor:
                    rows.append(row)

        assert len(rows) == 10

    async def test_cursor_return_self(self):
        async with aiosqlite.connect(self.db) as db:
            cursor = await db.cursor()

            result = await cursor.execute(
                "create table test_cursor_return_self (i integer, k integer)"
            )
            self.assertEqual(result, cursor, "cursor execute returns itself")

            result = await cursor.executemany(
                "insert into test_cursor_return_self values (?, ?)", [(1, 1), (2, 2)]
            )
            self.assertEqual(result, cursor)

            result = await cursor.executescript(
                "insert into test_cursor_return_self values (3, 3);"
                "insert into test_cursor_return_self values (4, 4);"
                "insert into test_cursor_return_self values (5, 5);"
            )
            self.assertEqual(result, cursor)

    async def test_connection_properties(self):
        async with aiosqlite.connect(self.db) as db:
            self.assertEqual(db.total_changes, 0)

            async with db.cursor() as cursor:
                self.assertFalse(db.in_transaction)
                await cursor.execute(
                    "create table test_properties "
                    "(i integer primary key asc, k integer, d text)"
                )
                await cursor.execute(
                    "insert into test_properties (k, d) values (1, 'hi')"
                )
                self.assertTrue(db.in_transaction)
                await db.commit()
                self.assertFalse(db.in_transaction)

            self.assertEqual(db.total_changes, 1)

            self.assertIsNone(db.row_factory)
            self.assertEqual(db.text_factory, str)

            async with db.cursor() as cursor:
                await cursor.execute("select * from test_properties")
                row = await cursor.fetchone()
                self.assertIsInstance(row, tuple)
                self.assertEqual(row, (1, 1, "hi"))
                with self.assertRaises(TypeError):
                    _ = row["k"]

            async with db.cursor() as cursor:
                cursor.row_factory = aiosqlite.Row
                self.assertEqual(cursor.row_factory, aiosqlite.Row)
                await cursor.execute("select * from test_properties")
                row = await cursor.fetchone()
                self.assertIsInstance(row, aiosqlite.Row)
                self.assertEqual(row[1], 1)
                self.assertEqual(row[2], "hi")
                self.assertEqual(row["k"], 1)
                self.assertEqual(row["d"], "hi")

            db.row_factory = aiosqlite.Row
            db.text_factory = bytes
            self.assertEqual(db.row_factory, aiosqlite.Row)
            self.assertEqual(db.text_factory, bytes)

            async with db.cursor() as cursor:
                await cursor.execute("select * from test_properties")
                row = await cursor.fetchone()
                self.assertIsInstance(row, aiosqlite.Row)
                self.assertEqual(row[1], 1)
                self.assertEqual(row[2], b"hi")
                self.assertEqual(row["k"], 1)
                self.assertEqual(row["d"], b"hi")

    async def test_fetch_all(self):
        async with aiosqlite.connect(self.db) as db:
            await db.execute(
                "create table test_fetch_all (i integer primary key asc, k integer)"
            )
            await db.execute(
                "insert into test_fetch_all (k) values (10), (24), (16), (32)"
            )
            await db.commit()

        async with aiosqlite.connect(self.db) as db:
            cursor = await db.execute("select k from test_fetch_all where k < 30")
            rows = await cursor.fetchall()
            self.assertEqual(rows, [(10,), (24,), (16,)])

    async def test_enable_load_extension(self):
        """Assert that after enabling extension loading, they can be loaded"""
        async with aiosqlite.connect(self.db) as db:
            try:
                await db.enable_load_extension(True)
                await db.load_extension("test")
            except OperationalError as e:
                assert "not authorized" not in e.args
            except AttributeError as e:
                raise SkipTest(
                    "python was not compiled with sqlite3 "
                    "extension support, so we can't test it"
                ) from e

    async def test_set_progress_handler(self):
        """
        Assert that after setting a progress handler returning 1, DB operations are aborted
        """
        async with aiosqlite.connect(self.db) as db:
            await db.set_progress_handler(lambda: 1, 1)
            with self.assertRaises(OperationalError):
                await db.execute(
                    "create table test_progress_handler (i integer primary key asc, k integer)"
                )

    async def test_create_function(self):
        """Assert that after creating a custom function, it can be used"""

        def no_arg():
            return "no arg"

        def one_arg(num):
            return num * 2

        async with aiosqlite.connect(self.db) as db:
            await db.create_function("no_arg", 0, no_arg)
            await db.create_function("one_arg", 1, one_arg)

            async with db.execute("SELECT no_arg();") as res:
                row = await res.fetchone()
                self.assertEqual(row[0], "no arg")

            async with db.execute("SELECT one_arg(10);") as res:
                row = await res.fetchone()
                self.assertEqual(row[0], 20)

    async def test_create_function_deterministic(self):
        """Assert that after creating a deterministic custom function, it can be used.

        https://sqlite.org/deterministic.html
        """

        def one_arg(num):
            return num * 2

        async with aiosqlite.connect(self.db) as db:
            await db.create_function("one_arg", 1, one_arg, deterministic=True)
            await db.execute("create table foo (id int, bar int)")

            # Non-deterministic functions cannot be used in indexes
            await db.execute("create index t on foo(one_arg(bar))")

    async def test_set_trace_callback(self):
        statements = []

        def callback(statement: str):
            statements.append(statement)

        async with aiosqlite.connect(self.db) as db:
            await db.set_trace_callback(callback)

            await db.execute("select 10")
            self.assertIn("select 10", statements)

    async def test_set_authorizer_deny_drops(self):
        """Test authorizer that denies DROP operations"""

        def deny_drops(action_code, arg1, arg2, db_name, trigger_name):
            if action_code == sqlite3.SQLITE_DROP_TABLE:
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        async with aiosqlite.connect(self.db) as db:
            await db.set_authorizer(deny_drops)

            # Other operations should succeed
            await db.execute("CREATE TABLE test_drop (id INTEGER)")
            await db.execute("INSERT INTO test_drop VALUES (1)")
            await db.execute("SELECT * FROM test_drop")

            # DROP should fail
            with self.assertRaises(sqlite3.DatabaseError):
                await db.execute("DROP TABLE test_drop")

            if sys.version_info >= (3, 11):
                # Disabling the authorizer re-enables DROP
                await db.set_authorizer(None)
                await db.execute("DROP TABLE test_drop")

    async def test_set_authorizer_exception_propagation(self):
        """Test that exceptions raised in authorizer callback are caught by SQLite"""

        def raise_exception(action_code, arg1, arg2, db_name, trigger_name):
            raise ValueError("Test exception from authorizer")

        async with aiosqlite.connect(self.db) as db:
            await db.set_authorizer(raise_exception)
            with self.assertRaises(sqlite3.DatabaseError):
                await db.execute("CREATE TABLE test_exception (id INTEGER)")

    async def test_read_set_two_views_interleaved(self):
        async with aiosqlite.connect(self.db) as db:
            await db.execute(
                "CREATE TABLE evidence (id INTEGER, alpha TEXT, beta TEXT)"
            )
            await db.executemany(
                "INSERT INTO evidence VALUES (?, ?, ?)",
                [(1, "a1", "b1"), (2, "a2", "b2")],
            )
            await db.execute("CREATE VIEW alpha_view AS SELECT id, alpha FROM evidence")
            await db.execute("CREATE VIEW beta_view AS SELECT id, beta FROM evidence")

            async def query(sql):
                cursor = await db.execute(sql, read_set=True)
                first = await cursor.fetchone()
                await asyncio.sleep(0)
                rest = await cursor.fetchall()
                receipt = cursor.read_set_receipt
                token = cursor.read_set_token
                await cursor.close()
                return (first, *rest), receipt, token

            async def noise():
                async with db.execute("SELECT count(*) FROM evidence") as cursor:
                    return await cursor.fetchall()

            alpha, beta, unrelated = await asyncio.gather(
                query("SELECT id, alpha FROM alpha_view"),
                query("SELECT id, beta FROM beta_view"),
                noise(),
            )

            alpha_rows, alpha_receipt, alpha_token = alpha
            beta_rows, beta_receipt, beta_token = beta
            self.assertEqual(alpha_rows, ((1, "a1"), (2, "a2")))
            self.assertEqual(beta_rows, ((1, "b1"), (2, "b2")))
            self.assertEqual(unrelated, [(2,)])

            self.assertEqual(alpha_receipt.status, "complete")
            self.assertEqual(alpha_receipt.source_names, ("main.evidence",))
            self.assertEqual(alpha_receipt.view_names, ("alpha_view",))
            self.assertEqual(alpha_receipt.sources[0].columns, ("id", "alpha"))
            self.assertEqual(alpha_receipt.sources[0].upstream_views, ("alpha_view",))
            self.assertEqual(alpha_receipt.cursor_token, alpha_token)
            self.assertEqual(alpha_receipt.worker_thread.ident, db._thread.ident)

            self.assertEqual(beta_receipt.status, "complete")
            self.assertEqual(beta_receipt.source_names, ("main.evidence",))
            self.assertEqual(beta_receipt.view_names, ("beta_view",))
            self.assertEqual(beta_receipt.sources[0].columns, ("id", "beta"))
            self.assertEqual(beta_receipt.sources[0].upstream_views, ("beta_view",))
            self.assertEqual(beta_receipt.cursor_token, beta_token)
            self.assertEqual(beta_receipt.report()["views"][0]["name"], "beta_view")

    async def test_read_set_separates_direct_temp_and_view_sources(self):
        async with aiosqlite.connect(self.db) as db:
            await db.execute("CREATE TABLE base_table (id INTEGER, value TEXT)")
            await db.execute("INSERT INTO base_table VALUES (1, 'base')")
            await db.execute("CREATE TEMP TABLE scratch_table (id INTEGER, note TEXT)")
            await db.execute("INSERT INTO scratch_table VALUES (2, 'temp')")
            await db.execute(
                "CREATE TEMP VIEW scratch_view AS SELECT id, value FROM base_table"
            )

            direct = await db.execute("SELECT id, value FROM base_table", read_set=True)
            temp = await db.execute("SELECT id, note FROM scratch_table", read_set=True)
            through_view = await db.execute(
                "SELECT id, value FROM scratch_view", read_set=True
            )
            await direct.fetchall()
            await temp.fetchall()
            await through_view.fetchall()

            direct_receipt = direct.read_set_receipt
            temp_receipt = temp.read_set_receipt
            view_receipt = through_view.read_set_receipt

            self.assertEqual(direct_receipt.source_names, ("main.base_table",))
            self.assertEqual(direct_receipt.view_names, ())
            self.assertEqual(direct_receipt.sources[0].origin, "table")
            self.assertTrue(direct_receipt.sources[0].direct)

            self.assertEqual(temp_receipt.source_names, ("temp.scratch_table",))
            self.assertEqual(temp_receipt.view_names, ())
            self.assertEqual(temp_receipt.sources[0].origin, "temp")
            self.assertTrue(temp_receipt.sources[0].temporary)

            self.assertEqual(view_receipt.source_names, ("main.base_table",))
            self.assertEqual(view_receipt.view_names, ("scratch_view",))
            self.assertTrue(view_receipt.views[0].temporary)
            self.assertEqual(view_receipt.sources[0].upstream_views, ("scratch_view",))
            self.assertEqual(view_receipt.sources[0].origin, "view")

    async def test_read_set_prepare_failure_is_unknown(self):
        async with aiosqlite.connect(self.db) as db:
            with self.assertRaises(sqlite3.OperationalError) as caught:
                await db.execute("SELECT * FROM missing_read_set_table", read_set=True)

            receipt = caught.exception.read_set_receipt
            self.assertTrue(receipt.unknown)
            self.assertEqual(receipt.unknown_reason, "prepare_failed")
            self.assertEqual(receipt.exception_type, "OperationalError")
            self.assertIn("no such table", receipt.exception_message)

    async def test_read_set_statement_cache_without_authorization_is_unknown(self):
        class NoAuthorizerConnection:
            def __init__(self, inner):
                self._inner = inner

            def __getattr__(self, name):
                return getattr(self._inner, name)

            def set_authorizer(self, callback):
                return None

        async with aiosqlite.connect(self.db) as db:
            await db.execute("CREATE TABLE cached_table (id INTEGER)")
            sql = "SELECT count(*) FROM cached_table"
            await db.execute(sql)
            db._connection = NoAuthorizerConnection(db._connection)

            cursor = await db.execute(sql, read_set=True)
            self.assertEqual(await cursor.fetchall(), [(0,)])
            receipt = cursor.read_set_receipt
            self.assertTrue(receipt.unknown)
            self.assertEqual(
                receipt.unknown_reason, "statement_cache_without_authorization"
            )
            self.assertEqual(receipt.source_names, ())

    async def test_read_set_known_empty_read_set(self):
        async with aiosqlite.connect(self.db) as db:
            cursor = await db.execute("SELECT 1", read_set=True)
            self.assertEqual(await cursor.fetchall(), [(1,)])
            receipt = cursor.read_set_receipt
            self.assertTrue(receipt.complete)
            self.assertEqual(receipt.sources, ())
            self.assertEqual(receipt.views, ())

    async def test_read_set_preserves_existing_authorizer(self):
        observed = []

        def authorizer(action_code, arg1, arg2, db_name, trigger_name):
            observed.append((action_code, arg1, db_name))
            if (
                action_code == sqlite3.SQLITE_READ
                and db_name == "temp"
                and arg1 == "blocked_table"
            ):
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        async with aiosqlite.connect(self.db) as db:
            await db.execute("CREATE TABLE source_table (id INTEGER)")
            await db.execute("CREATE VIEW source_view AS SELECT id FROM source_table")
            await db.execute("CREATE TEMP TABLE blocked_table (id INTEGER)")
            await db.set_authorizer(authorizer)

            cursor = await db.execute("SELECT id FROM source_view", read_set=True)
            self.assertEqual(await cursor.fetchall(), [])
            self.assertTrue(cursor.read_set_receipt.complete)
            self.assertTrue(
                any(action == sqlite3.SQLITE_READ for action, _, _ in observed)
            )

            with self.assertRaises(sqlite3.DatabaseError):
                await db.execute("SELECT id FROM blocked_table")

    async def test_read_set_cursor_execute_receipt_ownership(self):
        async with aiosqlite.connect(self.db) as db:
            await db.execute("CREATE TABLE cursor_table (id INTEGER, value TEXT)")
            await db.execute("INSERT INTO cursor_table VALUES (1, 'one')")

            cursor = await db.cursor()
            await cursor.execute("SELECT id, value FROM cursor_table", read_set=True)
            receipt = cursor.read_set_receipt
            self.assertEqual(await cursor.fetchall(), [(1, "one")])
            self.assertEqual(receipt.status, "complete")
            self.assertEqual(receipt.source_names, ("main.cursor_table",))
            self.assertEqual(receipt.cursor_token, cursor.read_set_token)

            await cursor.execute("SELECT id FROM cursor_table")
            self.assertIsNone(cursor.read_set_receipt)

    async def test_connect_error(self):
        bad_db = Path("/something/that/shouldnt/exist.db")
        with self.assertRaisesRegex(OperationalError, "unable to open database"):
            async with aiosqlite.connect(bad_db) as db:
                self.assertIsNone(db)  # should never be reached

        with self.assertRaisesRegex(OperationalError, "unable to open database"):
            await aiosqlite.connect(bad_db)

    async def test_connect_base_exception(self):
        # Check if connect task is cancelled, thread is properly closed.
        def _raise_cancelled_error(*_, **__):
            raise asyncio.CancelledError("I changed my mind")

        connection = aiosqlite.Connection(lambda: sqlite3.connect(":memory:"), 64)
        with (
            patch.object(sqlite3, "connect", side_effect=_raise_cancelled_error),
            self.assertRaisesRegex(asyncio.CancelledError, "I changed my mind"),
        ):
            async with connection:
                ...
        # Terminate the thread here if the test fails to have a clear error.
        if connection._running:
            connection.stop()
            raise AssertionError("connection thread was not stopped")

    async def test_iterdump(self):
        async with aiosqlite.connect(":memory:") as db:
            await db.execute("create table foo (i integer, k charvar(250))")
            await db.executemany(
                "insert into foo values (?, ?)", [(1, "hello"), (2, "world")]
            )

            lines = [line async for line in db.iterdump()]
            self.assertEqual(
                lines,
                [
                    "BEGIN TRANSACTION;",
                    "CREATE TABLE foo (i integer, k charvar(250));",
                    "INSERT INTO \"foo\" VALUES(1,'hello');",
                    "INSERT INTO \"foo\" VALUES(2,'world');",
                    "COMMIT;",
                ],
            )

    async def test_cursor_on_closed_connection(self):
        db = await aiosqlite.connect(self.db)

        cursor = await db.execute("select 1, 2")
        await db.close()
        with self.assertRaisesRegex(ValueError, "Connection closed"):
            await cursor.fetchall()
        with self.assertRaisesRegex(ValueError, "Connection closed"):
            await cursor.fetchall()

    async def test_cursor_on_closed_connection_loop(self):
        db = await aiosqlite.connect(self.db)

        cursor = await db.execute("select 1, 2")
        tasks = []
        for i in range(100):
            if i == 50:
                tasks.append(asyncio.ensure_future(db.close()))
            tasks.append(asyncio.ensure_future(cursor.fetchall()))
        for task in tasks:
            try:
                await task
            except sqlite3.ProgrammingError:
                pass

    async def test_close_blocking_until_transaction_queue_empty(self):
        db = await aiosqlite.connect(self.db)
        # Insert transactions into the
        # transaction queue '_tx'
        for i in range(1000):
            await db.execute(f"select 1, {i}")
        # Wait for all transactions to complete
        await db.close()
        # Check no more transaction pending
        self.assertEqual(db._tx.empty(), True)

    async def test_close_twice(self):
        db = await aiosqlite.connect(self.db)

        await db.close()

        # no error
        await db.close()

    async def test_backup_aiosqlite(self):
        def progress(a, b, c):
            print(a, b, c)

        async with (
            aiosqlite.connect(":memory:") as db1,
            aiosqlite.connect(":memory:") as db2,
        ):
            await db1.execute("create table foo (i integer, k charvar(250))")
            await db1.executemany(
                "insert into foo values (?, ?)", [(1, "hello"), (2, "world")]
            )
            await db1.commit()

            with self.assertRaisesRegex(OperationalError, "no such table: foo"):
                await db2.execute("select * from foo")

            await db1.backup(db2, progress=progress)

            async with db2.execute("select * from foo") as cursor:
                rows = await cursor.fetchall()
                self.assertEqual(rows, [(1, "hello"), (2, "world")])

    async def test_backup_sqlite(self):
        async with aiosqlite.connect(":memory:") as db1:
            with sqlite3.connect(":memory:") as db2:
                await db1.execute("create table foo (i integer, k charvar(250))")
                await db1.executemany(
                    "insert into foo values (?, ?)", [(1, "hello"), (2, "world")]
                )
                await db1.commit()

                with self.assertRaisesRegex(OperationalError, "no such table: foo"):
                    db2.execute("select * from foo")

                await db1.backup(db2)

                cursor = db2.execute("select * from foo")
                rows = cursor.fetchall()
                self.assertEqual(rows, [(1, "hello"), (2, "world")])

    async def test_emits_warning_when_left_open(self):
        db = await aiosqlite.connect(":memory:")

        with self.assertWarnsRegex(
            ResourceWarning, r".*was deleted before being closed.*"
        ):
            del db

    async def test_stop_without_close(self):
        db = await aiosqlite.connect(":memory:")
        await db.stop()

    def test_stop_after_event_loop_closed(self):
        db = None

        async def inner():
            nonlocal db
            db = await aiosqlite.connect(":memory:")

        loop = asyncio.new_event_loop()
        loop.run_until_complete(inner())
        loop.close()

        db.stop()
