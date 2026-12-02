# Copyright Amethyst Reese
# Licensed under the MIT license

"""Tests for the opt-in controlled UDF coordination layer.

The suite enacts the settlement security scenario from the task brief:
two same-named masking UDFs registered on different temporary connections,
provenance consistent with the shared work record, distinguishable behavior
for synchronous function failures, connection reopen re-registration, and
lazy cursor execution.
"""

import sqlite3
import tempfile
import unittest
from pathlib import Path

import aiosqlite
from aiosqlite import (
    ControlledConnection,
    ControlledFunctionInvocationError,
    ControlledFunctionService,
    FunctionAuthorizationDenied,
    RegistrationBindingError,
    RegistrationRevokedError,
    WorkRecordConsistencyError,
)


class ControlledUDFTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmpdir = Path(self._tmp.name)

    async def _connect_file(self, name: str) -> aiosqlite.Connection:
        conn = await aiosqlite.connect(self.tmpdir / name)
        return conn

    # -- headline scenario -------------------------------------------------

    async def test_two_same_named_functions_on_two_temp_connections(self):
        """Same name on two connections routes code/source to the work record."""
        conn_a = await self._connect_file("settlement-a.db")
        conn_b = await self._connect_file("settlement-b.db")
        try:
            calls_a: list[str] = []
            calls_b: list[str] = []

            def mask_left(value):
                calls_a.append(value)
                return f"LEFT-MASK({value})"

            def mask_right(value):
                calls_b.append(value)
                return f"RIGHT-MASK({value})"

            service = ControlledFunctionService()
            reg_a = await service.register(
                conn_a,
                "mask_phone",
                mask_left,
                source="settlement.desensitize.left",
                code_id="mask_phone_left_v1",
            )
            reg_b = await service.register(
                conn_b,
                "mask_phone",
                mask_right,
                source="settlement.desensitize.right",
                code_id="mask_phone_right_v1",
            )

            self.assertNotEqual(reg_a.id, reg_b.id)
            self.assertNotEqual(reg_a.connection_id, reg_b.connection_id)
            self.assertEqual(reg_a.name, "mask_phone")
            self.assertEqual(reg_b.name, "mask_phone")

            async with service.transaction(conn_a, reg_a) as scope_a:
                cursor_a = await scope_a.execute(
                    "SELECT mask_phone(?)", ["13800000001"]
                )
                row_a = await cursor_a.fetchone()

            async with service.transaction(conn_b, reg_b) as scope_b:
                cursor_b = await scope_b.execute(
                    "SELECT mask_phone(?)", ["13900000002"]
                )
                row_b = await cursor_b.fetchone()

            self.assertEqual(row_a[0], "LEFT-MASK(13800000001)")
            self.assertEqual(row_b[0], "RIGHT-MASK(13900000002)")
            self.assertEqual(calls_a, ["13800000001"])
            self.assertEqual(calls_b, ["13900000002"])

            # The shared work record is internally consistent.
            service.record.assert_provenance()

            allowed = service.record.by_kind("invocation_allowed")
            self.assertEqual(len(allowed), 2)
            by_reg = {entry.registration_id: entry for entry in allowed}
            entry_a = by_reg[reg_a.id]
            entry_b = by_reg[reg_b.id]
            self.assertEqual(entry_a.connection_id, reg_a.connection_id)
            self.assertEqual(entry_a.source, "settlement.desensitize.left")
            self.assertEqual(entry_a.code_ref, "mask_phone_left_v1")
            self.assertEqual(entry_b.connection_id, reg_b.connection_id)
            self.assertEqual(entry_b.source, "settlement.desensitize.right")
            self.assertEqual(entry_b.code_ref, "mask_phone_right_v1")

            registered = {e.registration_id: e for e in service.record.registrations()}
            self.assertEqual(registered[reg_a.id].detail["num_params"], 1)

            # A registration cannot be used through the other connection's scope.
            with self.assertRaises(RegistrationBindingError):
                async with service.scope(conn_b, reg_a):
                    pass
            with self.assertRaises(RegistrationBindingError):
                async with service.scope(conn_a, reg_b):
                    pass
        finally:
            await conn_a.close()
            await conn_b.close()

    # -- background schema / indirect calls --------------------------------

    async def test_background_schema_view_call_without_credential_is_denied(self):
        conn = await aiosqlite.connect(":memory:")
        try:
            await conn.execute("CREATE TABLE accounts (id INTEGER, phone TEXT)")
            await conn.execute("INSERT INTO accounts VALUES (1, '13800000001')")
            await conn.commit()

            business_calls: list[str] = []

            def schema_mask(value):
                business_calls.append(value)
                return f"masked:{value}"

            service = ControlledFunctionService()
            reg = await service.register(
                conn,
                "schema_mask",
                schema_mask,
                source="settlement.schema-review",
                code_id="schema_mask",
            )

            # A schema object (view) indirectly references the UDF.  A plain
            # background/schema query path has no execution credential.
            await conn.execute(
                "CREATE VIEW v_accounts AS "
                "SELECT id, schema_mask(phone) AS phone_mask FROM accounts"
            )
            with self.assertRaises(sqlite3.OperationalError):
                await conn.execute("SELECT * FROM v_accounts")

            self.assertEqual(business_calls, [])
            denials = service.record.denials()
            self.assertTrue(
                any(entry.reason == "no_execution_credential" for entry in denials),
                msg=[(e.kind, e.reason) for e in service.record.entries],
            )

            # The same view works through the controlled credential path.
            async with service.scope(conn, reg) as scope:
                cursor = await scope.execute("SELECT * FROM v_accounts")
                rows = await cursor.fetchall()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][1], "masked:13800000001")
            self.assertEqual(business_calls, ["13800000001"])
            service.record.assert_provenance()
        finally:
            await conn.close()

    # -- synchronous function exceptions -----------------------------------

    async def test_sync_function_exception_is_distinguishable(self):
        conn = await aiosqlite.connect(":memory:")
        try:

            def broken_mask(value):
                raise ValueError(f"unsupported mask field: {value}")

            service = ControlledFunctionService()
            reg = await service.register(
                conn,
                "broken_mask",
                broken_mask,
                source="settlement.error-path",
                code_id="broken_mask",
            )

            with self.assertRaises(ControlledFunctionInvocationError) as caught:
                async with service.transaction(conn, reg) as scope:
                    await scope.execute("SELECT broken_mask(?)", ["secret"])

            error = caught.exception
            self.assertEqual(error.registration_id, reg.id)
            self.assertIsInstance(error.original, ValueError)
            self.assertIn("unsupported mask field", str(error.original))
            self.assertIs(error.__cause__, error.original)
            self.assertNotIsInstance(error, FunctionAuthorizationDenied)

            errors = service.record.function_errors()
            self.assertEqual(len(errors), 1)
            entry = errors[0]
            self.assertEqual(entry.registration_id, reg.id)
            self.assertEqual(entry.error_type, "ValueError")
            self.assertEqual(error.record_seq, entry.seq)

            # The same controlled function reached through the raw aiosqlite
            # path without a credential is reported by SQLite itself, and the
            # guard records the authorization failure instead of running code.
            def ordinary_mask(value):
                return f"ok:{value}"

            reg2 = await service.register(
                conn,
                "ordinary_mask",
                ordinary_mask,
                source="settlement.raw-path",
                code_id="ordinary_mask",
            )
            with self.assertRaises(sqlite3.OperationalError):
                await conn.execute("SELECT ordinary_mask(?)", ["x"])
            self.assertEqual(reg2.call_count, 0)
            self.assertTrue(
                any(
                    d.registration_id == reg2.id
                    and d.reason == "no_execution_credential"
                    for d in service.record.denials()
                )
            )
        finally:
            await conn.close()

    # -- withdrawal boundary -----------------------------------------------

    async def test_withdraw_marks_boundary_and_blocks_calls(self):
        conn = await aiosqlite.connect(":memory:")
        try:
            calls: list[str] = []

            def gated_mask(value):
                calls.append(value)
                return f"gated:{value}"

            service = ControlledFunctionService()
            reg = await service.register(
                conn,
                "gated_mask",
                gated_mask,
                source="settlement.withdraw",
                code_id="gated_mask",
            )

            async with service.scope(conn, reg) as scope:
                cursor = await scope.execute("SELECT gated_mask(?)", ["a"])
                row = await cursor.fetchone()
            self.assertEqual(row[0], "gated:a")
            self.assertEqual(calls, ["a"])

            # A lazy cursor/scope created while active remains bound to the
            # connection; withdrawal cuts it off at the UDF tombstone.
            live_scope = service.create_scope(conn, reg, label="pre-withdraw")
            live_cursor = await live_scope.cursor()

            await service.withdraw(reg, reason="audit-revoked")
            self.assertEqual(reg.state, "withdrawn")
            self.assertTrue(
                any(
                    e.kind == "withdrawn" and e.reason == "audit-revoked"
                    for e in service.record.entries
                )
            )

            # New scopes refuse the withdrawn identity at the boundary entry.
            with self.assertRaises(RegistrationRevokedError) as caught_entry:
                async with service.scope(conn, reg):
                    pass
            self.assertEqual(caught_entry.exception.registration_id, reg.id)

            # A cursor execution straddling withdrawal is denied by the
            # installed guard callback and surfaced as a distinct error.
            with self.assertRaises(RegistrationRevokedError) as caught:
                await live_cursor.execute("SELECT gated_mask(?)", ["b"])
            self.assertEqual(caught.exception.registration_id, reg.id)
            self.assertEqual(calls, ["a"])  # business code never ran again

            self.assertTrue(
                any(
                    d.registration_id == reg.id and d.reason == "registration_withdrawn"
                    for d in service.record.denials()
                )
            )
            await live_cursor.close()
            live_scope.close()
        finally:
            await conn.close()

    # -- same-name re-registration on one connection ------------------------

    async def test_reregister_same_name_replaces_identity(self):
        conn = await aiosqlite.connect(":memory:")
        try:
            service = ControlledFunctionService()
            reg1 = await service.register(
                conn,
                "swap_mask",
                lambda value: f"v1:{value}",
                source="settlement.swap",
                code_id="swap_mask_v1",
                key="swap_mask",
            )
            reg2 = await service.register(
                conn,
                "swap_mask",
                lambda value: f"v2:{value}",
                source="settlement.swap",
                code_id="swap_mask_v2",
                key="swap_mask",
            )

            self.assertEqual(reg1.state, "superseded")
            self.assertEqual(reg2.state, "active")
            self.assertNotEqual(reg1.id, reg2.id)

            async with service.scope(conn, reg2) as scope:
                cursor = await scope.execute("SELECT swap_mask(?)", ["x"])
                row = await cursor.fetchone()
            self.assertEqual(row[0], "v2:x")

            service.record.assert_provenance()
            self.assertTrue(
                any(
                    e.kind == "registration_superseded" and e.registration_id == reg1.id
                    for e in service.record.entries
                )
            )
        finally:
            await conn.close()

    # -- connection reopen and re-registration -----------------------------+

    async def test_connection_reopen_requires_reregistration_identity(self):
        db_path = self.tmpdir / "reopen.db"
        conn1 = await aiosqlite.connect(db_path)
        service = ControlledFunctionService()
        reg1 = await service.register(
            conn1,
            "reopen_mask",
            lambda value: f"gen1:{value}",
            source="settlement.reopen",
            code_id="reopen_mask",
            key="reopen_mask",
        )
        async with service.scope(conn1, reg1) as scope:
            row = await (await scope.execute("SELECT reopen_mask(?)", ["a"])).fetchone()
        self.assertEqual(row[0], "gen1:a")
        await conn1.close()

        conn2 = await aiosqlite.connect(db_path)
        try:
            # The old identity is bound to the closed connection.
            with self.assertRaises(RegistrationBindingError):
                await service.guarded_cursor(conn2, [reg1])
            with self.assertRaises(RegistrationBindingError):
                await service.guarded_cursor(conn1, [reg1])

            reg2 = await service.register(
                conn2,
                "reopen_mask",
                lambda value: f"gen2:{value}",
                source="settlement.reopen",
                code_id="reopen_mask",
                key="reopen_mask",
                generation=2,
                previous_id=reg1.id,
            )
            self.assertEqual(reg2.generation, 2)
            self.assertEqual(reg2.previous_id, reg1.id)

            async with service.scope(conn2, reg2) as scope:
                row = await (
                    await scope.execute("SELECT reopen_mask(?)", ["b"])
                ).fetchone()
            self.assertEqual(row[0], "gen2:b")

            service.record.assert_provenance()
            registered = service.record.registrations()
            self.assertTrue(
                any(
                    e.registration_id == reg2.id
                    and e.detail.get("previous_registration_id") == reg1.id
                    for e in registered
                )
            )
        finally:
            await conn2.close()

    async def test_controlled_connection_facade_reopen_reregisters(self):
        service = ControlledFunctionService()
        async with ControlledConnection(service, ":memory:") as controlled:
            reg = await controlled.register(
                "facade_mask",
                lambda value: f"facade:{value}",
                source="settlement.facade",
                code_id="facade_mask",
                key="facade_mask",
            )
            async with controlled.scope(reg) as scope:
                row = await (
                    await scope.execute("SELECT facade_mask(?)", ["one"])
                ).fetchone()
            self.assertEqual(row[0], "facade:one")

            renewed = await controlled.reopen()
            self.assertEqual(len(renewed), 1)
            new_reg = renewed[0]
            self.assertNotEqual(new_reg.id, reg.id)
            self.assertEqual(new_reg.previous_id, reg.id)
            self.assertEqual(new_reg.generation, 2)

            async with controlled.scope(new_reg) as scope:
                row = await (
                    await scope.execute("SELECT facade_mask(?)", ["two"])
                ).fetchone()
            self.assertEqual(row[0], "facade:two")
            service.record.assert_provenance()

    async def test_facade_reopen_does_not_resurrect_withdrawn_function(self):
        service = ControlledFunctionService()
        async with ControlledConnection(service, ":memory:") as controlled:
            reg = await controlled.register(
                "doomed_mask",
                lambda value: value,
                source="settlement.facade",
                code_id="doomed_mask",
                key="doomed_mask",
            )
            await service.withdraw(reg)
            renewed = await controlled.reopen()
            self.assertEqual(renewed, [])

    # -- lazy cursors ------------------------------------------------------

    async def test_lazy_cursor_execute_fetchmany_and_async_iteration(self):
        conn = await aiosqlite.connect(":memory:")
        try:
            await conn.execute("CREATE TABLE nums (x INTEGER)")
            await conn.executemany(
                "INSERT INTO nums VALUES (?)", [(i,) for i in range(21)]
            )
            await conn.commit()

            service = ControlledFunctionService()
            reg = await service.register(
                conn,
                "times_ten",
                lambda value: value * 10,
                num_params=1,
                source="settlement.lazy",
                code_id="times_ten",
            )

            scope = service.create_scope(conn, reg, label="lazy-cursor")
            try:
                cursor = await scope.cursor()
                await cursor.execute("SELECT times_ten(x) FROM nums ORDER BY x")
                first_chunk = await cursor.fetchmany(5)
                self.assertEqual([row[0] for row in first_chunk], [0, 10, 20, 30, 40])
                await cursor.close()

                iter_cursor = await scope.cursor()
                await iter_cursor.execute("SELECT times_ten(x) FROM nums ORDER BY x")
                seen = [row[0] async for row in iter_cursor]
                self.assertEqual(seen, [i * 10 for i in range(21)])
                await iter_cursor.close()
            finally:
                scope.close()

            service.record.assert_provenance()
        finally:
            await conn.close()

    async def test_lazy_cursor_executed_after_scope_close_is_denied(self):
        conn = await aiosqlite.connect(":memory:")
        try:
            service = ControlledFunctionService()
            reg = await service.register(
                conn,
                "late_mask",
                lambda value: f"late:{value}",
                source="settlement.lazy-boundary",
                code_id="late_mask",
            )
            scope = service.create_scope(conn, reg)
            cursor = await scope.cursor()
            scope.close()  # boundary withdrawn before the lazy execution

            with self.assertRaises(FunctionAuthorizationDenied) as caught:
                await cursor.execute("SELECT late_mask(?)", ["x"])
            self.assertEqual(caught.exception.registration_id, reg.id)
            self.assertTrue(
                any(d.reason == "scope_closed" for d in service.record.denials())
            )
            await cursor.close()
        finally:
            await conn.close()

    async def test_service_execute_cursor_owns_scope_and_supports_async_with(self):
        conn = await aiosqlite.connect(":memory:")
        try:
            service = ControlledFunctionService()
            reg = await service.register(
                conn,
                "quick_mask",
                lambda value: f"quick:{value}",
                source="settlement.quick",
                code_id="quick_mask",
            )
            cursor = await service.execute(conn, reg, "SELECT quick_mask(?)", ["z"])
            async with cursor:
                row = await cursor.fetchone()
            self.assertEqual(row[0], "quick:z")
            self.assertTrue(cursor._closed)
        finally:
            await conn.close()

    # -- transaction scope --------------------------------------------------

    async def test_transaction_scope_enforces_active_transaction(self):
        conn = await aiosqlite.connect(":memory:")
        try:
            service = ControlledFunctionService()
            reg = await service.register(
                conn,
                "tx_mask",
                lambda value: f"tx:{value}",
                source="settlement.transaction",
                code_id="tx_mask",
            )

            # A scope that declares a transaction but never opens one denies.
            scope = service.create_scope(conn, reg, require_transaction=True)
            cursor = await scope.cursor()
            try:
                with self.assertRaises(FunctionAuthorizationDenied) as caught:
                    await cursor.execute("SELECT tx_mask(?)", ["a"])
                self.assertEqual(caught.exception.details.get("scope_id"), scope.id)
                self.assertTrue(
                    any(
                        d.reason == "transaction_inactive"
                        for d in service.record.denials()
                    )
                )
            finally:
                await cursor.close()
            scope.close()

            # The transaction context opens BEGIN, commits and allows the call.
            async with service.transaction(conn, reg) as tx_scope:
                self.assertTrue(conn.in_transaction)
                cursor = await tx_scope.execute("SELECT tx_mask(?)", ["b"])
                row = await cursor.fetchone()
            self.assertEqual(row[0], "tx:b")
            self.assertFalse(conn.in_transaction)
            service.record.assert_provenance()
        finally:
            await conn.close()

    # -- record integrity ---------------------------------------------------

    def test_work_record_detects_provenance_mismatch(self):
        record = aiosqlite.WorkRecord()
        record.append(
            "registered",
            registration_id="reg-1",
            name="mask",
            connection_id="conn-1",
            source="source-a",
            code_ref="code-a",
        )
        record.append(
            "invocation_allowed",
            registration_id="reg-1",
            name="mask",
            connection_id="conn-1",
            source="source-b",  # mismatched authorization source
            code_ref="code-a",
        )
        with self.assertRaises(WorkRecordConsistencyError):
            record.assert_provenance()

    async def test_public_api_exported_from_aiosqlite(self):
        self.assertIs(aiosqlite.ControlledFunctionService, ControlledFunctionService)
        self.assertTrue(hasattr(aiosqlite, "WorkRecord"))
        self.assertTrue(hasattr(aiosqlite, "GuardedCursor"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
