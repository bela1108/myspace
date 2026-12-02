# Copyright Amethyst Reese
# Licensed under the MIT license

import csv
import io
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase

import aiosqlite


class DisclosureTest(IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        td = TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.path = f"{td.name}/finance.db"
        async with aiosqlite.connect(self.path) as db:
            await db.execute(
                "create table accounts "
                "(id integer, customer text, region text, balance real, note text)"
            )
            await db.execute(
                "insert into accounts values (?, ?, ?, ?, ?)",
                (1, "Ada", "EU", 100.0, "internal-only"),
            )
            await db.commit()

    async def test_duplicate_aliases_and_derived_columns(self):
        query = """
            select customer as "Customer",
                   region as "Customer",
                   upper(customer) as "Normalized",
                   balance * 1.13 as "BalanceWithTax",
                   printf('%s', note) as "Memo",
                   note as "Internal"
            from accounts
        """
        async with aiosqlite.connect(self.path) as db:
            db.declare_columns(
                fields={
                    "customer": "Customer name",
                    "region": "Region",
                    "balance": "Balance",
                }
            )
            cursor = await db.execute(query)
            rows = await cursor.fetchall()
            contract = cursor.column_contract()

            self.assertEqual(
                [column.name for column in contract.columns],
                [
                    "Customer",
                    "Customer",
                    "Normalized",
                    "BalanceWithTax",
                    "Memo",
                    "Internal",
                ],
            )
            self.assertEqual(
                [column.name for column in contract.confirmed],
                ["Customer", "Customer", "Normalized", "BalanceWithTax"],
            )
            self.assertEqual([column.name for column in contract.unresolved], ["Memo"])
            self.assertEqual(
                [column.name for column in contract.unapproved], ["Internal"]
            )
            self.assertEqual(
                contract.header,
                ("Customer name", "Region", "Normalized", "BalanceWithTax"),
            )

            with self.assertRaises(aiosqlite.AmbiguousColumnError):
                contract.confirm("Customer")
            with self.assertRaises(aiosqlite.UnresolvedColumnsError):
                contract.to_csv(rows)

            contract.reject("Memo")
            output = io.StringIO()
            contract.write_csv(output, rows)
            output.seek(0)
            parsed = list(csv.reader(output))
            self.assertEqual(
                parsed[0],
                ["Customer name", "Region", "Normalized", "BalanceWithTax"],
            )
            self.assertEqual(parsed[1][:3], ["Ada", "EU", "ADA"])
            self.assertNotIn("internal-only", output.getvalue())

    async def test_policy_is_connection_scoped(self):
        query = "select customer, balance from accounts"
        async with aiosqlite.connect(self.path) as declared:
            async with aiosqlite.connect(self.path) as other:
                declared.declare_columns(fields=("customer", "balance"))
                declared_cursor = await declared.execute(query)
                other_cursor = await other.execute(query)

                self.assertTrue(declared_cursor.column_contract().confirmed)
                self.assertEqual(other_cursor.column_contract().confirmed, ())
                self.assertEqual(len(other_cursor.column_contract().unresolved), 2)

    async def test_tuple_and_row_factories_keep_their_behavior(self):
        query = "select customer as name, balance as amount from accounts"
        async with aiosqlite.connect(self.path) as db:
            db.declare_columns(fields=("customer", "balance"))

            cursor = await db.execute(query)
            rows = await cursor.fetchall()
            self.assertEqual(rows, [("Ada", 100.0)])
            self.assertEqual(cursor.column_contract().project(rows[0]), ("Ada", 100.0))

            db.row_factory = aiosqlite.Row
            cursor = await db.execute(query)
            rows = await cursor.fetchall()
            self.assertIsInstance(rows[0], aiosqlite.Row)
            self.assertEqual(rows[0]["name"], "Ada")
            self.assertEqual(cursor.column_contract().project(rows[0]), ("Ada", 100.0))

            db.row_factory = lambda _cursor, row: dict(zip(("name", "amount"), row))
            cursor = await db.execute(query)
            rows = await cursor.fetchall()
            self.assertEqual(rows, [{"name": "Ada", "amount": 100.0}])
            self.assertEqual(cursor.column_contract().project(rows[0]), ("Ada", 100.0))

    async def test_unresolved_callback_gets_explicit_decision(self):
        query = """
            select balance * 2 as doubled, upper(note) as Memo from accounts
        """

        def decide(column):
            return "Derived memo" if column.name == "Memo" else None

        async with aiosqlite.connect(self.path) as db:
            db.declare_columns(
                fields=("balance",),
                on_unresolved=decide,
            )
            cursor = await db.execute(query)
            rows = await cursor.fetchall()
            contract = cursor.column_contract()
            self.assertEqual(
                [column.name for column in contract.confirmed],
                ["doubled", "Memo"],
            )
            self.assertEqual(contract.header, ("doubled", "Derived memo"))
            self.assertEqual(
                contract.to_csv(rows),
                "doubled,Derived memo\r\n200.0,INTERNAL-ONLY\r\n",
            )

    async def test_wildcard_expands_accounts_columns(self):
        async with aiosqlite.connect(self.path) as db:
            db.declare_columns(fields=("id", "customer"))
            cursor = await db.execute("select * from accounts")
            contract = cursor.column_contract()
            self.assertEqual(
                [column.name for column in contract.confirmed], ["id", "customer"]
            )
            self.assertEqual(
                [column.name for column in contract.unapproved],
                ["region", "balance", "note"],
            )

    async def test_alias_is_a_display_name_not_provenance(self):
        async with aiosqlite.connect(self.path) as db:
            db.declare_columns(
                fields=("customer",),
                aliases={"Customer name": "customer"},
            )
            cursor = await db.execute("""
                select customer as "Customer name",
                       note as "Customer name"
                from accounts
                """)
            contract = cursor.column_contract()
            self.assertEqual(
                [column.header for column in contract.columns],
                [
                    "Customer name",
                    "Customer name",
                ],
            )
            self.assertEqual(contract.columns[0].source, "customer")
            self.assertTrue(contract.columns[0].confirmed)
            self.assertEqual(contract.columns[1].source, "note")
            self.assertFalse(contract.columns[1].confirmed)

    async def test_wildcard_over_join_needs_an_explicit_decision(self):
        async with aiosqlite.connect(self.path) as db:
            await db.execute("create table regions (code text, label text)")
            await db.execute("create table notes (code text, body text)")
            db.declare_columns(fields=("code",))
            cursor = await db.execute(
                "select * from regions join notes on regions.code = notes.code"
            )
            contract = cursor.column_contract()
            self.assertEqual(len(contract.confirmed), 0)
            self.assertEqual(len(contract.unresolved), 4)
