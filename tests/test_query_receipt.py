# -*- coding: utf-8 -*-
"""查询执行凭据的测试：同一套模型经 DatabaseProxy 跑在两个隔离的
SQLite 数据库上，切换通过 binding 上下文完成。"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import peewee
from peewee import CharField, DatabaseProxy, Model, SqliteDatabase

from query_receipt import (
    QueryExecutionError,
    QueryExecutor,
    QueryState,
    binding,
)


proxy = DatabaseProxy()


class Base(Model):
    class Meta:
        database = proxy


class Item(Base):
    name = CharField()
    tag = CharField()


class Missing(Base):
    name = CharField()

    class Meta:
        table_name = 'missing'


class QueryReceiptTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix='query-receipt-test-')
        cls.db_a = SqliteDatabase(os.path.join(cls.tmpdir, 'a.sqlite'))
        cls.db_b = SqliteDatabase(os.path.join(cls.tmpdir, 'b.sqlite'))
        cls.executor = QueryExecutor(proxy, {cls.db_a: 'A', cls.db_b: 'B'})

        with binding(proxy, cls.db_a, 'A'):
            Item.create_table()
            Item.insert_many([('alpha', 'A'), ('alpine', 'A')]).execute()
        with binding(proxy, cls.db_b, 'B'):
            Item.create_table()
            Item.insert_many(
                [('beta', 'B'), ('bravo', 'B'), ('boreal', 'B')]).execute()

    @classmethod
    def tearDownClass(cls):
        cls.db_a.close()
        cls.db_b.close()
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def test_select_receipt_records_execution_site(self):
        with binding(proxy, self.db_a, 'A'):
            rows, receipt = self.executor.execute(
                Item.select().order_by(Item.id))

        self.assertEqual(receipt.state, QueryState.SELECT)
        self.assertEqual(receipt.database_label, 'A')
        self.assertEqual(receipt.connection.database_path,
                         self.db_a.database)
        self.assertTrue(receipt.connection.object_id.startswith('conn-'))
        self.assertEqual(receipt.rows_seen, 2)
        self.assertEqual([r.tag for r in rows], ['A', 'A'])

        scope = receipt.model_scope
        self.assertEqual(scope.model, 'Item')
        self.assertEqual(scope.table, 'item')
        self.assertEqual(scope.bound_via, 'DatabaseProxy')
        self.assertEqual(scope.resolved_label, 'A')

        self.assertFalse(receipt.transaction.in_transaction)
        self.assertEqual(receipt.transaction.depth, 0)

    def test_lazy_iteration_has_distinguishable_state(self):
        with binding(proxy, self.db_b, 'B'):
            it = self.executor.iterate(Item.select().order_by(Item.id))
            receipt = it.receipt
            self.assertEqual(receipt.state, QueryState.ITERATING)
            self.assertFalse(it.exhausted)
            first = next(it)
            self.assertEqual(receipt.rows_seen, 1)
            rest = list(it)

        tags = [first.tag] + [r.tag for r in rest]
        self.assertEqual(tags, ['B', 'B', 'B'])
        self.assertTrue(it.exhausted)
        self.assertTrue(receipt.exhausted)
        self.assertEqual(receipt.rows_seen, 3)
        self.assertEqual(receipt.state, QueryState.ITERATING)
        self.assertEqual(receipt.database_label, 'B')

    def test_database_error_has_distinguishable_state(self):
        with binding(proxy, self.db_b, 'B'):
            with self.assertRaises(QueryExecutionError) as ctx:
                self.executor.execute(Missing.select())

        receipt = ctx.exception.receipt
        self.assertEqual(receipt.state, QueryState.ERROR)
        self.assertEqual(receipt.error_type, 'OperationalError')
        self.assertIn('missing', receipt.error)
        self.assertEqual(receipt.database_label, 'B')
        self.assertIsInstance(ctx.exception.__cause__, peewee.OperationalError)

    def test_lazy_iteration_error_has_distinguishable_state(self):
        with binding(proxy, self.db_a, 'A'):
            with self.assertRaises(QueryExecutionError) as ctx:
                self.executor.iterate(Missing.select())
        self.assertEqual(ctx.exception.receipt.state, QueryState.ERROR)
        self.assertEqual(ctx.exception.receipt.database_label, 'A')

    def test_cross_binding_receipt_follows_actual_data(self):
        # 查询在绑定 A 时创建并编译，在绑定 B 时执行。
        with binding(proxy, self.db_a, 'A'):
            query = Item.select().order_by(Item.id)
            plan = self.executor.plan(query)

        self.assertEqual(plan.identity.database_label, 'A')
        self.assertTrue(plan.identity.for_planning_only)

        with binding(proxy, self.db_b, 'B'):
            rows, receipt = self.executor.execute(query, plan=plan)

        # 回执归属执行库 B，与看到的实际数据一致。
        self.assertEqual(receipt.database_label, 'B')
        self.assertEqual(receipt.model_scope.resolved_label, 'B')
        self.assertEqual([r.tag for r in rows], ['B', 'B', 'B'])
        self.assertEqual(receipt.rows_seen, 3)

        # 计划标识只用于计划：同一语句、同一参数，但归属不同。
        self.assertEqual(receipt.sql, plan.sql)
        self.assertEqual(tuple(receipt.params), plan.params)
        self.assertNotEqual(receipt.database_label,
                            plan.identity.database_label)
        self.assertEqual(receipt.attribution, 'execution-time')

    def test_transaction_context_recorded(self):
        with binding(proxy, self.db_a, 'A'):
            with self.db_a.atomic():
                _, receipt = self.executor.execute(Item.select())
                self.assertTrue(receipt.transaction.in_transaction)
                self.assertEqual(receipt.transaction.depth, 1)
                with self.db_a.transaction():
                    _, nested = self.executor.execute(Item.select())
                    self.assertTrue(nested.transaction.in_transaction)
                    self.assertEqual(nested.transaction.depth, 2)
            _, outside = self.executor.execute(Item.select())
            self.assertFalse(outside.transaction.in_transaction)
            self.assertEqual(outside.transaction.depth, 0)

    def test_credentials_not_written_into_params(self):
        with binding(proxy, self.db_a, 'A'):
            query = Item.select().where(Item.name == 'alpha')
            rows, receipt = self.executor.execute(query)

        self.assertEqual(len(rows), 1)
        self.assertEqual(receipt.params, ['alpha'])
        self.assertFalse(receipt.credentials_leaked_into_params())
        self.assertNotIn(receipt.receipt_id, receipt.sql)
        for param in receipt.params:
            self.assertNotIn(receipt.receipt_id, str(param))

        # 执行后查询对象本身的参数也不含凭据（编译需在绑定上下文内进行）。
        with binding(proxy, self.db_a, 'A'):
            sql, params = query.sql()
        self.assertNotIn(receipt.receipt_id, sql)
        self.assertEqual(list(params), ['alpha'])


if __name__ == '__main__':
    unittest.main()
