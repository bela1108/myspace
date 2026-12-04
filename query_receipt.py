# -*- coding: utf-8 -*-
"""查询执行凭据（query execution receipt）。

同一套模型绑定在同一个 DatabaseProxy 上，通过 binding 上下文在
两个互相隔离的 SQLite 数据库之间切换。本模块提供：

- binding：切换代理指向的上下文管理器；
- QueryExecutor.plan()：编译期计划，提前拿到的标识只用于计划；
- QueryExecutor.execute()：普通 SELECT，立即物化，返回 (rows, receipt)；
- QueryExecutor.iterate()：延迟迭代，返回 ReceiptIterator，凭据随
  游标生命周期更新。

凭据在执行时刻采集：真正执行语句的连接标识、模型绑定范围、事务上下文。
凭据 id 只存在于凭据对象本身，绝不写入 SQL 或查询参数。
"""

import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from peewee import InterfaceError, Proxy


class QueryState(Enum):
    """查询的可区分状态。"""
    SELECT = 'select'        # 普通 SELECT，结果已物化
    ITERATING = 'iterating'  # 延迟迭代，游标仍在流式产出
    ERROR = 'error'          # 数据库错误


@dataclass(frozen=True)
class PlanIdentity:
    """编译期拿到的标识。只可用于计划，不可作为执行归属依据。"""
    database_label: str
    database_path: Optional[str]
    for_planning_only: bool = True


@dataclass(frozen=True)
class QueryPlan:
    """编译期产物：SQL、参数与 plan-only 标识。"""
    identity: PlanIdentity
    sql: str
    params: Tuple[Any, ...]


@dataclass(frozen=True)
class ConnectionIdentity:
    """执行时刻活连接的标识，凭据归属以它为准。"""
    database_label: str
    database_path: Optional[str]
    object_id: str  # 形如 conn-<hex>，取自执行时连接对象本身

    @property
    def connection_id(self) -> str:
        return '%s:%s#%s' % (self.database_label, self.database_path,
                             self.object_id)


@dataclass(frozen=True)
class ModelBindingScope:
    """执行时刻模型的绑定范围。"""
    model: str
    table: str
    bound_via: Optional[str]        # 模型元数据上登记的对象，如 DatabaseProxy
    resolved_label: Optional[str]   # 执行时代理实际解析到的数据库
    resolved_path: Optional[str]


@dataclass(frozen=True)
class TransactionContext:
    """执行时刻的事务上下文。"""
    in_transaction: bool
    depth: int
    connection_in_transaction: Optional[bool]


@dataclass
class QueryReceipt:
    """查询执行凭据。归属信息一律来自执行时刻的快照。"""
    receipt_id: str
    state: QueryState
    sql: str
    params: List[Any]
    connection: Optional[ConnectionIdentity] = None
    model_scope: Optional[ModelBindingScope] = None
    transaction: Optional[TransactionContext] = None
    plan: Optional[QueryPlan] = None
    rows_seen: int = 0
    exhausted: bool = False
    error: Optional[str] = None
    error_type: Optional[str] = None

    attribution = 'execution-time'  # 与 PlanIdentity.for_planning_only 相对

    @property
    def connection_id(self) -> Optional[str]:
        return self.connection.connection_id if self.connection else None

    @property
    def database_label(self) -> Optional[str]:
        return self.connection.database_label if self.connection else None

    def credentials_leaked_into_params(self) -> bool:
        """凭据不得写入查询参数；返回 True 表示发生了泄漏。"""
        haystacks = [self.sql] + [str(p) for p in self.params]
        return any(self.receipt_id in h for h in haystacks)


class QueryExecutionError(Exception):
    """数据库错误。原始异常通过 __cause__ 链保留，凭据随异常携带。"""

    def __init__(self, receipt: QueryReceipt):
        self.receipt = receipt
        super(QueryExecutionError, self).__init__(
            'query failed on %s (%s): %s' % (
                receipt.connection_id, receipt.error_type, receipt.error))


class ReceiptIterator:
    """延迟迭代包装。迭代期间凭据状态为 ITERATING，出错转为 ERROR。"""

    def __init__(self, row_iterator, receipt: QueryReceipt):
        self._row_iterator = row_iterator
        self.receipt = receipt
        self.exhausted = False

    def __iter__(self):
        return self

    def __next__(self):
        try:
            row = next(self._row_iterator)
        except StopIteration:
            self.exhausted = True
            self.receipt.exhausted = True
            raise
        except Exception as exc:
            self.receipt.state = QueryState.ERROR
            self.receipt.error = str(exc)
            self.receipt.error_type = type(exc).__name__
            raise
        self.receipt.rows_seen += 1
        return row

    next = __next__


@contextmanager
def binding(proxy: Proxy, database, label: Optional[str] = None):
    """在上下文中把代理切到指定数据库，退出时恢复原有指向。"""
    previous = proxy.obj
    proxy.initialize(database)
    try:
        yield database
    finally:
        proxy.obj = previous


class QueryExecutor:
    """在 DatabaseProxy 上执行查询并签发执行凭据。"""

    def __init__(self, proxy: Proxy, labels: Optional[Dict[Any, str]] = None):
        self.proxy = proxy
        self.labels = labels if labels is not None else {}

    def _label(self, database) -> str:
        if database in self.labels:
            return self.labels[database]
        return str(getattr(database, 'database', database))

    def _resolve(self, query):
        database = getattr(query, '_database', None)
        if database is None and hasattr(query, 'model'):
            database = query.model._meta.database
        real = database.obj if isinstance(database, Proxy) else database
        if real is None:
            raise InterfaceError(
                'Cannot execute query: database proxy is not initialized.')
        return real

    def _compile(self, real, query) -> Tuple[str, List[Any]]:
        ctx = real.get_sql_context()
        sql, params = ctx.sql(query).query()
        return sql, list(params)

    def plan(self, query) -> QueryPlan:
        """编译 SQL。此处拿到的标识只用于计划，不作为执行归属。"""
        real = self._resolve(query)
        sql, params = self._compile(real, query)
        identity = PlanIdentity(
            database_label=self._label(real),
            database_path=getattr(real, 'database', None))
        return QueryPlan(identity=identity, sql=sql, params=tuple(params))

    def execute(self, query, plan: Optional[QueryPlan] = None):
        """普通 SELECT：立即物化，返回 (rows, receipt)。"""
        real = self._resolve(query)
        sql, params = self._compile(real, query)
        receipt = QueryReceipt(receipt_id=uuid.uuid4().hex,
                               state=QueryState.SELECT, sql=sql,
                               params=params, plan=plan)
        try:
            cursor = real.execute_sql(sql, params)
            self._snapshot(receipt, query, real)
            rows = list(query._get_cursor_wrapper(cursor))
        except Exception as exc:
            self._snapshot(receipt, query, real)
            self._mark_error(receipt, exc)
            raise QueryExecutionError(receipt) from exc
        receipt.rows_seen = len(rows)
        receipt.exhausted = True
        return rows, receipt

    def iterate(self, query, plan: Optional[QueryPlan] = None) -> ReceiptIterator:
        """延迟迭代：游标流式产出，凭据随迭代推进更新。"""
        real = self._resolve(query)
        sql, params = self._compile(real, query)
        receipt = QueryReceipt(receipt_id=uuid.uuid4().hex,
                               state=QueryState.ITERATING, sql=sql,
                               params=params, plan=plan)
        try:
            cursor = real.execute_sql(sql, params)
        except Exception as exc:
            self._snapshot(receipt, query, real)
            self._mark_error(receipt, exc)
            raise QueryExecutionError(receipt) from exc
        self._snapshot(receipt, query, real)
        wrapper = query._get_cursor_wrapper(cursor)
        return ReceiptIterator(wrapper.iterator(), receipt)

    def _snapshot(self, receipt: QueryReceipt, query, real) -> None:
        """在执行现场采集连接标识、模型绑定范围与事务上下文。"""
        label = self._label(real)
        path = getattr(real, 'database', None)
        try:
            conn = real.connection()
            object_id = 'conn-%x' % id(conn)
            conn_in_txn = getattr(conn, 'in_transaction', None)
        except Exception:
            object_id = 'unavailable'
            conn_in_txn = None
        receipt.connection = ConnectionIdentity(label, path, object_id)

        model = getattr(query, 'model', None)
        if model is not None:
            bound = model._meta.database
            resolved = model._meta.get_database_instance()
            receipt.model_scope = ModelBindingScope(
                model=model.__name__,
                table=model._meta.table_name,
                bound_via=type(bound).__name__ if bound is not None else None,
                resolved_label=(self._label(resolved)
                                if resolved is not None else None),
                resolved_path=(getattr(resolved, 'database', None)
                               if resolved is not None else None))

        receipt.transaction = TransactionContext(
            in_transaction=real.in_transaction(),
            depth=real.transaction_depth(),
            connection_in_transaction=conn_in_txn)

    @staticmethod
    def _mark_error(receipt: QueryReceipt, exc: Exception) -> None:
        receipt.state = QueryState.ERROR
        receipt.error = str(exc)
        receipt.error_type = type(exc).__name__


if __name__ == '__main__':
    # 模拟：查询在绑定 A 时创建、在绑定 B 时执行，回执归属跟随实际数据。
    import os
    import tempfile

    from peewee import CharField, DatabaseProxy, Model, SqliteDatabase

    proxy = DatabaseProxy()

    class Base(Model):
        class Meta:
            database = proxy

    class Item(Base):
        name = CharField()
        tag = CharField()

    tmpdir = tempfile.mkdtemp(prefix='query-receipt-')
    db_a = SqliteDatabase(os.path.join(tmpdir, 'a.sqlite'))
    db_b = SqliteDatabase(os.path.join(tmpdir, 'b.sqlite'))
    executor = QueryExecutor(proxy, {db_a: 'A', db_b: 'B'})

    with binding(proxy, db_a, 'A'):
        Item.create_table()
        Item.insert_many([('alpha', 'A'), ('alpine', 'A')]).execute()
    with binding(proxy, db_b, 'B'):
        Item.create_table()
        Item.insert_many([('beta', 'B'), ('bravo', 'B'), ('boreal', 'B')]).execute()

    with binding(proxy, db_a, 'A'):
        query = Item.select().order_by(Item.id)  # 绑定 A 时创建
        plan = executor.plan(query)              # 编译期标识只用于计划
    print('plan   :', plan.identity, plan.sql)

    with binding(proxy, db_b, 'B'):
        rows, receipt = executor.execute(query, plan=plan)  # 绑定 B 时执行
    print('receipt:', receipt.connection_id, receipt.state.value,
          'rows=%d' % receipt.rows_seen)
    print('data   :', [(r.name, r.tag) for r in rows])
    assert receipt.database_label == 'B'
    assert all(r.tag == 'B' for r in rows)  # 回执归属与实际数据一致
    assert not receipt.credentials_leaked_into_params()

    db_a.close()
    db_b.close()

