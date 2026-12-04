"""
Explicit security projection for eager-loaded graphs.

An internal-audit query selects only desensitized fields on the root model,
but the classic prefetch() path (and Load relations without an explicit
projection) re-selects the related models' full rows, hydrating sensitive
columns onto the returned objects. SecurityProjection is the explicit
allow-list threaded from the root query through relation prefetch and object
materialization.

Acceptance is by executing real SQLite queries and checking both the emitted
SQL and the materialized object state: no sensitive column in any statement;
instances carry only contracted fields plus internal join keys; repeated
self-referential references share one safe superior; custom selections,
aliased expressions, model aliases and empty relations keep working.
"""

from peewee import fn
from peewee import ForeignKeyField
from peewee import IntegerField
from peewee import CharField
from peewee import Load
from peewee import PREFETCH_TYPE
from peewee import prefetch
from peewee import SecurityProjection

from .base import ModelTestCase
from .base import TestModel


class SecureEmployee(TestModel):
    name = CharField()
    masked_phone = CharField(null=True)
    salary = IntegerField()
    id_card = CharField()
    manager = ForeignKeyField('self', null=True, backref='subordinates')


class SecureAudit(TestModel):
    action = CharField()
    summary = CharField(null=True)
    employee = ForeignKeyField(SecureEmployee, backref='audit_records')


SAFE_EMPLOYEE_FIELDS = (
    SecureEmployee.id,
    SecureEmployee.name,
    SecureEmployee.masked_phone,
)

SENSITIVE_COLUMNS = ('salary', 'id_card')
BACKTICK = chr(96)


class SecurityProjectionTests(ModelTestCase):
    requires = [SecureEmployee, SecureAudit]

    def setUp(self):
        super(SecurityProjectionTests, self).setUp()
        self.boss = SecureEmployee.create(
            name='王总监', masked_phone='138****0000',
            salary=999999, id_card='SEC-BOSS')
        self.zhang = SecureEmployee.create(
            name='张三', masked_phone='139****1111',
            salary=20000, id_card='SEC-ZHANG', manager=self.boss)
        self.li = SecureEmployee.create(
            name='李四', masked_phone='137****2222',
            salary=22000, id_card='SEC-LI', manager=self.boss)
        # A self-referential record with no superior: the empty relation.
        self.lonely = SecureEmployee.create(
            name='孤狼', masked_phone=None, salary=1, id_card='SEC-NONE')
        SecureAudit.create(action='login_review', summary='张三月度审计',
                           employee=self.zhang)
        SecureAudit.create(action='data_export', summary='李四导出审计',
                           employee=self.li)
        # Two audit records point at the same employee (repeated reference).
        SecureAudit.create(action='login_review', summary='张三二次审计',
                           employee=self.zhang)
        self.reset_sql_history()

    # -- helpers ---------------------------------------------------------

    def executed_sql(self):
        statements = []
        for record in self.history:
            msg = record.msg
            if isinstance(msg, tuple) and msg and isinstance(msg[0], str):
                sql = ' '.join(msg[0].split())
                if sql[:6].upper().startswith(('SELECT', 'WITH')):
                    statements.append(sql)
        return statements

    @staticmethod
    def normalized(sql):
        return sql.replace(BACKTICK, '"').lower()

    def assert_no_sensitive_sql(self, statements):
        blob = ' '.join(self.normalized(sql) for sql in statements)
        for column in SENSITIVE_COLUMNS:
            self.assertNotIn(column, blob,
                             'sensitive column %r leaked into SQL: %s'
                             % (column, statements))

    def assert_object_is_safe(self, instance, allowed_data_keys):
        self.assertEqual(set(instance.__data__), set(allowed_data_keys))
        for column in SENSITIVE_COLUMNS:
            self.assertNotIn(column, instance.__data__)
            # A missing projection field reads back as None via the field
            # descriptor instead of triggering a full-row lazy load.
            self.assertIsNone(getattr(instance, column))

    def audit_by_id(self, rows):
        return {row.id: row for row in rows}

    # -- prefetch() with an explicit projection --------------------------

    def test_prefetch_projection_threads_through_and_dedupes(self):
        projection = SecurityProjection({
            SecureEmployee: SAFE_EMPLOYEE_FIELDS})
        main = SecureAudit.select(
            SecureAudit.id, SecureAudit.action, SecureAudit.summary,
            SecureAudit.employee)

        rows = prefetch(main, SecureEmployee, projection=projection)
        statements = self.executed_sql()

        # Acceptance: the executed SQL is narrow end-to-end.
        self.assertEqual(len(statements), 2)
        self.assert_no_sensitive_sql(statements)
        relation_sql = next(
            sql for sql in statements
            if 'from "secure_employee"' in self.normalized(sql))
        self.assertIn(
            'select "t1"."id", "t1"."name", "t1"."masked_phone" '
            'from "secure_employee"',
            self.normalized(relation_sql))
        self.assertIn('"t2"."employee_id"', self.normalized(relation_sql))

        # Acceptance: object state matches the contract and links work.
        audits = self.audit_by_id(rows)
        self.assertEqual(set(audits), {1, 2, 3})
        self.assert_object_is_safe(
            audits[1].employee, ('id', 'name', 'masked_phone'))
        self.assert_object_is_safe(
            audits[2].employee, ('id', 'name', 'masked_phone'))
        self.assertEqual(audits[1].employee.name, '张三')
        self.assertEqual(audits[2].employee.name, '李四')

        # The root query kept its own custom selection.
        self.assertEqual(
            set(audits[1].__data__),
            {'id', 'action', 'summary', 'employee'})

        # Two audit records reference the same employee; prefetch's
        # back-reference map hands out one materialized instance.
        self.assertIs(audits[1].employee, audits[3].employee)
        self.assertEqual(audits[1].employee.id, self.zhang.id)

        # Touching the relations must not trigger a full-row lazy load.
        _ = audits[1].employee.name
        self.assertEqual(len(self.executed_sql()), 2)

    def test_prefetch_accepts_plain_mapping_and_adds_join_keys(self):
        # The root selection omits the FK key; the projection layer adds the
        # internal key needed for bucketing instead of raising KeyError.
        rows = prefetch(
            SecureAudit.select(SecureAudit.id),
            SecureEmployee,
            projection={SecureEmployee: SAFE_EMPLOYEE_FIELDS})
        statements = self.executed_sql()
        self.assert_no_sensitive_sql(statements)
        root_sql = next(sql for sql in statements
                        if 'from "secure_audit"' in self.normalized(sql))
        self.assertIn('"employee_id"', self.normalized(root_sql))
        self.assertEqual(rows[0].employee.name, '张三')
        self.assert_object_is_safe(rows[0].employee,
                                   ('id', 'name', 'masked_phone'))

    def test_prefetch_projection_supports_both_strategies(self):
        for strategy in (PREFETCH_TYPE.WHERE, PREFETCH_TYPE.JOIN):
            self.reset_sql_history()
            rows = prefetch(
                SecureAudit.select(SecureAudit.id, SecureAudit.employee)
                .order_by(SecureAudit.id),
                SecureEmployee,
                projection=SecurityProjection(
                    {SecureEmployee: SAFE_EMPLOYEE_FIELDS}),
                prefetch_type=strategy)
            statements = self.executed_sql()
            self.assert_no_sensitive_sql(statements)
            audits = self.audit_by_id(rows)
            self.assertEqual(audits[1].employee.name, '张三')
            self.assertEqual(audits[2].employee.name, '李四')
            self.assertIs(audits[1].employee, audits[3].employee)
            if strategy == PREFETCH_TYPE.JOIN:
                self.assertTrue(
                    any('inner join' in self.normalized(sql)
                        for sql in statements))

    def test_projection_fails_closed_for_uncovered_full_relation(self):
        # An explicit security contract must not silently fall back to a full
        # row when a default-selected relation has no declared projection.
        with self.assertRaises(ValueError) as ctx:
            prefetch(
                SecureAudit.select(
                    SecureAudit.id, SecureAudit.action,
                    SecureAudit.employee),
                SecureEmployee,
                projection={SecureAudit: [
                    SecureAudit.id, SecureAudit.action,
                    SecureAudit.employee]})
        self.assertIn('SecurityProjection', str(ctx.exception))
        self.assertIn('SecureEmployee', str(ctx.exception))

    # -- with_related() / Load() with the same projection ---------------

    def test_self_referential_manager_shares_safe_superior(self):
        root = (SecureEmployee
                .select(SecureEmployee.id, SecureEmployee.name,
                        SecureEmployee.masked_phone,
                        SecureEmployee.manager)
                .where(SecureEmployee.id <<
                       [self.zhang.id, self.li.id, self.lonely.id]))
        query = root.with_related(Load(
            SecureEmployee.manager,
            projection=SecurityProjection(
                {SecureEmployee: SAFE_EMPLOYEE_FIELDS})))
        employees = {emp.id: emp for emp in list(query)}
        statements = self.executed_sql()

        # SQL: root is masked; the superior query uses the contracted
        # projection and links through the parent's manager key.
        self.assertEqual(len(statements), 2)
        self.assert_no_sensitive_sql(statements)
        manager_sql = next(
            sql for sql in statements
            if 'in (select' in self.normalized(sql)
            and 'manager_id' in self.normalized(sql))
        self.assertIn(
            'select "t1"."id", "t1"."name", "t1"."masked_phone" '
            'from "secure_employee"',
            self.normalized(manager_sql))
        self.assertIn(
            'in (select "t1"."manager_id" from "secure_employee"',
            self.normalized(manager_sql))

        zhang_manager = employees[self.zhang.id].manager
        li_manager = employees[self.li.id].manager

        # Two self-referential records point at the same superior: the
        # de-duplicated bucket hands both parents the identical instance.
        self.assertIs(zhang_manager, li_manager)
        self.assertEqual(zhang_manager.id, self.boss.id)
        self.assertEqual(zhang_manager.name, '王总监')
        self.assert_object_is_safe(
            zhang_manager, ('id', 'name', 'masked_phone'))

        # Empty relation (NULL manager) materializes as None without a query.
        self.assertIsNone(employees[self.lonely.id].manager)
        self.assertEqual(len(self.executed_sql()), 2)

    def test_projection_preserves_aliased_expressions(self):
        projection = SecurityProjection({
            SecureEmployee: [
                SecureEmployee.id,
                SecureEmployee.name,
                fn.LOWER(SecureEmployee.name).alias('name_lower'),
                SecureEmployee.masked_phone,
            ]})
        root = (SecureEmployee
                .select(SecureEmployee.id, SecureEmployee.name,
                        SecureEmployee.manager)
                .where(SecureEmployee.id == self.zhang.id))
        manager = list(root.with_related(Load(
            SecureEmployee.manager, projection=projection)))[0].manager
        statements = self.executed_sql()
        self.assert_no_sensitive_sql(statements)
        self.assertTrue(any(
            'lower("t1"."name") as "name_lower"' in self.normalized(sql)
            for sql in statements))
        self.assertEqual(manager.name_lower, '王总监')
        self.assertNotIn('salary', manager.__data__)

    def test_existing_custom_relation_query_still_works(self):
        # A caller-supplied projected relation query keeps its custom
        # expression/alias even when a SecurityProjection is also supplied;
        # the projection only guarantees the internal keys are present.
        custom_manager = (SecureEmployee
                          .select(SecureEmployee.id, SecureEmployee.name,
                                  fn.LENGTH(SecureEmployee.name)
                                  .alias('name_len')))
        root = (SecureEmployee
                .select(SecureEmployee.id, SecureEmployee.name,
                        SecureEmployee.manager)
                .where(SecureEmployee.id == self.zhang.id))
        manager = list(root.with_related(Load(
            SecureEmployee.manager, custom_manager,
            projection=SecurityProjection(
                {SecureEmployee: SAFE_EMPLOYEE_FIELDS}))))[0].manager
        self.assertEqual(int(manager.name_len), len('王总监'))
        self.assertEqual(manager.name, '王总监')
        self.assertNotIn('salary', manager.__data__)
        self.assertNotIn('id_card', manager.__data__)

        # Without a projection argument the historical custom-query path is
        # unchanged.
        self.reset_sql_history()
        root2 = (SecureEmployee
                 .select(SecureEmployee.id, SecureEmployee.name,
                         SecureEmployee.manager)
                 .where(SecureEmployee.id == self.li.id))
        manager2 = list(root2.with_related(Load(
            SecureEmployee.manager, custom_manager)))[0].manager
        self.assertEqual(int(manager2.name_len), len('王总监'))
        self.assert_no_sensitive_sql(self.executed_sql())

    def test_model_alias_relation_is_projected(self):
        manager_alias = SecureEmployee.alias('emp')
        rows = prefetch(
            SecureAudit.select(SecureAudit.id, SecureAudit.action,
                               SecureAudit.employee)
            .order_by(SecureAudit.id),
            manager_alias,
            projection=SecurityProjection(
                {SecureEmployee: SAFE_EMPLOYEE_FIELDS}))
        statements = self.executed_sql()
        self.assert_no_sensitive_sql(statements)
        alias_sql = next(
            sql for sql in statements
            if 'from "secure_employee" as "emp"' in self.normalized(sql))
        normalized = self.normalized(alias_sql)
        self.assertIn('"emp"."id"', normalized)
        self.assertIn('"emp"."name"', normalized)
        self.assertIn('"emp"."masked_phone"', normalized)
        self.assertNotIn('salary', normalized)
        self.assertNotIn('id_card', normalized)
        audits = self.audit_by_id(rows)
        self.assertEqual(audits[1].employee.name, '张三')
        self.assert_object_is_safe(audits[1].employee,
                                   ('id', 'name', 'masked_phone'))
