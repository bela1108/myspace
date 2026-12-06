import datetime
import unittest

from peewee import BooleanField
from peewee import Database
from peewee import DateField
from peewee import Model
from peewee import SQL
from peewee import SqliteDatabase

from playhouse.delete_guard import DeleteConditionError
from playhouse.delete_guard import build_delete_plan
from playhouse.delete_guard import compare_delete_rules
from playhouse.delete_guard import evaluate_delete_condition
from playhouse.delete_guard import validate_delete_condition


class Audit(Model):
    retained_until = DateField(null=True)
    archived = BooleanField(null=True)

    class Meta:
        legacy_table_names = False


class Unrelated(Model):
    name = DateField()

    class Meta:
        legacy_table_names = False


class DeleteGuardTestCase(unittest.TestCase):
    def setUp(self):
        self.database = SqliteDatabase(':memory:')
        self.database.bind([Audit, Unrelated])
        self.database.connect()
        self.cutoff = datetime.date(2026, 1, 1)
        self.condition = (
            (Audit.retained_until < self.cutoff) &
            Audit.archived.is_null(False))

    def tearDown(self):
        self.database.close()

    def test_date_boundary_and_three_valued_logic(self):
        rows = [
            {'retained_until': datetime.date(2025, 12, 31),
             'archived': True},
            {'retained_until': self.cutoff, 'archived': True},
            {'retained_until': datetime.date(2026, 1, 2), 'archived': True},
            {'retained_until': datetime.date(2025, 12, 31),
             'archived': None},
            {'retained_until': None, 'archived': True},
        ]

        self.assertEqual(
            [evaluate_delete_condition(Audit, self.condition, row)
             for row in rows],
            [True, False, False, False, None])

    def test_negation_preserves_unknown(self):
        row = {
            'retained_until': None,
            'archived': True,
        }

        self.assertIsNone(evaluate_delete_condition(Audit, self.condition, row))
        self.assertIsNone(
            evaluate_delete_condition(Audit, ~self.condition, row))
        self.assertTrue(
            evaluate_delete_condition(
                Audit, ~(Audit.archived == False),  # noqa: E712
                {'retained_until': None, 'archived': True}))

    def test_null_state_negation(self):
        expression = ~Audit.archived.is_null()

        self.assertFalse(evaluate_delete_condition(
            Audit,
            expression,
            {'retained_until': None, 'archived': None}))
        self.assertTrue(evaluate_delete_condition(
            Audit,
            expression,
            {'retained_until': None, 'archived': False}))

    def test_or_uses_sql_three_valued_logic(self):
        expression = (
            (Audit.retained_until < self.cutoff) |
            (Audit.archived == True))  # noqa: E712

        self.assertIsNone(evaluate_delete_condition(
            Audit,
            expression,
            {'retained_until': None, 'archived': None}))
        self.assertTrue(evaluate_delete_condition(
            Audit,
            expression,
            {'retained_until': None, 'archived': True}))

    def test_between_date_boundaries_are_inclusive(self):
        expression = Audit.retained_until.between(
            datetime.date(2026, 1, 1), datetime.date(2026, 1, 3))
        rows = [
            datetime.date(2025, 12, 31),
            datetime.date(2026, 1, 1),
            datetime.date(2026, 1, 2),
            datetime.date(2026, 1, 3),
            datetime.date(2026, 1, 4),
            None,
        ]

        self.assertEqual(
            [evaluate_delete_condition(
                Audit, expression,
                {'retained_until': value, 'archived': None})
             for value in rows],
            [False, True, True, True, False, None])

    def test_unverifiable_expressions_are_rejected(self):
        expressions = [
            SQL('1 = 1'),
            Audit.retained_until < SQL('date()'),
            ((Audit.retained_until < self.cutoff) |
             (Unrelated.name < self.cutoff)),
            Audit.archived == 1,
            Audit.retained_until < None,
        ]
        for expression in expressions:
            with self.assertRaises(DeleteConditionError):
                validate_delete_condition(Audit, expression)

    def test_explicit_field_whitelist_is_enforced(self):
        expression = Audit.retained_until < self.cutoff

        validate_delete_condition(
            Audit, expression, [Audit.retained_until])
        with self.assertRaises(DeleteConditionError):
            validate_delete_condition(Audit, expression, [Audit.archived])

    def test_probe_value_types_are_enforced(self):
        with self.assertRaises(DeleteConditionError):
            evaluate_delete_condition(
                Audit,
                Audit.archived == True,  # noqa: E712
                {'retained_until': None, 'archived': 1})

    def test_compare_detects_protected_row_difference_with_nulls(self):
        rows = [
            {'id': 1,
             'retained_until': datetime.date(2025, 12, 31),
             'archived': True},
            {'id': 2,
             'retained_until': datetime.date(2025, 12, 31),
             'archived': None},
            {'id': 3, 'retained_until': None, 'archived': True},
            {'id': 4, 'retained_until': self.cutoff, 'archived': True},
        ]
        sql_rule = (
            "COALESCE(retained_until, '1900-01-01') < ? AND "
            "COALESCE(archived, 1) != 0")

        mismatches = compare_delete_rules(
            self.database, Audit, self.condition, sql_rule, rows,
            [self.cutoff])

        self.assertEqual([mismatch['id'] for mismatch in mismatches], [2, 3])
        self.assertEqual(mismatches[0]['orm_protected'], True)
        self.assertEqual(mismatches[0]['sql_protected'], False)
        self.assertEqual(mismatches[1]['orm_protected'], True)
        self.assertEqual(mismatches[1]['sql_protected'], False)

    def test_equivalent_rules_enter_delete_plan(self):
        rows = [
            {'id': 1,
             'retained_until': datetime.date(2025, 12, 31),
             'archived': True},
            {'id': 2,
             'retained_until': datetime.date(2025, 12, 31),
             'archived': None},
            {'id': 3, 'retained_until': None, 'archived': True},
            {'id': 4, 'retained_until': self.cutoff, 'archived': True},
        ]
        sql_rule = 'retained_until < ? AND archived IS NOT NULL'

        mismatches = compare_delete_rules(
            self.database, Audit, self.condition, sql_rule, rows,
            [self.cutoff])
        self.assertEqual(mismatches, [])

        plan = build_delete_plan(
            self.database, Audit, self.condition, sql_rule, rows,
            [self.cutoff])
        sql, params = plan.sql()

        self.assertTrue(sql.startswith('DELETE FROM "audit" WHERE '))
        self.assertEqual(params, [self.cutoff])

        self.database.create_tables([Audit])
        Audit.insert_many(rows).execute()
        deleted = plan.execute()

        self.assertEqual(deleted, 1)
        self.assertEqual(
            [audit.id for audit in Audit.select().order_by(Audit.id)],
            [2, 3, 4])

    def test_invalid_raw_sql_does_not_receive_permission(self):
        rows = [{'id': 1, 'retained_until': None, 'archived': None}]

        with self.assertRaises(DeleteConditionError):
            build_delete_plan(
                self.database, Audit, self.condition,
                'archived IS NOT KNOWN', rows, [self.cutoff])
        self.assertEqual(
            list(self.database.execute_sql(
                "SELECT name FROM sqlite_temp_master WHERE type = 'table'")),
            [])

    def test_probe_rows_must_have_unique_primary_keys(self):
        rows = [
            {'id': 1, 'retained_until': None, 'archived': None},
            {'id': 1, 'retained_until': None, 'archived': None},
        ]

        with self.assertRaises(DeleteConditionError):
            compare_delete_rules(
                self.database, Audit, self.condition,
                'archived IS NOT NULL', rows)

    def test_sql_rule_probe_requires_sqlite(self):
        rows = [{'id': 1, 'retained_until': None, 'archived': None}]

        with self.assertRaises(DeleteConditionError):
            compare_delete_rules(
                Database(None), Audit, self.condition,
                'archived IS NOT NULL', rows)

    def test_delete_plan_requires_matching_model_database(self):
        other_database = SqliteDatabase(':memory:')

        with self.assertRaises(DeleteConditionError):
            build_delete_plan(
                other_database, Audit, self.condition)
