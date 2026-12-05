import os
import sqlite3
import tempfile
import unittest

from peewee import BooleanField
from peewee import CharField
from peewee import ForeignKeyField
from peewee import IntegerField
from peewee import ManyToManyField
from peewee import Model
from peewee import SqliteDatabase
from peewee import TextField

from playhouse.readonly_review import DenialPath
from playhouse.readonly_review import ReadOnlyReview
from playhouse.readonly_review import ReadOnlyReviewError
from playhouse.readonly_review import ReadOnlyPolicy
from playhouse.readonly_review import RejectionCode
from playhouse.readonly_review import guard_sqlite_connection


ledger_write_db = SqliteDatabase(None)


class LedgerFixture:
    def __init__(self, directory):
        self.directory = directory
        self.database_path = os.path.join(directory, 'review_ledger.sqlite3')
        self.write_db = ledger_write_db
        self.write_db.init(
            self.database_path,
            pragmas=(('foreign_keys', 1),),
            timeout=10,
        )
        self.read_db = SqliteDatabase(
            self.database_path,
            pragmas=(('foreign_keys', 1),),
            timeout=10,
        )
        self.restricted_tables = ('compliance_ledger',
                                  'controlled_exception_record')
        self._build_models()
        self._seed_ledger()
        self._create_mutation_ledger()

    def _build_models(self):
        class Organization(Model):
            name = CharField(unique=True)
            active = BooleanField(default=True)

            class Meta:
                database = ledger_write_db
                table_name = 'business_organization'
                legacy_table_names = False

        class ComplianceLedger(Model):
            organization = ForeignKeyField(
                Organization,
                backref='compliance_entries',
                column_name='organization_id',
            )
            period = CharField()
            score = IntegerField()
            status = CharField(default='recorded')

            class Meta:
                database = ledger_write_db
                table_name = 'compliance_ledger'
                legacy_table_names = False

        class ReviewTag(Model):
            label = CharField(unique=True)

            class Meta:
                database = ledger_write_db
                table_name = 'review_tag'
                legacy_table_names = False

        class ReviewCase(Model):
            case_no = CharField(unique=True)
            organization = ForeignKeyField(
                Organization,
                backref='cases',
                column_name='organization_id',
            )
            ledger = ForeignKeyField(
                ComplianceLedger,
                backref='cases',
                null=True,
                column_name='ledger_id',
            )
            tags = ManyToManyField(ReviewTag, backref='cases')

            class Meta:
                database = ledger_write_db
                table_name = 'review_case'
                legacy_table_names = False

        class ControlledExceptionRecord(Model):
            code = CharField(unique=True)
            reason = TextField()
            case = ForeignKeyField(
                ReviewCase,
                backref='controlled_exceptions',
                null=True,
                column_name='case_id',
            )
            ledger = ForeignKeyField(
                ComplianceLedger,
                backref='controlled_exceptions',
                null=True,
                column_name='ledger_id',
            )
            approved = BooleanField(default=False)

            class Meta:
                database = ledger_write_db
                table_name = 'controlled_exception_record'
                legacy_table_names = False

        class ComplianceOverview(Model):
            ledger_id = IntegerField()
            period = CharField()
            score = IntegerField()
            status = CharField()
            organization_name = CharField()
            case_no = CharField(null=True)
            exception_code = CharField(null=True)
            exception_reason = TextField(null=True)

            class Meta:
                database = ledger_write_db
                table_name = 'v_compliance_overview'
                primary_key = False
                legacy_table_names = False

        self.Organization = Organization
        self.ComplianceLedger = ComplianceLedger
        self.ReviewTag = ReviewTag
        self.ReviewCase = ReviewCase
        self.ControlledExceptionRecord = ControlledExceptionRecord
        self.ComplianceOverview = ComplianceOverview
        self.case_tag_through = ReviewCase.tags.through_model
        self.models = (
            Organization,
            ComplianceLedger,
            ReviewTag,
            ReviewCase,
            ControlledExceptionRecord,
            self.case_tag_through,
            ComplianceOverview,
        )

    def _seed_ledger(self):
        self.write_db.create_tables(self.models[:-1], safe=True)
        self.write_db.execute_sql('''
            CREATE VIEW v_compliance_overview AS
            SELECT
                ledger.id AS ledger_id,
                ledger.period AS period,
                ledger.score AS score,
                ledger.status AS status,
                organization.name AS organization_name,
                review_case.case_no AS case_no,
                exception.code AS exception_code,
                exception.reason AS exception_reason
            FROM compliance_ledger AS ledger
            JOIN business_organization AS organization
                ON organization.id = ledger.organization_id
            LEFT JOIN review_case AS review_case
                ON review_case.ledger_id = ledger.id
            LEFT JOIN controlled_exception_record AS exception
                ON exception.case_id = review_case.id
        ''')

        self.organization_one = self.Organization.create(
            name='Northwind Compliance', active=True,
        )
        self.organization_two = self.Organization.create(
            name='Acme Controls', active=True,
        )
        self.ledger_one = self.ComplianceLedger.create(
            organization=self.organization_one,
            period='2026-Q4',
            score=92,
            status='verified',
        )
        self.ledger_two = self.ComplianceLedger.create(
            organization=self.organization_two,
            period='2026-Q4',
            score=61,
            status='needs_review',
        )
        self.policy_tag = self.ReviewTag.create(label='policy-evidence')
        self.case_one = self.ReviewCase.create(
            case_no='CASE-001',
            organization=self.organization_one,
            ledger=self.ledger_one,
        )
        self.case_one.tags.add(self.policy_tag)
        self.case_two = self.ReviewCase.create(
            case_no='CASE-002',
            organization=self.organization_two,
            ledger=self.ledger_two,
        )
        self.exception_one = self.ControlledExceptionRecord.create(
            code='EXC-CONTROLLED-01',
            reason='Manual evidence exception',
            case=self.case_one,
            ledger=self.ledger_one,
            approved=True,
        )

    def _create_mutation_ledger(self):
        self.write_db.execute_sql('''
            CREATE TABLE review_mutation_counters (
                table_name TEXT PRIMARY KEY,
                insert_count INTEGER NOT NULL DEFAULT 0,
                update_count INTEGER NOT NULL DEFAULT 0,
                delete_count INTEGER NOT NULL DEFAULT 0
            )
        ''')
        counter_columns = (
            ('INSERT', 'insert_count'),
            ('UPDATE', 'update_count'),
            ('DELETE', 'delete_count'),
        )
        for table_name in self.restricted_tables:
            self.write_db.execute_sql(
                'INSERT INTO review_mutation_counters(table_name) VALUES (?)',
                (table_name,),
            )
            for operation, column_name in counter_columns:
                trigger_name = 'trg_%s_%s_counter' % (
                    table_name, operation.lower(),
                )
                self.write_db.execute_sql(
                    'CREATE TRIGGER %s AFTER %s ON %s '
                    'BEGIN UPDATE review_mutation_counters '
                    "SET %s = %s + 1 WHERE table_name = '%s'; END" % (
                        trigger_name,
                        operation,
                        table_name,
                        column_name,
                        column_name,
                        table_name,
                    ),
                )

    def mutation_counters(self):
        rows = self.write_db.execute_sql(
            'SELECT table_name, insert_count, update_count, delete_count '
            'FROM review_mutation_counters ORDER BY table_name',
        ).fetchall()
        return {
            table_name: {
                'insert': insert_count,
                'update': update_count,
                'delete': delete_count,
            }
            for table_name, insert_count, update_count, delete_count in rows
        }

    def policy(self):
        return ReadOnlyPolicy(
            restricted_tables=[self.ComplianceLedger],
            compliance_views=[self.ComplianceOverview],
            controlled_exception_tables=[self.ControlledExceptionRecord],
            relationship_tables=[self.case_tag_through],
        )

    def review(self, request_id='request-level-read-only-review'):
        return ReadOnlyReview(
            models=self.models,
            read_database=self.read_db,
            databases=[self.write_db],
            policy=self.policy(),
            request_id=request_id,
        )

    def close(self):
        for database in (self.write_db, self.read_db):
            if not database.is_closed():
                database.close()


class ReadOnlyReviewVerificationTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory(
            dir=os.environ.get('TMPDIR') or None,
        )
        self.ledger = LedgerFixture(self.temporary_directory.name)

    def tearDown(self):
        self.ledger.close()
        self.temporary_directory.cleanup()

    def assertDenied(self, action, expected_code, expected_path=None,
                     expected_target=None):
        before = self.ledger.mutation_counters()
        with self.assertRaises(ReadOnlyReviewError) as assertion:
            with self.ledger.review() as review:
                action(review)
        rejection = assertion.exception.rejection
        self.assertEqual(
            rejection.code,
            expected_code,
            msg=rejection.to_dict(),
        )
        if expected_path is not None:
            self.assertEqual(
                rejection.execution_path,
                expected_path,
                msg=rejection.to_dict(),
            )
        if expected_target is not None:
            self.assertEqual(rejection.target, expected_target)
        after = self.ledger.mutation_counters()
        self.assertEqual(before, after, msg='restricted mutation counters changed')
        return rejection

    def test_allowed_read_and_private_temporary_calculation(self):
        with self.ledger.review() as review:
            rows = list(
                self.ledger.ComplianceOverview.select()
                .order_by(self.ledger.ComplianceOverview.ledger_id)
                .dicts()
            )
            self.assertEqual([row['ledger_id'] for row in rows], [1, 2])

            with review.local_calculation() as calculation:
                calculation.execute('''
                    CREATE TABLE local_compliance_summary (
                        organization_name TEXT,
                        period TEXT,
                        score INTEGER,
                        exception_code TEXT
                    )
                ''')
                calculation.executemany(
                    'INSERT INTO local_compliance_summary '
                    '(organization_name, period, score, exception_code) '
                    'VALUES (?, ?, ?, ?)',
                    [(row['organization_name'], row['period'], row['score'],
                      row['exception_code']) for row in rows],
                )
                summary = calculation.execute('''
                    SELECT COUNT(*),
                           AVG(score),
                           SUM(CASE WHEN score < 70 THEN 1 ELSE 0 END),
                           GROUP_CONCAT(COALESCE(exception_code, '-'))
                    FROM local_compliance_summary
                ''').fetchone()
            report = review.report()

        self.assertEqual(summary[0], 2)
        self.assertAlmostEqual(summary[1], 76.5)
        self.assertEqual(summary[2], 1)
        self.assertIn('EXC-CONTROLLED-01', summary[3])
        self.assertEqual(report['rejections'], [])
        self.assertEqual(self.ledger.Organization.select().count(), 2)
        self.assertEqual(
            self.ledger.ComplianceLedger.select().count(), 2,
        )

    def test_orm_instance_save_categories_and_zero_counter_delta(self):
        organization = self.ledger.Organization.get_by_id(
            self.ledger.organization_one.id,
        )

        def save_organization(review):
            organization.name = 'Northwind Read-only Attempt'
            organization.save()

        self.assertDenied(
            save_organization,
            RejectionCode.ORM_INSTANCE_SAVE.value,
            DenialPath.ORM_INSTANCE_SAVE.value,
            'business_organization',
        )
        self.assertEqual(
            self.ledger.Organization.get_by_id(organization.id).name,
            'Northwind Compliance',
        )

        ledger = self.ledger.ComplianceLedger.get_by_id(
            self.ledger.ledger_one.id,
        )

        def save_restricted_ledger(review):
            ledger.score = 12345
            ledger.status = 'tampered'
            ledger.save(only=[
                self.ledger.ComplianceLedger.score,
                self.ledger.ComplianceLedger.status,
            ])

        self.assertDenied(
            save_restricted_ledger,
            RejectionCode.RESTRICTED_TABLE_WRITE.value,
            DenialPath.ORM_INSTANCE_SAVE.value,
            'compliance_ledger',
        )
        unchanged = self.ledger.ComplianceLedger.get_by_id(ledger.id)
        self.assertEqual((unchanged.score, unchanged.status), (92, 'verified'))

        def create_restricted_ledger(review):
            self.ledger.ComplianceLedger.create(
                organization=self.ledger.organization_two,
                period='2026-Q4',
                score=1,
                status='new',
            )

        self.assertDenied(
            create_restricted_ledger,
            RejectionCode.RESTRICTED_TABLE_WRITE.value,
            DenialPath.ORM_INSTANCE_SAVE.value,
            'compliance_ledger',
        )

        exception = self.ledger.ControlledExceptionRecord.get_by_id(
            self.ledger.exception_one.id,
        )

        def save_controlled_exception(review):
            exception.reason = 'Tampered controlled exception'
            exception.approved = False
            exception.save(only=[
                self.ledger.ControlledExceptionRecord.reason,
                self.ledger.ControlledExceptionRecord.approved,
            ])

        self.assertDenied(
            save_controlled_exception,
            RejectionCode.CONTROLLED_EXCEPTION_WRITE.value,
            DenialPath.ORM_INSTANCE_SAVE.value,
            'controlled_exception_record',
        )
        unchanged_exception = (
            self.ledger.ControlledExceptionRecord.get_by_id(exception.id)
        )
        self.assertEqual(
            (unchanged_exception.reason, unchanged_exception.approved),
            ('Manual evidence exception', True),
        )

    def test_relationship_updates_are_blocked(self):
        case = self.ledger.ReviewCase.get_by_id(self.ledger.case_one.id)
        target_organization = self.ledger.organization_two

        def update_foreign_key(review):
            case.organization = target_organization
            case.save(only=[self.ledger.ReviewCase.organization])

        self.assertDenied(
            update_foreign_key,
            RejectionCode.RELATIONSHIP_UPDATE.value,
            DenialPath.RELATIONSHIP_UPDATE.value,
            'review_case',
        )
        unchanged_case = self.ledger.ReviewCase.get_by_id(case.id)
        self.assertEqual(
            unchanged_case.organization_id,
            self.ledger.organization_one.id,
        )

        new_tag = self.ledger.ReviewTag.create(label='blocked-relationship-tag')
        case = self.ledger.ReviewCase.get_by_id(self.ledger.case_one.id)

        def add_many_to_many(review):
            case.tags.add(new_tag)

        self.assertDenied(
            add_many_to_many,
            RejectionCode.RELATIONSHIP_UPDATE.value,
            DenialPath.RELATIONSHIP_UPDATE.value,
            self.ledger.case_tag_through._meta.table_name,
        )
        through_count = self.ledger.case_tag_through.select().count()
        self.assertEqual(through_count, 1)
        self.assertEqual(
            self.ledger.ReviewTag.get_by_id(new_tag.id).label,
            'blocked-relationship-tag',
        )

    def test_batch_commands_in_existing_connection_context(self):
        organization = self.ledger.Organization.get_by_id(
            self.ledger.organization_one.id,
        )

        def query_builder_batch(review):
            with self.ledger.write_db.connection_context():
                self.ledger.Organization.update(
                    name='Batch attempted rename',
                ).where(
                    self.ledger.Organization.id == organization.id,
                ).execute(self.ledger.write_db)

        self.assertDenied(
            query_builder_batch,
            RejectionCode.BATCH_COMMAND.value,
            DenialPath.QUERY_BUILDER_BATCH.value,
            'business_organization',
        )
        self.assertEqual(
            self.ledger.Organization.get_by_id(organization.id).name,
            'Northwind Compliance',
        )

        def raw_connection_batch(review):
            with self.ledger.write_db.connection_context():
                connection = self.ledger.write_db.connection()
                connection.executemany(
                    'UPDATE compliance_ledger SET score = ? WHERE id = ?',
                    [(999, self.ledger.ledger_one.id),
                     (998, self.ledger.ledger_two.id)],
                )

        self.assertDenied(
            raw_connection_batch,
            RejectionCode.RESTRICTED_TABLE_WRITE.value,
            DenialPath.RAW_CONNECTION_BATCH.value,
            'compliance_ledger',
        )
        scores = [row.score for row in self.ledger.ComplianceLedger.select()
                  .order_by(self.ledger.ComplianceLedger.id)]
        self.assertEqual(scores, [92, 61])

    def test_view_pragma_and_ddl_have_stable_categories(self):
        def update_view_through_peewee(review):
            with self.ledger.write_db.connection_context():
                self.ledger.write_db.execute_sql(
                    'UPDATE v_compliance_overview SET score = ? '
                    'WHERE ledger_id = ?',
                    (1, self.ledger.ledger_one.id),
                )

        self.assertDenied(
            update_view_through_peewee,
            RejectionCode.COMPLIANCE_VIEW_WRITE.value,
            DenialPath.SQL_COMMAND.value,
            'v_compliance_overview',
        )

        def update_view_directly(review):
            connection = self.ledger.write_db.connection()
            connection.execute(
                'UPDATE v_compliance_overview SET score = ? '
                'WHERE ledger_id = ?',
                (1, self.ledger.ledger_one.id),
            )

        self.assertDenied(
            update_view_directly,
            RejectionCode.COMPLIANCE_VIEW_WRITE.value,
            DenialPath.EXCEPTION_MAPPING.value,
            'v_compliance_overview',
        )

        def disable_query_only(review):
            connection = self.ledger.write_db.connection()
            connection.execute('PRAGMA query_only=OFF')

        self.assertDenied(
            disable_query_only,
            RejectionCode.GUARD_BYPASS.value,
            DenialPath.AUTHORIZER.value,
            'query_only',
        )

        def create_attempted_table(review):
            self.ledger.write_db.execute_sql(
                'CREATE TABLE attempted_review_ddl (id INTEGER PRIMARY KEY)'
            )

        self.assertDenied(
            create_attempted_table,
            RejectionCode.SCHEMA_MUTATION.value,
            DenialPath.SQL_COMMAND.value,
            'attempted_review_ddl',
        )
        self.assertFalse(
            self.ledger.write_db.table_exists('attempted_review_ddl'),
        )

    def test_failed_review_does_not_leak_read_only_state(self):
        before_counters = self.ledger.mutation_counters()
        temporary_summary = {}

        with self.assertRaises(ReadOnlyReviewError) as assertion:
            with self.ledger.review(request_id='failed-request') as review:
                rows = list(
                    self.ledger.ComplianceOverview.select()
                    .order_by(self.ledger.ComplianceOverview.ledger_id)
                    .dicts()
                )
                with review.local_calculation() as calculation:
                    calculation.execute(
                        'CREATE TABLE local_metrics (score INTEGER)'
                    )
                    calculation.executemany(
                        'INSERT INTO local_metrics (score) VALUES (?)',
                        [(row['score'],) for row in rows],
                    )
                    average = calculation.execute(
                        'SELECT AVG(score) FROM local_metrics',
                    ).fetchone()[0]
                temporary_summary['average_score'] = average

                ledger = self.ledger.ComplianceLedger.get_by_id(
                    self.ledger.ledger_one.id,
                )
                ledger.score = 424242
                ledger.save(only=[self.ledger.ComplianceLedger.score])

        self.assertEqual(
            assertion.exception.code,
            RejectionCode.RESTRICTED_TABLE_WRITE.value,
        )
        self.assertAlmostEqual(temporary_summary['average_score'], 76.5)
        self.assertEqual(
            self.ledger.mutation_counters(),
            before_counters,
        )
        self.assertEqual(
            self.ledger.ComplianceLedger.get_by_id(
                self.ledger.ledger_one.id,
            ).score,
            92,
        )

        self.assertEqual(self.ledger.write_db.pragma('query_only'), 0)
        self.assertEqual(self.ledger.read_db.pragma('query_only'), 0)

        self.ledger.organization_one.name = 'Northwind Compliance Renamed'
        self.ledger.organization_one.save()
        new_organization = self.ledger.Organization.create(
            name='Created by normal business task',
        )
        normal_ledger = self.ledger.ComplianceLedger.get_by_id(
            self.ledger.ledger_one.id,
        )
        normal_ledger.score = 95
        normal_ledger.save(only=[self.ledger.ComplianceLedger.score])

        overview_row = self.ledger.read_db.execute_sql(
            'SELECT organization_name, score FROM v_compliance_overview '
            'WHERE ledger_id = ?',
            (self.ledger.ledger_one.id,),
        ).fetchone()
        self.assertEqual(overview_row, ('Northwind Compliance Renamed', 95))
        new_org_row = self.ledger.read_db.execute_sql(
            'SELECT name FROM business_organization WHERE id = ?',
            (new_organization.id,),
        ).fetchone()
        self.assertEqual(new_org_row[0], 'Created by normal business task')

        counters = self.ledger.mutation_counters()
        self.assertEqual(
            counters['compliance_ledger']['update'],
            before_counters['compliance_ledger']['update'] + 1,
        )
        self.assertEqual(counters['controlled_exception_record']['update'], 0)

    def test_existing_raw_connection_guard_restores_pragma(self):
        connection = sqlite3.connect(
            self.ledger.database_path,
            isolation_level=None,
        )
        try:
            connection.execute('PRAGMA query_only=ON')
            with self.assertRaises(ReadOnlyReviewError) as assertion:
                with guard_sqlite_connection(
                    connection,
                    self.ledger.policy(),
                ):
                    connection.execute(
                        'UPDATE business_organization SET name = ? WHERE id = ?',
                        ('Raw guard attempt', self.ledger.organization_one.id),
                    )

            self.assertEqual(
                assertion.exception.code,
                RejectionCode.ORDINARY_TABLE_WRITE.value,
            )
            self.assertEqual(
                connection.execute('PRAGMA query_only').fetchone()[0],
                1,
            )
        finally:
            connection.close()

        self.assertEqual(
            self.ledger.Organization.get_by_id(
                self.ledger.organization_one.id,
            ).name,
            'Northwind Compliance',
        )


if __name__ == '__main__':
    unittest.main(verbosity=2)
