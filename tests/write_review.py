import json
import unittest

import peewee as pw
from peewee import CharField
from peewee import EXCLUDED
from peewee import Model
from peewee import SqliteDatabase
from peewee import TextField
from peewee import WriteApproval
from peewee import WriteReview
from peewee import WriteReviewError
from peewee import WriteReviewer
from peewee import write_review


db = SqliteDatabase(':memory:')


class RiskAccount(Model):
    class Meta:
        database = db
        table_name = 'write_review_risk_account'

    risk_tag = CharField(max_length=64, default='third-party-tag')
    description = TextField(default='')
    risk_level = CharField(max_length=32, default='low')


RISK_FIELD = RiskAccount.risk_level
PROTECTED = [RISK_FIELD]


class WriteReviewTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.create_tables([RiskAccount])

    def setUp(self):
        RiskAccount.delete().execute()
        db.write_review = None

    def tearDown(self):
        db.write_review = None

    def create_account(self, row_id=1, risk_level='low', description='original'):
        return RiskAccount.create(
            id=row_id, risk_tag='third-party-tag',
            description=description, risk_level=risk_level)

    def update_route(self, review, row_id, value='high'):
        return (RiskAccount.update(risk_level=value)
                .where(RiskAccount.id == row_id)
                .write_review(review)
                .execute())

    def conflict_route(self, review, row_id, value='high'):
        query = (
            RiskAccount.insert(
                id=row_id, risk_tag='third-party-tag',
                description='batch-description', risk_level=value)
            .on_conflict(
                conflict_target=[RiskAccount.id],
                update={RiskAccount.risk_level: value})
            .write_review(review))
        return query.execute()

    def save_route(self, review, row_id, value='high'):
        account = RiskAccount.get_by_id(row_id)
        account.risk_level = value
        return account.save(write_review=review)

    def assert_denied_report(self, exc):
        payload = json.loads(exc.report.json())
        self.assertFalse(payload['allowed'])
        self.assertEqual('write_review_denied', payload['code'])
        self.assertTrue(payload['reasons'])
        reason = payload['reasons'][0]
        self.assertEqual('RiskAccount.risk_level', reason['identity'])
        self.assertEqual('missing_supervisor_approval', reason['code'])
        self.assertEqual('missing_supervisor_approval', reason['reason'])
        self.assertEqual('missing_supervisor_approval', exc.reason)
        self.assertEqual('RiskAccount.risk_level', exc.reasons[0]['identity'])
        return payload

    def test_three_write_routes_align_for_approval_and_rejection(self):
        routes = (
            ('update', self.update_route),
            ('on_conflict', self.conflict_route),
            ('save', self.save_route),
        )
        for approved in (False, True):
            with self.subTest(approved=approved):
                approval = None
                if approved:
                    approval = WriteApproval(
                        approver='supervisor-lin',
                        ticket='SIGN-2026-046',
                        fields=[RISK_FIELD])
                review = WriteReview(PROTECTED, approval=approval)

                for route_index, (route_name, route) in enumerate(routes):
                    row_id = route_index + (10 if approved else 1)
                    self.create_account(row_id=row_id)

                    if not approved:
                        with self.subTest(route=route_name):
                            with self.assertRaises(WriteReviewError) as ctx:
                                route(review, row_id)
                            self.assert_denied_report(ctx.exception)
                            self.assertEqual(
                                'low',
                                RiskAccount.get_by_id(row_id).risk_level)
                    else:
                        with self.subTest(route=route_name):
                            route(review, row_id)
                            self.assertEqual(
                                'high',
                                RiskAccount.get_by_id(row_id).risk_level)

    def test_default_value_is_classified_and_allowed_without_approval(self):
        events = []
        review = WriteReview(PROTECTED, observe=events.append)
        account = RiskAccount(risk_tag='tag', description='notes')

        self.assertNotIn('risk_level', account._write_review_explicit)
        account.save(write_review=review)

        self.assertEqual('low', RiskAccount.get_by_id(account.id).risk_level)
        finding = events[-1]
        self.assertTrue(finding.allowed)
        self.assertEqual('default', finding.origin)
        self.assertEqual('model_default', finding.source_detail)
        self.assertEqual('default_value_allowed', finding.code)

    def test_explicit_default_looking_value_requires_approval(self):
        review = WriteReview(PROTECTED)
        account = RiskAccount(risk_level='low')

        self.assertIn('risk_level', account._write_review_explicit)
        with self.assertRaises(WriteReviewError) as ctx:
            account.save(write_review=review)
        self.assertEqual('explicit', ctx.exception.reasons[0]['origin'])
        self.assertEqual(0, RiskAccount.select().count())

    def test_operations_can_change_description_without_risk_approval(self):
        self.create_account(row_id=1, description='old description')
        review = WriteReview(PROTECTED)

        (RiskAccount.update(description='batch description')
         .where(RiskAccount.risk_tag == 'third-party-tag')
         .write_review(review)
         .execute())
        self.assertEqual(
            'batch description', RiskAccount.get_by_id(1).description)

        account = RiskAccount.get_by_id(1)
        account.description = 'save-only description'
        account.save(only=['description'], write_review=review)
        saved = RiskAccount.get_by_id(1)
        self.assertEqual('save-only description', saved.description)
        self.assertEqual('low', saved.risk_level)

    def test_expression_old_value_and_dynamic_alias_resolve_same_identity(self):
        self.create_account(row_id=1)
        review = WriteReview(PROTECTED)

        expression_query = (
            RiskAccount.update(risk_level=RISK_FIELD + '_x')
            .where(RiskAccount.id == 1))
        report = review.inspect(expression_query)
        finding = report.violations[0]
        self.assertEqual('expression_old_value', finding.origin)
        self.assertEqual('old_column_reference', finding.source_detail)
        self.assertIn('RiskAccount.risk_level', finding.references)
        self.assertIn('risk_level', finding.expression)

        with self.assertRaises(WriteReviewError):
            expression_query.write_review(review).execute()
        self.assertEqual('low', RiskAccount.get_by_id(1).risk_level)

        approved = WriteReview(
            PROTECTED,
            approval=WriteApproval(approver='supervisor', ticket='EXPR-1',
                                   fields=[RISK_FIELD]))
        (RiskAccount.update(risk_level=RISK_FIELD + '_x')
         .where(RiskAccount.id == 1)
         .write_review(approved)
         .execute())
        self.assertEqual('low_x', RiskAccount.get_by_id(1).risk_level)

        alias = RiskAccount.alias('risk_alias')
        aliased_expression = (
            RiskAccount.update(risk_level=alias.risk_level)
            .where(RiskAccount.id == 1))
        alias_report = review.inspect(aliased_expression)
        alias_finding = alias_report.violations[0]
        self.assertEqual('RiskAccount.risk_level', alias_finding.identity)
        self.assertIn('RiskAccount.risk_level', alias_finding.references)

        aliased_target = RiskAccount.update({alias.risk_level: 'alias-high'})
        target_report = review.inspect(aliased_target)
        self.assertEqual(
            'RiskAccount.risk_level', target_report.violations[0].identity)

    def test_conflict_update_and_preserve_are_classified(self):
        review = WriteReview(PROTECTED)
        query = (
            RiskAccount.insert(id=1, risk_level='incoming')
            .on_conflict(
                conflict_target=[RiskAccount.id],
                update={RiskAccount.risk_level: EXCLUDED.risk_level}))
        report = review.inspect(query)
        conflict = next(f for f in report.findings
                       if f.phase == 'conflict_update')
        self.assertEqual('conflict_update', conflict.origin)
        self.assertEqual('excluded_reference', conflict.source_detail)
        self.assertIn('EXCLUDED.risk_level', conflict.references)

        preserve_query = (
            RiskAccount.insert(id=1, risk_level='preserved')
            .on_conflict(
                conflict_target=[RiskAccount.id],
                preserve=[RiskAccount.risk_level]))
        preserve_report = review.inspect(preserve_query)
        preserve = next(f for f in preserve_report.findings
                       if f.phase == 'conflict_preserve')
        self.assertEqual('conflict_update', preserve.origin)
        self.assertEqual('preserve_excluded', preserve.source_detail)

    def test_transaction_rolls_back_previous_batch_statement(self):
        self.create_account(row_id=1, description='original')
        review = WriteReview(PROTECTED)

        with self.assertRaises(WriteReviewError):
            with db.atomic():
                RiskAccount.update(description='candidate')                     .where(RiskAccount.id == 1).execute()
                RiskAccount.update(risk_level='high')                     .where(RiskAccount.id == 1)                     .write_review(review).execute()

        account = RiskAccount.get_by_id(1)
        self.assertEqual('original', account.description)
        self.assertEqual('low', account.risk_level)

    def test_multirow_batch_reports_every_row_before_execution(self):
        rows = [
            {'id': 1, 'risk_tag': 'tag', 'description': 'one',
             'risk_level': 'high'},
            {'id': 2, 'risk_tag': 'tag', 'description': 'two',
             'risk_level': 'critical'},
        ]
        query = RiskAccount.insert_many(rows)
        review = WriteReview(PROTECTED)
        report = review.inspect(query)

        self.assertFalse(report.allowed)
        row_indexes = {
            finding.row_index for finding in report.violations
            if finding.phase == 'insert_values'}
        self.assertEqual({0, 1}, row_indexes)

        with self.assertRaises(WriteReviewError):
            query.write_review(review).execute()
        self.assertEqual(0, RiskAccount.select().count())

    def test_context_and_database_review_activation(self):
        self.create_account(row_id=1)
        review = WriteReview(PROTECTED)

        with review:
            with self.assertRaises(WriteReviewError):
                RiskAccount.update(risk_level='context-high')                     .where(RiskAccount.id == 1).execute()
        self.assertEqual('low', RiskAccount.get_by_id(1).risk_level)

        db.write_review = review
        with self.assertRaises(WriteReviewError):
            RiskAccount.update(risk_level='db-high')                 .where(RiskAccount.id == 1).execute()
        self.assertEqual('low', RiskAccount.get_by_id(1).risk_level)
        db.write_review = None

        audit_only = WriteReview(PROTECTED, require_approval=False)
        (RiskAccount.update(description='audited-note')
         .where(RiskAccount.id == 1)
         .write_review(audit_only)
         .execute())
        self.assertEqual('audited-note',
                         RiskAccount.get_by_id(1).description)

        keyword_query = RiskAccount.update(risk_level='execute-keyword') \
            .where(RiskAccount.id == 1)
        with self.assertRaises(WriteReviewError):
            keyword_query.execute(review=review)
        self.assertEqual('low', RiskAccount.get_by_id(1).risk_level)

        self.assertIs(WriteReviewer, WriteReview)
        self.assertTrue(callable(write_review))

    def test_save_approval_entry_accepts_signed_approval(self):
        self.create_account(row_id=1)
        approval = WriteApproval(
            approver='supervisor', ticket='SAVE-SIGN-1',
            fields=[RISK_FIELD])
        account = RiskAccount.get_by_id(1)
        account.risk_level = 'approved-level'
        account.save(approval=approval)
        self.assertEqual(
            'approved-level', RiskAccount.get_by_id(1).risk_level)

    def test_without_review_keeps_original_write_behavior(self):
        self.create_account(row_id=1)
        RiskAccount.update(description='operations-note')             .where(RiskAccount.id == 1).execute()
        self.assertEqual(
            'operations-note', RiskAccount.get_by_id(1).description)


if __name__ == '__main__':
    unittest.main()
