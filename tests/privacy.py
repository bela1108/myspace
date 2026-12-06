import datetime

from peewee import BooleanField
from peewee import CharField
from peewee import CompositeKey
from peewee import DateField
from peewee import ForeignKeyField
from peewee import fn

from playhouse.privacy import public_group_counts
from .base import ModelTestCase
from .base import get_in_memory_db
from .base import TestModel


class ArchiveGroup(TestModel):
    month = CharField()
    category = CharField()
    visible = BooleanField(default=True)


class ProtectedObject(TestModel):
    group = ForeignKeyField(ArchiveGroup, backref='objects')
    reference = CharField()


class ArchiveRecord(TestModel):
    protected_object = ForeignKeyField(ProtectedObject, backref='records')
    published_on = DateField()
    archived = BooleanField(default=False)


class TestPublicGroupCounts(ModelTestCase):
    database = get_in_memory_db()
    requires = [ArchiveGroup, ProtectedObject, ArchiveRecord]

    def setUp(self):
        super(TestPublicGroupCounts, self).setUp()
        self._create_data()

    def _create_group(self, month, category, object_count, record_count,
                      visible=True):
        group = ArchiveGroup.create(month=month, category=category,
                                    visible=visible)
        for object_index in range(object_count):
            protected_object = ProtectedObject.create(
                group=group,
                reference='%s-%s-%s' % (month, category, object_index))
            for _ in range(record_count):
                ArchiveRecord.create(
                    protected_object=protected_object,
                    published_on=datetime.date(2026, 1, 15))
        return group

    def _create_data(self):
        self.small_group = self._create_group('2026-01', 'red', 1, 3)
        self.safe_group = self._create_group('2026-01', 'blue', 2, 2)
        self.other_safe_group = self._create_group('2026-02', 'blue', 2, 1)
        self.hidden_group = self._create_group('2026-02', 'red', 2, 1,
                                                visible=False)

    def _source_query(self):
        return (ArchiveGroup
                .select(ArchiveGroup.month, ArchiveGroup.category,
                        ArchiveRecord, ProtectedObject)
                .join(ProtectedObject)
                .join(ArchiveRecord)
                .where((ArchiveGroup.visible == True) &
                       (ArchiveRecord.archived == False))
                .group_by(ArchiveGroup.month, ArchiveGroup.category))

    def test_counts_distinct_objects_and_hides_small_groups(self):
        publication = public_group_counts(self._source_query(),
                                          ProtectedObject,
                                          minimum_sample=2)

        self.assertEqual([row for row in publication.groups.tuples()], [
            ('2026-01', 'blue', 2),
            ('2026-02', 'blue', 2),
        ])

    def test_filters_apply_to_protected_counts(self):
        filtered_objects = ProtectedObject.select().where(
            ProtectedObject.group == self.safe_group)
        (ArchiveRecord
         .update(archived=True)
         .where(ArchiveRecord.protected_object.in_(filtered_objects))
         ).execute()

        publication = public_group_counts(self._source_query(),
                                          ProtectedObject,
                                          minimum_sample=2)

        self.assertEqual([row for row in publication.groups.tuples()], [
            ('2026-02', 'blue', 2),
        ])

    def test_total_uses_safe_public_rows_only(self):
        publication = public_group_counts(self._source_query(),
                                          ProtectedObject,
                                          minimum_sample=2)

        self.assertEqual(publication.total.scalar(), 4)
        audit_total = sum(row[2] for row in publication.audit.tuples())
        self.assertEqual(audit_total, 5)
        self.assertNotEqual(publication.total.scalar(), audit_total)

    def test_default_contract_hides_all_small_groups(self):
        publication = public_group_counts(self._source_query(),
                                          ProtectedObject)

        self.assertEqual(list(publication.groups.tuples()), [])
        self.assertEqual(publication.total.scalar(), 0)
        self.assertEqual(len(list(publication.audit.tuples())), 3)

    def test_audit_query_keeps_real_source_rows(self):
        publication = public_group_counts(self._source_query(),
                                          ProtectedObject,
                                          minimum_sample=2)

        audit_rows = [(row[0], row[1], row[2], row[3])
                      for row in publication.audit.tuples()]
        self.assertEqual(audit_rows, [
            ('2026-01', 'blue', 2, 4),
            ('2026-01', 'red', 1, 3),
            ('2026-02', 'blue', 2, 2),
        ])
        self.assertTrue(publication.groups.sql()[0].startswith('SELECT'))
        self.assertNotIn('red', publication.groups.sql()[0])

    def test_builder_does_not_mutate_source_query(self):
        source = self._source_query()
        original_sql = source.sql()[0]

        public_group_counts(source, ProtectedObject, minimum_sample=2)

        self.assertEqual(source.sql()[0], original_sql)
        self.assertEqual(source._returning[0], ArchiveGroup.month)

    def test_rejects_ungrouped_model_query(self):
        with self.assertRaises(ValueError):
            public_group_counts(ArchiveGroup.select(), ProtectedObject)

    def test_rejects_invalid_minimum_sample(self):
        with self.assertRaises(ValueError):
            public_group_counts(self._source_query(), ProtectedObject,
                                minimum_sample=0)

    def test_rejects_invalid_count_aliases(self):
        with self.assertRaises(ValueError):
            public_group_counts(self._source_query(), ProtectedObject,
                                count_alias='')

    def test_rejects_count_alias_matching_group_alias(self):
        with self.assertRaises(ValueError):
            public_group_counts(self._source_query(), ProtectedObject,
                                count_alias='month')

    def test_rejects_limited_source_query(self):
        with self.assertRaises(ValueError):
            public_group_counts(self._source_query().limit(1),
                                ProtectedObject)

    def test_rejects_duplicate_group_aliases(self):
        query = (ArchiveGroup
                 .select(ArchiveGroup.month.alias('period'),
                         ArchiveGroup.category.alias('period'))
                 .join(ProtectedObject)
                 .join(ArchiveRecord)
                 .group_by(ArchiveGroup.month.alias('period'),
                           ArchiveGroup.category.alias('period')))

        with self.assertRaises(ValueError):
            public_group_counts(query, ProtectedObject)

    def test_requires_alias_for_expression_grouping(self):
        month_expression = fn.strftime('%Y-%m', ArchiveRecord.published_on)
        query = (ArchiveGroup
                 .select(month_expression,
                         ArchiveGroup.category,
                         ArchiveRecord, ProtectedObject)
                 .join(ProtectedObject)
                 .join(ArchiveRecord)
                 .group_by(month_expression, ArchiveGroup.category))

        with self.assertRaises(ValueError):
            public_group_counts(query, ProtectedObject)

    def test_expression_grouping_uses_outer_aliases(self):
        self.database.drop_tables([ArchiveRecord, ProtectedObject,
                                   ArchiveGroup])
        self.database.create_tables([ArchiveGroup, ProtectedObject,
                                     ArchiveRecord])
        groups = [
            ('2026-01', 'red', 1, 3),
            ('2026-01', 'blue', 2, 2),
            ('2026-02', 'blue', 2, 1),
        ]
        for month, category, object_count, record_count in groups:
            group = ArchiveGroup.create(month=month, category=category)
            for _ in range(object_count):
                protected_object = ProtectedObject.create(
                    group=group, reference='%s-%s' % (month, category))
                for _ in range(record_count):
                    ArchiveRecord.create(
                        protected_object=protected_object,
                        published_on=datetime.date(int(month[:4]),
                                                   int(month[5:]), 15))

        month_expression = fn.strftime('%Y-%m', ArchiveRecord.published_on)
        month = month_expression.alias('month')
        query = (ArchiveGroup
                 .select(month, ArchiveGroup.category,
                         ArchiveRecord, ProtectedObject)
                 .join(ProtectedObject)
                 .join(ArchiveRecord)
                 .group_by(month_expression, ArchiveGroup.category))

        publication = public_group_counts(query, ProtectedObject,
                                          minimum_sample=2)

        self.assertEqual([row for row in publication.groups.tuples()], [
            ('2026-01', 'blue', 2),
            ('2026-02', 'blue', 2),
        ])

    def test_rejects_model_without_primary_key(self):
        class NoPrimaryKey(TestModel):
            label = CharField()
            class Meta:
                primary_key = False

        query = NoPrimaryKey.select().group_by(NoPrimaryKey.label)

        with self.assertRaises(ValueError):
            public_group_counts(query, NoPrimaryKey)

    def test_rejects_object_model_missing_from_query(self):
        class OtherObject(TestModel):
            name = CharField()

        with self.assertRaises(ValueError):
            public_group_counts(self._source_query(), OtherObject)

    def test_accepts_aliased_object_model(self):
        ObjectAlias = ProtectedObject.alias('po')
        query = (ArchiveGroup
                 .select(ArchiveGroup.month, ArchiveGroup.category,
                         ArchiveRecord, ObjectAlias)
                 .join(ObjectAlias)
                 .join(ArchiveRecord, on=(
                     ArchiveRecord.protected_object == ObjectAlias.id))
                 .where(ArchiveGroup.visible == True)
                 .group_by(ArchiveGroup.month, ArchiveGroup.category))

        publication = public_group_counts(query, ProtectedObject,
                                          minimum_sample=2)

        self.assertEqual([row for row in publication.groups.tuples()], [
            ('2026-01', 'blue', 2),
            ('2026-02', 'blue', 2),
        ])

    def test_rejects_multiple_aliases_for_object_model(self):
        first_alias = ProtectedObject.alias('first_object')
        second_alias = ProtectedObject.alias('second_object')
        query = (ArchiveGroup
                 .select(ArchiveGroup.month, ArchiveGroup.category,
                         first_alias, second_alias)
                 .join(first_alias)
                 .join(second_alias,
                         on=(second_alias.group == ArchiveGroup.id))
                 .group_by(ArchiveGroup.month, ArchiveGroup.category))

        with self.assertRaises(ValueError):
            public_group_counts(query, ProtectedObject)

    def test_composite_primary_key_counts_real_objects(self):
        class CompositeObject(TestModel):
            group = ForeignKeyField(ArchiveGroup)
            partition = CharField()
            reference = CharField()

            class Meta:
                primary_key = CompositeKey('group', 'partition',
                                           'reference')

        class CompositeRecord(TestModel):
            object_group = ForeignKeyField(ArchiveGroup)
            object_partition = CharField()
            object_reference = CharField()

        models = [CompositeObject, CompositeRecord]
        with self.database.bind_ctx(models, False, False):
            self.database.create_tables(models)
            try:
                groups = [
                    (self.small_group, 1, 3),
                    (self.safe_group, 2, 2),
                    (self.other_safe_group, 2, 1),
                ]
                for group, object_count, record_count in groups:
                    for partition in range(object_count):
                        protected_object = CompositeObject.create(
                            group=group,
                            partition=str(partition),
                            reference='one')
                        for _ in range(record_count):
                            CompositeRecord.create(
                                object_group=protected_object.group,
                                object_partition=protected_object.partition,
                                object_reference=protected_object.reference)

                query = (ArchiveGroup
                         .select(ArchiveGroup.month, ArchiveGroup.category,
                                 CompositeRecord, CompositeObject)
                         .join(CompositeObject)
                         .join(CompositeRecord, on=(
                             (CompositeRecord.object_group ==
                              CompositeObject.group) &
                             (CompositeRecord.object_partition ==
                              CompositeObject.partition) &
                             (CompositeRecord.object_reference ==
                              CompositeObject.reference)))
                         .where(ArchiveGroup.visible == True)
                         .group_by(ArchiveGroup.month,
                                   ArchiveGroup.category))

                publication = public_group_counts(query, CompositeObject,
                                                   minimum_sample=2)

                self.assertEqual(
                    [row for row in publication.groups.tuples()], [
                        ('2026-01', 'blue', 2),
                        ('2026-02', 'blue', 2),
                    ])
                small_audit = [row for row in publication.audit.tuples()
                               if row[0] == '2026-01' and row[1] == 'red']
                self.assertEqual(small_audit,
                                 [('2026-01', 'red', 1, 3)])
            finally:
                self.database.drop_tables(models)
