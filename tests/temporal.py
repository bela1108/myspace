from peewee import *

from playhouse.temporal import TemporalRange
from playhouse.temporal import TemporalVisibility

from .base import DatabaseTestCase
from .base import get_in_memory_db


class TemporalModel(Model):
    class Meta:
        legacy_table_names = False


class Customer(TemporalModel):
    name = TextField()


class MaterialVersion(TemporalModel):
    customer = ForeignKeyField(Customer, backref='material_versions')
    title = TextField()
    valid_from = IntegerField()
    valid_to = IntegerField(null=True)


class AuthorizationVersion(TemporalModel):
    customer = ForeignKeyField(Customer)
    is_allowed = BooleanField()
    valid_from = IntegerField()
    valid_to = IntegerField(null=True)


class TemporalVisibilityTestCase(DatabaseTestCase):
    database = get_in_memory_db()
    models = [Customer, MaterialVersion, AuthorizationVersion]

    def setUp(self):
        super(TemporalVisibilityTestCase, self).setUp()
        self.bound_models = self.database.bind_ctx(self.models, False, False)
        self.bound_models.__enter__()
        self.database.create_tables(self.models)

        alice = Customer.create(name='alice')
        bob = Customer.create(name='bob')
        carol = Customer.create(name='carol')

        MaterialVersion.create(
            customer=alice, title='alice-v1', valid_from=1, valid_to=5)
        MaterialVersion.create(
            customer=alice, title='alice-v2', valid_from=5, valid_to=None)
        MaterialVersion.create(
            customer=bob, title='bob-only', valid_from=1, valid_to=None)
        MaterialVersion.create(
            customer=carol, title='carol-current', valid_from=1,
            valid_to=None)

        AuthorizationVersion.create(
            customer=alice, is_allowed=True, valid_from=1, valid_to=3)
        AuthorizationVersion.create(
            customer=alice, is_allowed=False, valid_from=3, valid_to=7)
        AuthorizationVersion.create(
            customer=alice, is_allowed=True, valid_from=7, valid_to=None)
        AuthorizationVersion.create(
            customer=carol, is_allowed=True, valid_from=1, valid_to=None)

        self.visibility = TemporalVisibility(
            TemporalRange(MaterialVersion, MaterialVersion.valid_from,
                          MaterialVersion.valid_to),
            TemporalRange(AuthorizationVersion,
                          AuthorizationVersion.valid_from,
                          AuthorizationVersion.valid_to),
            'customer_id',
            lambda authorization: authorization.is_allowed)

    def tearDown(self):
        self.database.drop_tables(self.models)
        self.bound_models.__exit__(None, None, None)
        super(TemporalVisibilityTestCase, self).tearDown()

    def visible_titles(self, as_of):
        query = self.visibility.apply(MaterialVersion.select(), as_of)
        return set(query.select(MaterialVersion.title).scalars())

    def test_historical_visibility_uses_separate_versions(self):
        self.assertEqual(self.visible_titles(2), {'alice-v1', 'carol-current'})
        self.assertEqual(self.visible_titles(5), {'carol-current'})
        self.assertEqual(self.visible_titles(8), {'alice-v2', 'carol-current'})

    def test_null_authorization_uses_configured_default(self):
        visibility = TemporalVisibility(
            self.visibility.data,
            self.visibility.authorization,
            self.visibility.key,
            self.visibility.authorized,
            null_default=True)
        query = visibility.apply(MaterialVersion.select(), 5)
        self.assertEqual(
            set(query.select(MaterialVersion.title).scalars()), {
            'bob-only',
            'carol-current',
        })

    def test_temporal_range_accepts_open_ended_authorization(self):
        query = self.visibility.apply(MaterialVersion.select(), 8)
        self.assertEqual(
            set(query.select(MaterialVersion.title).scalars()),
            {'alice-v2', 'carol-current'})

    def test_authorization_and_data_keys_can_have_different_names(self):
        visibility = TemporalVisibility(
            self.visibility.data,
            self.visibility.authorization,
            (('customer_id', 'customer_id'),),
            self.visibility.authorized)
        query = visibility.apply(MaterialVersion.select(), 2)
        self.assertEqual(
            set(query.select(MaterialVersion.title).scalars()),
            {'alice-v1', 'carol-current'})

    def test_outer_joins_keep_customers_without_visible_material(self):
        visible_material = self.visibility.subquery(5).alias(
            'visible_material')
        query = (Customer
                 .select(Customer,
                         visible_material.c.id,
                         visible_material.c.customer_id,
                         visible_material.c.title,
                         visible_material.c.valid_from,
                         visible_material.c.valid_to)
                 .join(visible_material, JOIN.LEFT_OUTER,
                       on=(visible_material.c.customer_id == Customer.id),
                       attr='material_versions')
                 .order_by(Customer.name))

        rows = [(customer.name,
                 customer.material_versions.title
                 if customer.material_versions else None)
                for customer in list(query)]
        self.assertEqual(rows, [
            ('alice', None),
            ('bob', None),
            ('carol', 'carol-current'),
        ])

    def test_prefetch_uses_visible_subquery(self):
        customers = Customer.select().order_by(Customer.name)
        materials = self.visibility.subquery(2).order_by(MaterialVersion.title)
        for prefetch_type in (PREFETCH_TYPE.WHERE, PREFETCH_TYPE.JOIN):
            result = prefetch(customers, materials,
                              prefetch_type=prefetch_type)
            self.assertEqual([
                (customer.name,
                 [material.title for material in customer.material_versions])
                for customer in result], [
                ('alice', ['alice-v1']),
                ('bob', []),
                ('carol', ['carol-current']),
            ])

    def test_set_queries_apply_the_same_visibility_expression(self):
        first = self.visibility.apply(
            MaterialVersion.select().where(MaterialVersion.title == 'alice-v1'),
            2)
        second = self.visibility.apply(
            MaterialVersion.select().where(
                MaterialVersion.title == 'carol-current'),
            2)
        combined = (first.select(MaterialVersion.title) |
                    second.select(MaterialVersion.title))
        self.assertEqual(set(combined.scalars()), {
            'alice-v1',
            'carol-current',
        })

    def test_pagination_count_and_item_reads_agree(self):
        page = (self.visibility.apply(MaterialVersion.select(), 2)
                .order_by(MaterialVersion.title).paginate(1, 1))

        self.assertEqual(page.count(clear_limit=True), 2)
        self.assertEqual([material.title for material in page], ['alice-v1'])
        next_page = (self.visibility.apply(MaterialVersion.select(), 2)
                     .order_by(MaterialVersion.title).paginate(2, 1))
        self.assertEqual(
            [material.title for material in next_page][0],
            'carol-current')
