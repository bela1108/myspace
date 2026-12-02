"""
Tests for the independent legal-case evidence projection (playhouse.evidence).

Scenarios covered:
* same display name shared by two people with two distinct cases;
* closing only one account keeps the two attributions distinguishable;
* personal fields are erased and never exposed by the case read model;
* incomplete historical data is distinguished from lawful account closure;
* legacy archive rows lacking the newer columns/relation stay verifiable;
* the read query's trace/join depth is bounded.
"""
import unittest

from peewee import *

from playhouse.evidence import (
    EventEvidence,
    EvidenceStore,
    IdentitySnapshot,
    LegalCase,
    LiveEvent,
    STATE_ACCOUNT_CLOSED,
    STATE_INCOMPLETE,
    STATE_LEGACY,
    STATE_LIVE,
    UserProfile,
)


class EvidenceProjectionTestCase(unittest.TestCase):
    def setUp(self):
        self.database = SqliteDatabase(':memory:')
        self.database.connect()
        self.store = EvidenceStore(self.database)
        self.store.create_tables()
        self.clock = 1000

    def tearDown(self):
        self.store.drop_tables()
        self.database.close()

    def tick(self):
        self.clock += 1
        return self.clock

    def make_user(self, name, email, national_id):
        return UserProfile.create(display_name=name, email=email,
                                  national_id=national_id,
                                  created_at=self.tick())

    def make_event(self, profile, event_type, payload='', complete=True):
        event = LiveEvent.create(actor=profile, event_type=event_type,
                                 occurred_at=self.tick(), payload=payload)
        return self.store.capture_event(event, self.tick(), complete=complete)

    # -- helpers for legacy archives ----------------------------------------

    def insert_legacy_identity(self, historical_id, name):
        # A row written by an archive version that had neither state nor
        # schema_version columns.
        self.database.execute_sql(
            'INSERT INTO identitysnapshot (historical_user_id, display_name, '
            'state, schema_version, captured_at, closed_at) VALUES '
            '(?, ?, NULL, NULL, ?, NULL)',
            (historical_id, name, self.tick()))
        return (IdentitySnapshot
                .select()
                .where(IdentitySnapshot.historical_user_id == historical_id)
                .get())

    def insert_legacy_event_without_relation(self, event_ref):
        # An evidence row predating the identity relation: the FK is left
        # NULL and schema_version is unknown.
        self.database.execute_sql(
            'INSERT INTO eventevidence (event_ref, identity_snapshot_id, '
            'event_type, occurred_at, detail, schema_version, captured_at) '
            'VALUES (?, NULL, ?, ?, ?, NULL, ?)',
            (event_ref, 'legacy_login', self.tick(), 'old payload',
             self.tick()))
        return (EventEvidence
                .select()
                .where(EventEvidence.event_ref == event_ref)
                .get())

    # -- tests ---------------------------------------------------------------

    def test_same_name_two_people_two_cases_stay_distinguishable(self):
        alice_a = self.make_user('Alice', 'a@example.test', 'ID-A')
        alice_b = self.make_user('Alice', 'b@example.test', 'ID-B')

        evidence_a = self.make_event(alice_a, 'login', 'from device A')
        evidence_b = self.make_event(alice_b, 'transfer', 'amount 10')

        case_a = self.store.open_case('CASE-A', self.tick())
        case_b = self.store.open_case('CASE-B', self.tick())
        self.store.link_case_event(case_a, evidence_a)
        self.store.link_case_event(case_b, evidence_b)

        rows_a = self.store.read_model.read_case('CASE-A')
        rows_b = self.store.read_model.read_case('CASE-B')
        self.assertEqual(len(rows_a), 1)
        self.assertEqual(len(rows_b), 1)

        attribution_a = rows_a[0]['attribution']
        attribution_b = rows_b[0]['attribution']
        # Same display name, but two historical identities kept apart.
        self.assertEqual(attribution_a['display_name'], 'Alice')
        self.assertEqual(attribution_b['display_name'], 'Alice')
        self.assertNotEqual(attribution_a['historical_user_id'],
                            attribution_b['historical_user_id'])
        self.assertEqual(attribution_a['historical_user_id'], alice_a.id)
        self.assertEqual(attribution_b['historical_user_id'], alice_b.id)
        self.assertEqual(attribution_a['state'], STATE_LIVE)

        snapshots = (IdentitySnapshot
                     .select()
                     .where(IdentitySnapshot.display_name == 'Alice')
                     .count())
        self.assertEqual(snapshots, 2)

    def test_close_one_of_two_same_name_accounts(self):
        alice_a = self.make_user('Alice', 'a@example.test', 'ID-A')
        alice_b = self.make_user('Alice', 'b@example.test', 'ID-B')
        evidence_a = self.make_event(alice_a, 'login', 'device A')
        evidence_b = self.make_event(alice_b, 'transfer', 'amount 10')

        case_a = self.store.open_case('CASE-A', self.tick())
        case_b = self.store.open_case('CASE-B', self.tick())
        self.store.link_case_event(case_a, evidence_a)
        self.store.link_case_event(case_b, evidence_b)

        self.store.close_account(alice_a.id, self.tick())

        # Live personal data for the closed user is gone; the other survives.
        self.assertEqual(UserProfile.select().count(), 1)
        self.assertEqual(UserProfile.get_by_id(alice_b.id).email,
                         'b@example.test')
        with self.assertRaises(UserProfile.DoesNotExist):
            UserProfile.get_by_id(alice_a.id)
        self.assertEqual(LiveEvent.select().count(), 1)

        # Evidence and case links are untouched by the erasure.
        self.assertEqual(EventEvidence.select().count(), 2)
        self.assertEqual(IdentitySnapshot.select().count(), 2)

        rows_a = self.store.read_model.read_case('CASE-A')
        rows_b = self.store.read_model.read_case('CASE-B')
        attribution_a = rows_a[0]['attribution']
        attribution_b = rows_b[0]['attribution']

        self.assertEqual(attribution_a['state'], STATE_ACCOUNT_CLOSED)
        self.assertEqual(attribution_b['state'], STATE_LIVE)
        self.assertNotEqual(attribution_a['historical_user_id'],
                            attribution_b['historical_user_id'])

        # No personal fields survive anywhere in a case record.
        for row in rows_a + rows_b:
            serialized = repr(row)
            self.assertNotIn('ID-A', serialized)
            self.assertNotIn('ID-B', serialized)
            self.assertNotIn('a@example.test', serialized)
            self.assertNotIn('b@example.test', serialized)
            self.assertNotIn('email', row)
            self.assertNotIn('national_id', row)
            self.assertNotIn('email', row['attribution'])
            self.assertNotIn('national_id', row['attribution'])

        snapshot_a = (IdentitySnapshot
                      .select()
                      .where(IdentitySnapshot.historical_user_id ==
                             alice_a.id)
                      .get())
        self.assertIsNotNone(snapshot_a.closed_at)
        self.assertFalse(hasattr(snapshot_a, 'email'))

    def test_incomplete_data_distinguished_from_closure(self):
        profile = self.make_user('Charlie', 'c@example.test', 'ID-C')
        evidence = self.make_event(profile, 'login', complete=False)
        case = self.store.open_case('CASE-C', self.tick())
        self.store.link_case_event(case, evidence)

        rows = self.store.read_model.read_case('CASE-C')
        self.assertEqual(rows[0]['attribution']['state'], STATE_INCOMPLETE)
        reason = rows[0]['attribution']['reason']
        self.assertIn('incomplete', reason)

        self.store.close_account(profile.id, self.tick())
        rows = self.store.read_model.read_case('CASE-C')
        self.assertEqual(rows[0]['attribution']['state'],
                         STATE_ACCOUNT_CLOSED)
        self.assertIn('closure', rows[0]['attribution']['reason'])

    def test_closure_reanchors_only_own_orphan_evidence(self):
        owner = self.make_user('Judy', 'judy@example.test', 'ID-J')
        other = self.make_user('Mallory', 'mallory@example.test', 'ID-M')
        owner_event = self.make_event(owner, 'login', complete=False)
        other_event = self.insert_legacy_event_without_relation('legacy-x')

        # Simulate an incomplete capture that never stored the relation.
        owner_event.identity_snapshot = None
        owner_event.save()

        self.store.close_account(owner.id, self.tick())

        owner_event = EventEvidence.get_by_id(owner_event.id)
        other_event = EventEvidence.get_by_id(other_event.id)
        self.assertEqual(owner_event.identity_snapshot.historical_user_id,
                         owner.id)
        self.assertEqual(owner_event.identity_snapshot.state,
                         STATE_ACCOUNT_CLOSED)
        self.assertIsNone(other_event.identity_snapshot)

    def test_closure_without_evidence_keeps_minimum_snapshot(self):
        profile = self.make_user('Nina', 'nina@example.test', 'ID-N')

        snapshot = self.store.close_account(profile.id, self.tick())

        self.assertEqual(UserProfile.select().count(), 0)
        self.assertEqual(snapshot.historical_user_id, profile.id)
        self.assertEqual(snapshot.display_name, 'Nina')
        self.assertEqual(snapshot.state, STATE_ACCOUNT_CLOSED)
        self.assertFalse(hasattr(snapshot, 'email'))
        self.assertEqual(EventEvidence.select().count(), 0)

    def test_legacy_archive_without_new_fields_is_verifiable(self):
        legacy_snapshot = self.insert_legacy_identity(901, 'Dana')
        legacy_event = self.insert_legacy_event_without_relation('legacy-1')
        case = self.store.open_case('CASE-OLD', self.tick())
        self.store.link_case_event(case, legacy_event)

        rows = self.store.read_model.read_case('CASE-OLD')
        self.assertEqual(len(rows), 1)
        record = rows[0]
        # Evidence facts remain inspectable despite the missing new fields.
        self.assertEqual(record['event_ref'], 'legacy-1')
        self.assertEqual(record['event_type'], 'legacy_login')
        self.assertEqual(record['detail'], 'old payload')
        self.assertIsNone(record['schema_version'])
        self.assertEqual(record['attribution']['state'], STATE_LEGACY)
        self.assertIsNone(record['attribution']['historical_user_id'])
        self.assertIsNone(record['attribution']['display_name'])

        # A legacy snapshot without a state column is also reported as legacy
        # rather than mislabelled as closed or incomplete.
        self.assertEqual(self.store.read_model._state_of(legacy_snapshot),
                         STATE_LEGACY)

    def test_legacy_identity_attached_to_evidence_stays_readable(self):
        legacy_snapshot = self.insert_legacy_identity(902, 'Erin')
        self.database.execute_sql(
            'INSERT INTO eventevidence (event_ref, identity_snapshot_id, '
            'event_type, occurred_at, detail, captured_at) VALUES '
            '(?, ?, ?, ?, ?, ?)',
            ('legacy-2', legacy_snapshot.id, 'legacy_payment', self.tick(),
             'old transfer', self.tick()))
        event = (EventEvidence
                 .select()
                 .where(EventEvidence.event_ref == 'legacy-2')
                 .get())
        case = self.store.open_case('CASE-OLD-2', self.tick())
        self.store.link_case_event(case, event)

        rows = self.store.read_model.read_case('CASE-OLD-2')
        attribution = rows[0]['attribution']
        self.assertEqual(attribution['state'], STATE_LEGACY)
        self.assertEqual(attribution['historical_user_id'], 902)
        self.assertEqual(attribution['display_name'], 'Erin')

    def test_trace_depth_is_bounded(self):
        profile = self.make_user('Kelly', 'kelly@example.test', 'ID-K')
        evidence = self.make_event(profile, 'login')
        case = self.store.open_case('CASE-K', self.tick())
        self.store.link_case_event(case, evidence)

        read_model = self.store.read_model
        with self.assertRaises(ValueError):
            read_model.read_case('CASE-K', trace_depth=2)

        # Depth zero exposes evidence facts but performs no identity hop.
        depth_zero = read_model.read_case('CASE-K', trace_depth=0)
        self.assertEqual(len(depth_zero), 1)
        self.assertNotIn('attribution', depth_zero[0])
        self.assertEqual(depth_zero[0]['event_ref'], evidence.event_ref)

        # Depth one is the single allowed identity hop.
        depth_one = read_model.read_case('CASE-K', trace_depth=1)
        self.assertEqual(depth_one[0]['attribution']['state'], STATE_LIVE)
        self.assertEqual(read_model.max_trace_depth, 1)

    def test_missing_state_column_in_legacy_table_is_supported(self):
        from unittest import mock

        profile = self.make_user('Ivy', 'i@example.test', 'ID-I')
        evidence = self.make_event(profile, 'login')
        snapshot = evidence.identity_snapshot
        with mock.patch.object(type(snapshot), 'state',
                               new_callable=mock.PropertyMock) as state_prop:
            state_prop.side_effect = OperationalError(
                                'no such column: state')
            self.assertEqual(self.store.read_model._state_of(snapshot),
                             STATE_LEGACY)
            self.assertIn('legacy',
                          self.store.read_model._reason_for(snapshot))

    def test_projection_is_atomic_and_independent(self):
        profile = self.make_user('Frank', 'f@example.test', 'ID-F')
        event = LiveEvent.create(actor=profile, event_type='login',
                                 occurred_at=self.tick(), payload='p')
        evidence = self.store.capture_event(event, self.tick())

        # Projection tables hold no personal columns.
        columns = {column.name for column in EventEvidence._meta.sorted_fields}
        self.assertNotIn('email', columns)
        self.assertNotIn('national_id', columns)

        case = self.store.open_case('CASE-F', self.tick())
        self.store.link_case_event(case, evidence)

        # A failure inside the closure transaction must roll the whole
        # operation back: profile and snapshot state stay consistent.
        with self.assertRaises(UserProfile.DoesNotExist):
            with self.database.atomic():
                self.store.close_account(profile.id, self.tick())
                raise UserProfile.DoesNotExist('force rollback')

        self.assertEqual(UserProfile.select().count(), 1)
        snapshot = (IdentitySnapshot
                    .select()
                    .where(IdentitySnapshot.historical_user_id == profile.id)
                    .get())
        self.assertEqual(snapshot.state, STATE_LIVE)
        self.assertIsNone(snapshot.closed_at)

    def test_case_links_survive_closure_and_remain_ordered(self):
        profile = self.make_user('Grace', 'g@example.test', 'ID-G')
        first = self.make_event(profile, 'login')
        second = self.make_event(profile, 'transfer')
        case = self.store.open_case('CASE-G', self.tick())
        self.store.link_case_event(case, first)
        self.store.link_case_event(case, second)

        self.store.close_account(profile.id, self.tick())
        rows = self.store.read_model.read_case('CASE-G')
        self.assertEqual([row['event_ref'] for row in rows],
                         ['evt-%s' % first.id, 'evt-%s' % second.id])
        self.assertTrue(all(
            row['attribution']['state'] == STATE_ACCOUNT_CLOSED
            for row in rows))
        self.assertEqual(LegalCase.get(LegalCase.case_no == 'CASE-G')
                         .links.count(), 2)

    def test_case_linked_evidence_is_restricted_from_deletion(self):
        self.database.execute_sql('PRAGMA foreign_keys = ON')
        profile = self.make_user('Leo', 'leo@example.test', 'ID-L')
        evidence = self.make_event(profile, 'login')
        case = self.store.open_case('CASE-L', self.tick())
        self.store.link_case_event(case, evidence)

        with self.assertRaises(IntegrityError):
            evidence.delete_instance()

        # Unlinked evidence is not protected by the case-link restriction.
        unlinked = self.make_event(profile, 'logout')
        unlinked.delete_instance()
        self.assertEqual(
            EventEvidence.select()
            .where(EventEvidence.event_ref == unlinked.event_ref)
            .count(),
            0)
