# -*- coding: utf-8 -*-

from __future__ import absolute_import

import unittest

from filetype.snapshot import (
    DECISION_RECLASSIFIED,
    DECISION_RELOADED,
    DECISION_RETAINED_POLICY,
    DECISION_RULE_REVOKED,
    REASON_RECLASSIFIED,
    REASON_RELOADED,
    REASON_REVOKED,
    REQUEST_IN_FLIGHT,
    REQUEST_PENDING,
    Classification,
    ComplianceDecision,
    MatcherRegistry,
    MatchingSnapshot,
    MigrationRecord,
    RuleEntry,
)


class FakeMatcher(object):
    def __init__(self, rule_id, mime, extension, marker, version=1):
        self.rule_id = rule_id
        self.version = version
        self.mime = mime
        self.extension = extension
        self.marker = bytes(marker)

    def match(self, buf):
        return bytes(buf).startswith(self.marker)


class MutableFakeMatcher(FakeMatcher):
    pass


class TestMatchingSnapshot(unittest.TestCase):
    def test_in_flight_request_requires_selected_generation(self):
        registry = MatcherRegistry()
        registry.load_snapshot([
            FakeMatcher('rule', 'application/x-rule', 'rule', b'RULE')
        ])

        self.assertRaises(
            ValueError,
            registry.resolve_request,
            b'RULE-DATA',
            REQUEST_IN_FLIGHT,
        )

    def test_record_types_are_immutable(self):
        self.assertRaises(
            AttributeError,
            setattr,
            RuleEntry('rule', 1, 'mime', 'ext', object()),
            'version',
            2,
        )
        self.assertRaises(
            AttributeError,
            setattr,
            Classification(1, 'rule', 1, 'mime', 'ext', True),
            'mime',
            'other',
        )
        self.assertRaises(
            AttributeError,
            setattr,
            MigrationRecord(2, 'revoked', 'rule', None, None),
            'reason',
            'reloaded',
        )
        self.assertRaises(
            AttributeError,
            setattr,
            ComplianceDecision(
                REQUEST_PENDING, 2, None, None, None, None, False, 'revoked'
            ),
            'matched',
            True,
        )

    def test_immutable_snapshot_preserves_approved_rule_order(self):
        alpha = FakeMatcher(
            'alpha', 'application/x-alpha', 'alpha', b'ALPHA'
        )
        beta = FakeMatcher('beta', 'application/x-beta', 'beta', b'BETA')
        matchers = [alpha, beta]

        snapshot = MatchingSnapshot(1, matchers, approved=True)
        matchers.insert(0, beta)

        self.assertEqual(snapshot.rule_ids, ('alpha', 'beta'))
        self.assertEqual(snapshot.rules[0].rule_id, 'alpha')
        self.assertRaises(AttributeError, setattr, snapshot, 'generation', 2)
        self.assertRaises(AttributeError, setattr, snapshot, '_generation', 2)

    def test_snapshot_freezes_matcher_declarations(self):
        matcher = MutableFakeMatcher(
            'mutable-rule', 'application/x-before', 'before', b'BEFORE'
        )
        snapshot = MatchingSnapshot(1, [matcher])

        matcher.mime = 'application/x-after'
        matcher.extension = 'after'

        entry = snapshot.get_rule('mutable-rule')
        self.assertEqual(entry.mime, 'application/x-before')
        self.assertEqual(entry.extension, 'before')
        self.assertEqual(entry.matcher.mime, 'application/x-before')
        self.assertEqual(entry.matcher.extension, 'before')
        self.assertRaises(
            AttributeError, setattr, entry.matcher, 'mime', 'application/x-bad'
        )

    def test_unapproved_matchers_cannot_be_snapshotted(self):
        matcher = FakeMatcher(
            'alpha', 'application/x-alpha', 'alpha', b'ALPHA'
        )

        self.assertRaises(
            ValueError, MatchingSnapshot, 1, [matcher], False
        )


class TestMatcherRegistry(unittest.TestCase):
    def test_reload_preserves_in_flight_and_reloads_pending_decision(self):
        attachment = bytearray(b'CONFLICTING-ATTACHMENT')
        first = FakeMatcher(
            'local-format', 'application/x-local', 'loc', attachment[:8], 1
        )
        reloaded = FakeMatcher(
            'local-format', 'application/x-local', 'loc', attachment[:8], 2
        )

        registry = MatcherRegistry()
        first_snapshot, first_records = registry.load_snapshot([first])
        second_snapshot, migration = registry.load_snapshot([reloaded])

        original = registry.classify(attachment, first_snapshot.generation)
        current = registry.classify(attachment, second_snapshot.generation)

        self.assertEqual(
            [(record.rule_id, record.reason) for record in first_records],
            [('local-format', 'added')],
        )
        self.assertEqual(
            [(record.rule_id, record.reason) for record in migration],
            [('local-format', REASON_RELOADED)],
        )
        self.assertEqual(original.rule_id, 'local-format')
        self.assertEqual(original.version, 1)
        self.assertEqual(current.rule_id, 'local-format')
        self.assertEqual(current.version, 2)

        in_flight = registry.resolve_in_flight(
            attachment, first_snapshot.generation
        )
        pending = registry.resolve_pending(
            attachment, first_snapshot.generation
        )

        self.assertEqual(in_flight.request_state, REQUEST_IN_FLIGHT)
        self.assertEqual(in_flight.reason, DECISION_RETAINED_POLICY)
        self.assertEqual(in_flight.generation, first_snapshot.generation)
        self.assertEqual(in_flight.version, 1)
        self.assertEqual(pending.request_state, REQUEST_PENDING)
        self.assertEqual(pending.reason, DECISION_RELOADED)
        self.assertEqual(pending.generation, second_snapshot.generation)
        self.assertEqual(pending.version, 2)

    def test_conflicting_matcher_reclassifies_pending_but_kept_in_flight(self):
        attachment = b'CONFLICTING-ATTACHMENT'
        alpha = FakeMatcher(
            'format-rule', 'application/x-alpha', 'alpha', b'CONFLICT', 1
        )
        beta = FakeMatcher(
            'format-rule', 'application/x-beta', 'beta', b'CONFLICT', 2
        )

        registry = MatcherRegistry()
        first_snapshot, _ = registry.load_snapshot([alpha])
        second_snapshot, migration = registry.load_snapshot([beta])

        in_flight = registry.resolve_in_flight(
            attachment, first_snapshot.generation
        )
        pending = registry.resolve_pending(
            attachment, first_snapshot.generation
        )

        self.assertEqual(
            [(record.rule_id, record.reason) for record in migration],
            [('format-rule', REASON_RECLASSIFIED)],
        )
        self.assertEqual(in_flight.request_state, REQUEST_IN_FLIGHT)
        self.assertEqual(in_flight.reason, DECISION_RETAINED_POLICY)
        self.assertEqual(in_flight.generation, first_snapshot.generation)
        self.assertEqual(in_flight.mime, 'application/x-alpha')
        self.assertEqual(pending.request_state, REQUEST_PENDING)
        self.assertEqual(pending.reason, DECISION_RECLASSIFIED)
        self.assertEqual(pending.generation, second_snapshot.generation)
        self.assertEqual(pending.mime, 'application/x-beta')

    def test_revoked_rule_is_retained_in_flight_and_marked_for_pending(self):
        attachment = b'REVOKED-ATTACHMENT'
        revoked = FakeMatcher(
            'revoked-rule', 'application/x-revoked', 'rev', b'REVOKED', 1
        )
        other = FakeMatcher(
            'other-rule', 'application/x-other', 'other', b'OTHER', 1
        )

        registry = MatcherRegistry()
        first_snapshot, _ = registry.load_snapshot([revoked])
        second_snapshot, migration = registry.load_snapshot([other])

        in_flight = registry.resolve_in_flight(
            attachment, first_snapshot.generation
        )
        pending = registry.resolve_pending(
            attachment, first_snapshot.generation
        )

        self.assertEqual(
            [(record.rule_id, record.reason) for record in migration],
            [('other-rule', 'added'), ('revoked-rule', REASON_REVOKED)],
        )
        self.assertEqual(in_flight.reason, DECISION_RETAINED_POLICY)
        self.assertEqual(in_flight.rule_id, 'revoked-rule')
        self.assertEqual(pending.generation, second_snapshot.generation)
        self.assertFalse(pending.matched)
        self.assertEqual(pending.reason, DECISION_RULE_REVOKED)

    def test_revoked_rule_replaced_by_another_match_is_marked_revoked(self):
        attachment = b'SHARED-ATTACHMENT'
        revoked = FakeMatcher(
            'revoked-rule', 'application/x-revoked', 'rev', b'SHARED', 1
        )
        replacement = FakeMatcher(
            'replacement-rule', 'application/x-new', 'new', b'SHARED', 1
        )

        registry = MatcherRegistry()
        first_snapshot, _ = registry.load_snapshot([revoked])
        second_snapshot, _ = registry.load_snapshot([replacement])

        pending = registry.resolve_pending(
            attachment, first_snapshot.generation
        )

        self.assertEqual(pending.generation, second_snapshot.generation)
        self.assertTrue(pending.matched)
        self.assertEqual(pending.rule_id, 'replacement-rule')
        self.assertEqual(pending.reason, DECISION_RULE_REVOKED)


if __name__ == '__main__':
    unittest.main()
