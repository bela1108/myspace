import unittest
from datetime import datetime, timedelta

from commit_order import (
    AuditEvent,
    CommitNotice,
    derive_order,
    format_report,
)

BASE = datetime(2026, 12, 7, 10, 0, 0)


def at(seconds):
    return BASE + timedelta(seconds=seconds)


class InvertedTimestampTests(unittest.TestCase):
    """Rule 3: app timestamps reversed, commit order provable ->
    the real effects are kept in commit order."""

    def setUp(self):
        self.grant = AuditEvent(
            "E1", "T1", at(5), "grant", "add employee to approval group"
        )
        self.revoke = AuditEvent(
            "E2", "T2", at(3), "revoke", "remove employee from approval group"
        )
        self.report = derive_order(
            [self.grant, self.revoke],
            [CommitNotice("T1", 101), CommitNotice("T2", 102)],
        )

    def test_commit_order_proven_despite_inversion(self):
        self.assertIn(("T1", "T2"), self.report.proven_pairs)
        self.assertEqual(self.report.confirmed_chain, ["T1", "T2"])

    def test_inversion_is_detected(self):
        self.assertIn(("T2", "T1"), self.report.timestamp_inversions)

    def test_real_effects_kept_in_commit_order(self):
        actions = [e.action for e in self.report.visible_effects]
        self.assertEqual(actions, ["grant", "revoke"])
        self.assertTrue(self.report.is_effect_proven("E1"))
        self.assertTrue(self.report.is_effect_proven("E2"))

    def test_no_pending_pairs_when_evidence_complete(self):
        self.assertEqual(self.report.pending_pairs, [])


class SharedTestimonyTests(unittest.TestCase):
    """Rule 1: several records in one transaction share a single
    completion notice."""

    def test_one_notice_covers_whole_transaction(self):
        events = [
            AuditEvent("E1a", "T1", at(1), "grant", "add to approval group"),
            AuditEvent("E1b", "T1", at(2), "grant", "add to archive readers"),
            AuditEvent("E2", "T2", at(3), "revoke", "remove from approval group"),
        ]
        report = derive_order(
            events,
            [CommitNotice("T1", 101), CommitNotice("T2", 102)],
        )
        visible_ids = [e.event_id for e in report.visible_effects]
        self.assertEqual(visible_ids, ["E1a", "E1b", "E2"])
        self.assertIn(("T1", "T2"), report.proven_pairs)
        self.assertEqual(report.pending_pairs, [])


class BrokenEvidenceTests(unittest.TestCase):
    """Rule 4: adjacent transactions with broken evidence may only be
    listed as possible orders -- never proof that a revoke happened."""

    def setUp(self):
        events = [
            AuditEvent("E1", "T1", at(5), "grant", "add employee to approval group"),
            AuditEvent("E2", "T2", at(3), "revoke", "remove employee from approval group"),
            # Neighbouring transaction; its completion notice was never kept.
            AuditEvent("E3", "T3", at(4), "revoke", "remove employee from archive readers"),
        ]
        notices = [
            CommitNotice("T1", 101),
            CommitNotice("T2", 102),
        ]
        self.report = derive_order(events, notices)

    def test_broken_adjacent_pair_listed_as_possible_orders(self):
        pending = {
            (p.tx_before_candidate, p.tx_after_candidate): p.possible_orders
            for p in self.report.pending_pairs
        }
        self.assertIn(("T2", "T3"), pending)
        self.assertEqual(pending[("T2", "T3")], (("T2", "T3"), ("T3", "T2")))
        self.assertIn(("T3", "T1"), pending)

    def test_unproven_revoke_is_not_visible_effect(self):
        self.assertFalse(self.report.is_effect_proven("E3"))
        self.assertNotIn(
            "E3", [e.event_id for e in self.report.visible_effects]
        )
        self.assertIn(
            "E3", [e.event_id for e in self.report.unconfirmed_events]
        )

    def test_proven_part_still_ordered(self):
        self.assertEqual(self.report.confirmed_chain, ["T1", "T2"])
        self.assertIn(("T1", "T2"), self.report.proven_pairs)


class PendingOrderTests(unittest.TestCase):
    """Rule 2: orderings without independent evidence stay pending."""

    def test_no_notices_means_no_proven_order(self):
        events = [
            AuditEvent("E1", "T1", at(1), "grant", "first change"),
            AuditEvent("E2", "T2", at(2), "revoke", "second change"),
        ]
        report = derive_order(events, [])
        self.assertEqual(report.proven_pairs, [])
        self.assertEqual(report.confirmed_chain, [])
        self.assertEqual(len(report.pending_pairs), 1)
        pair = report.pending_pairs[0]
        self.assertEqual(
            pair.possible_orders,
            (("T1", "T2"), ("T2", "T1")),
        )
        self.assertEqual(report.visible_effects, [])

    def test_report_rendering(self):
        events = [
            AuditEvent("E1", "T1", at(5), "grant", "add employee to approval group"),
            AuditEvent("E2", "T2", at(3), "revoke", "remove employee from approval group"),
        ]
        report = derive_order(
            events,
            [CommitNotice("T1", 101), CommitNotice("T2", 102)],
        )
        text = format_report(report)
        self.assertIn("T1 -> T2", text)
        self.assertIn("inverted", text)


if __name__ == "__main__":
    unittest.main()
