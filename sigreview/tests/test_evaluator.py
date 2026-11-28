import unittest

from sigreview import fixtures
from sigreview.evaluator import (
    VERDICT_REVOKED,
    VERDICT_VALID,
    evaluate,
)
from sigreview.models import parse_instant

AS_OF = parse_instant("2026-02-01T00:00:00Z")
NOW = parse_instant("2026-03-15T00:00:00Z")


def run(records, as_of=AS_OF, now=NOW):
    return evaluate(
        fixtures.ARCHIVED_SIGNATURE,
        list(fixtures.KEYS),
        records,
        historical_as_of=as_of,
        current_as_of=now,
    )


class HistoricalVsCurrentTest(unittest.TestCase):
    def test_historical_view_uses_only_records_published_by_cutoff(self):
        report = run(fixtures.full_records())
        self.assertEqual(report.historical.verdict, VERDICT_VALID)
        self.assertEqual(report.historical.decisive_records, ())
        visible_ids = [r.record_id for r in report.historical.visible_records]
        self.assertNotIn(fixtures.LATE_RETROACTIVE_REVOCATION.record_id, visible_ids)

    def test_current_view_applies_retroactive_late_notice(self):
        report = run(fixtures.full_records())
        self.assertEqual(report.current.verdict, VERDICT_REVOKED)
        decisive_ids = [r.record_id for r in report.current.decisive_records]
        self.assertEqual(
            decisive_ids, [fixtures.LATE_RETROACTIVE_REVOCATION.record_id]
        )
        self.assertTrue(report.current.decisive_records[0].is_retroactive)


class SnapshotScenarioTest(unittest.TestCase):
    def test_baseline_snapshot_is_self_consistently_valid(self):
        report = run(fixtures.baseline_records())
        self.assertEqual(report.historical.verdict, VERDICT_VALID)
        self.assertEqual(report.current.verdict, VERDICT_VALID)

    def test_full_snapshot_flips_only_the_current_view(self):
        report = run(fixtures.full_records())
        self.assertEqual(report.historical.verdict, VERDICT_VALID)
        self.assertEqual(report.current.verdict, VERDICT_REVOKED)

    def test_unrelated_key_revocation_does_not_taint_signature(self):
        report = run(fixtures.baseline_records())
        self.assertEqual(report.current.verdict, VERDICT_VALID)
        visible_ids = [r.record_id for r in report.current.visible_records]
        self.assertIn(fixtures.ROUTINE_LEGACY_REVOCATION.record_id, visible_ids)


class ReproducibilityTest(unittest.TestCase):
    def test_identical_parameters_yield_identical_reports(self):
        first = run(fixtures.full_records())
        second = run(fixtures.full_records())
        self.assertEqual(first.to_canonical_json(), second.to_canonical_json())
        self.assertEqual(first.digest(), second.digest())

    def test_canonical_json_is_order_insensitive_to_record_input(self):
        records = fixtures.full_records()
        shuffled = list(reversed(records))
        self.assertEqual(
            run(records).to_canonical_json(),
            run(shuffled).to_canonical_json(),
        )

    def test_cutoff_before_signing_still_sees_no_revocation(self):
        early = parse_instant("2026-01-04T00:00:00Z")
        report = evaluate(
            fixtures.ARCHIVED_SIGNATURE,
            list(fixtures.KEYS),
            fixtures.full_records(),
            historical_as_of=early,
            current_as_of=NOW,
        )
        self.assertEqual(report.historical.verdict, VERDICT_VALID)
        self.assertEqual(report.historical.visible_records, ())

    def test_invalid_cutoff_order_is_rejected(self):
        with self.assertRaises(ValueError):
            evaluate(
                fixtures.ARCHIVED_SIGNATURE,
                list(fixtures.KEYS),
                fixtures.full_records(),
                historical_as_of=NOW,
                current_as_of=AS_OF,
            )


if __name__ == "__main__":
    unittest.main()
