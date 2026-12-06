#!/usr/bin/env python3
"""Tests for the evidence review workflow."""

import datetime
import decimal
import unittest

from dfdatetime import conversion_provenance
from dfdatetime import evidence_review
from dfdatetime import time_zone_rules


REGION = "Port-Meridian"
ANNOUNCEMENT = "BUL-1931"
RETRACTION_DATE = datetime.date(2026, 12, 7)


class EvidenceReviewWorkflowTest(unittest.TestCase):
  """End to end tests for partial announcement withdrawal."""

  def _BuildRegistry(self):
    """Builds a registry containing two announcement revisions."""
    withdrawn_period = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region=REGION,
        offset_minutes=300,
        period_start=datetime.date(1901, 1, 1),
        period_end=datetime.date(1920, 1, 1))
    surviving_period = time_zone_rules.TimeZoneRule(
        identifier="A-1920",
        region=REGION,
        offset_minutes=360,
        period_start=datetime.date(1920, 1, 1),
        period_end=datetime.date(1940, 1, 1))

    version_one = time_zone_rules.TimeZoneAnnouncement(
        reference=ANNOUNCEMENT,
        version="1",
        region=REGION,
        published_on=datetime.date(1931, 6, 1),
        rules=[withdrawn_period, surviving_period])

    corrected_period = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region=REGION,
        offset_minutes=240,
        period_start=datetime.date(1901, 1, 1),
        period_end=datetime.date(1920, 1, 1),
        rule_version="2")
    version_two = time_zone_rules.TimeZoneAnnouncement(
        reference=ANNOUNCEMENT,
        version="2",
        region=REGION,
        published_on=datetime.date(2026, 12, 1),
        rules=[corrected_period, surviving_period])

    registry = time_zone_rules.TimeZoneRuleRegistry()
    registry.RegisterAnnouncement(version_one)
    registry.RegisterAnnouncement(version_two)
    return registry

  def _BuildLibrary(self):
    """Builds a library with the three exhibit categories."""
    withdrawn_rule = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region=REGION,
        offset_minutes=300,
        period_start=datetime.date(1901, 1, 1),
        period_end=datetime.date(1920, 1, 1))
    surviving_rule = time_zone_rules.TimeZoneRule(
        identifier="A-1920",
        region=REGION,
        offset_minutes=360,
        period_start=datetime.date(1920, 1, 1),
        period_end=datetime.date(1940, 1, 1))

    affected_timestamp = (
        conversion_provenance.ProvenancedTimestamp.ConvertWithRule(
            local_timestamp=-1720000000,
            rule=withdrawn_rule,
            announcement_reference=ANNOUNCEMENT,
            region=REGION,
            effective_date=datetime.date(1915, 6, 1)))
    unaffected_timestamp = (
        conversion_provenance.ProvenancedTimestamp.ConvertWithRule(
            local_timestamp=-1260000000,
            rule=surviving_rule,
            announcement_reference=ANNOUNCEMENT,
            region=REGION,
            effective_date=datetime.date(1930, 6, 1)))
    independent_timestamp = (
        conversion_provenance.ProvenancedTimestamp
        .ConvertWithIndependentOffset(
            local_timestamp=1281643591,
            offset_minutes=480,
            region=REGION))

    library = evidence_review.EvidenceLibrary()
    library.AddRecord(
        evidence_review.EvidenceRecord(
            identifier="EX-A",
            description="Ledger entry relying on the 1901-1920 rule.",
            region=REGION,
            provenanced_timestamp=affected_timestamp))
    library.AddRecord(
        evidence_review.EvidenceRecord(
            identifier="EX-B",
            description="Ledger entry relying on the 1920-1940 rule.",
            region=REGION,
            provenanced_timestamp=unaffected_timestamp))
    library.AddRecord(
        evidence_review.EvidenceRecord(
            identifier="EX-C",
            description="Log line carrying its own UTC offset.",
            region=REGION,
            provenanced_timestamp=independent_timestamp))
    return library

  def testPartialRetractionOpensOnlyAffectedReview(self):
    """Tests that only exhibits using a withdrawn rule are reopened."""
    registry = self._BuildRegistry()
    library = self._BuildLibrary()
    coordinator = evidence_review.ReviewCoordinator(registry, library)

    retraction = time_zone_rules.RuleRetraction(
        announcement_reference=ANNOUNCEMENT,
        rule_identifiers=["A-1901"],
        reason="1901-1920 ledger entry withdrawn.",
        effective_date=RETRACTION_DATE,
        announcement_version="1")

    requests = coordinator.WithdrawAnnouncementRules(retraction)

    self.assertEqual(len(requests), 1)
    self.assertEqual(requests[0].exhibit_identifier, "EX-A")
    self.assertTrue(requests[0].is_open)

    affected = library.GetRecord("EX-A")
    unaffected = library.GetRecord("EX-B")
    independent = library.GetRecord("EX-C")

    self.assertEqual(
        affected.status, evidence_review.ReviewStatus.OPEN)
    self.assertEqual(
        unaffected.status, evidence_review.ReviewStatus.ADMITTED)
    self.assertIsNone(unaffected.review_request)
    self.assertEqual(
        independent.status, evidence_review.ReviewStatus.ADMITTED)
    self.assertIsNone(independent.review_request)
    self.assertTrue(independent.has_independent_offset)

    self.assertEqual(
        [request.exhibit_identifier for request in coordinator.GetOpenRequests()],
        ["EX-A"])

  def testReplacementRuleSupersedesAffectedExhibit(self):
    """Tests retroactive review with a replacement revision."""
    registry = self._BuildRegistry()
    library = self._BuildLibrary()
    coordinator = evidence_review.ReviewCoordinator(registry, library)

    coordinator.WithdrawAnnouncementRules(
        time_zone_rules.RuleRetraction(
            announcement_reference=ANNOUNCEMENT,
            rule_identifiers=["A-1901"],
            reason="1901-1920 ledger entry withdrawn.",
            effective_date=RETRACTION_DATE,
            announcement_version="1"))

    affected = library.GetRecord("EX-A")
    original_utc = affected.provenanced_timestamp.utc_timestamp
    self.assertEqual(
        original_utc,
        decimal.Decimal("-1720000000") - decimal.Decimal(18000))

    final_status = coordinator.ResolveWithReplacementRule(
        exhibit_identifier="EX-A",
        announcement_reference=ANNOUNCEMENT,
        rule_version="2",
        resolution_note="Re-converted using revision 2.",
        resolved_on=datetime.date(2026, 12, 8))

    self.assertEqual(
        final_status, evidence_review.ReviewStatus.SUPERSEDED)
    self.assertEqual(
        affected.status, evidence_review.ReviewStatus.SUPERSEDED)
    self.assertFalse(affected.review_request.is_open)
    self.assertEqual(
        affected.review_request.resolved_on, datetime.date(2026, 12, 8))

    new_provenance = affected.provenance
    self.assertEqual(new_provenance.rule_version, "2")
    self.assertEqual(new_provenance.rule_offset_minutes, 240)
    self.assertEqual(
        affected.provenanced_timestamp.utc_timestamp,
        decimal.Decimal("-1720000000") - decimal.Decimal(14400))

  def testUnchangedOffsetReaffirmsAffectedExhibit(self):
    """Tests retroactive reaffirmation when the offset is unchanged."""
    registry = self._BuildRegistry()
    library = self._BuildLibrary()
    coordinator = evidence_review.ReviewCoordinator(registry, library)

    coordinator.WithdrawAnnouncementRules(
        time_zone_rules.RuleRetraction(
            announcement_reference=ANNOUNCEMENT,
            rule_identifiers=["A-1901"],
            effective_date=RETRACTION_DATE,
            announcement_version="1"))

    same_offset_rule = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region=REGION,
        offset_minutes=300,
        period_start=datetime.date(1901, 1, 1),
        period_end=datetime.date(1920, 1, 1),
        rule_version="3")
    version_three = time_zone_rules.TimeZoneAnnouncement(
        reference=ANNOUNCEMENT,
        version="3",
        region=REGION,
        published_on=datetime.date(2026, 12, 8),
        rules=[same_offset_rule])
    registry.RegisterAnnouncement(version_three)

    final_status = coordinator.ResolveWithReplacementRule(
        exhibit_identifier="EX-A",
        announcement_reference=ANNOUNCEMENT,
        rule_version="3",
        resolution_note="Offset confirmed by revision 3.",
        resolved_on=datetime.date(2026, 12, 9))

    self.assertEqual(
        final_status, evidence_review.ReviewStatus.REAFFIRMED)
    self.assertEqual(
        library.GetRecord("EX-A").status,
        evidence_review.ReviewStatus.REAFFIRMED)
    self.assertTrue(library.GetRecord("EX-A").is_admitted)

  def testUnaffectedAndIndependentExhibitsKeepAdmission(self):
    """Tests surviving exhibits retain their prior conclusions."""
    registry = self._BuildRegistry()
    library = self._BuildLibrary()
    coordinator = evidence_review.ReviewCoordinator(registry, library)

    coordinator.WithdrawAnnouncementRules(
        time_zone_rules.RuleRetraction(
            announcement_reference=ANNOUNCEMENT,
            rule_identifiers=["A-1901"],
            effective_date=RETRACTION_DATE,
            announcement_version="1"))

    unaffected = library.GetRecord("EX-B")
    independent = library.GetRecord("EX-C")

    self.assertTrue(unaffected.is_admitted)
    self.assertTrue(independent.is_admitted)
    self.assertEqual(
        unaffected.provenance.rule_identifier, "A-1920")
    self.assertEqual(
        independent.provenanced_timestamp.utc_timestamp,
        decimal.Decimal("1281614791"))
    self.assertEqual(
        independent.provenance.original_offset_minutes, 480)

    dependent_records = library.GetRecordsDependingOn(ANNOUNCEMENT)
    self.assertEqual(
        sorted(record.identifier for record in dependent_records),
        ["EX-A", "EX-B"])

  def testReaffirmWithCurrentRuleFailsForWithdrawnRule(self):
    """Tests that a withdrawn rule cannot support reaffirmation."""
    registry = self._BuildRegistry()
    library = self._BuildLibrary()
    coordinator = evidence_review.ReviewCoordinator(registry, library)

    coordinator.WithdrawAnnouncementRules(
        time_zone_rules.RuleRetraction(
            announcement_reference=ANNOUNCEMENT,
            rule_identifiers=["A-1901"],
            effective_date=RETRACTION_DATE,
            announcement_version="1"))

    with self.assertRaises(KeyError):
      coordinator.ReaffirmWithCurrentRule(
          exhibit_identifier="EX-A",
          resolution_note="Old rule is withdrawn.")

  def testUnscopedRetractionStillSparesIndependentOffset(self):
    """Tests independent offsets survive even announcement wide retraction."""
    registry = self._BuildRegistry()
    library = self._BuildLibrary()
    coordinator = evidence_review.ReviewCoordinator(registry, library)

    requests = coordinator.WithdrawAnnouncementRules(
        time_zone_rules.RuleRetraction(
            announcement_reference=ANNOUNCEMENT,
            rule_identifiers=["A-1901", "A-1920"],
            reason="Entire historical section questioned.",
            effective_date=RETRACTION_DATE))

    affected_identifiers = sorted(
        request.exhibit_identifier for request in requests)
    self.assertEqual(affected_identifiers, ["EX-A", "EX-B"])

    independent = library.GetRecord("EX-C")
    self.assertTrue(independent.is_admitted)
    self.assertIsNone(independent.review_request)
    self.assertTrue(independent.has_independent_offset)

  def testReviewRequestLifecycle(self):
    """Tests the review request lifecycle and duplicate registration."""
    library = self._BuildLibrary()
    record = library.GetRecord("EX-A")

    request = evidence_review.ReviewRequest(
        request_identifier="RR-EX-A-2026-12-07",
        exhibit_identifier="EX-A",
        announcement_reference=ANNOUNCEMENT,
        withdrawn_rule_identifier="A-1901",
        reason="Rule withdrawn.",
        raised_on=RETRACTION_DATE)
    record.OpenReview(request)

    self.assertEqual(record.status, evidence_review.ReviewStatus.OPEN)

    with self.assertRaises(ValueError):
      record.OpenReview(
          evidence_review.ReviewRequest(
              request_identifier="RR-OTHER",
              exhibit_identifier="EX-B",
              announcement_reference=ANNOUNCEMENT,
              withdrawn_rule_identifier="A-1901",
              reason="Wrong exhibit."))

    with self.assertRaises(ValueError):
      request.Resolve(
          evidence_review.ReviewStatus.ADMITTED, "Not a final status.")

    record.Reaffirm(
        "Replacement rule confirms the offset.",
        resolved_on=datetime.date(2026, 12, 8))
    self.assertFalse(request.is_open)
    self.assertEqual(
        request.status, evidence_review.ReviewStatus.REAFFIRMED)

  def testLibraryDuplicateAndUnknownRecord(self):
    """Tests library duplicate and unknown record handling."""
    library = self._BuildLibrary()

    with self.assertRaises(KeyError):
      library.AddRecord(
          evidence_review.EvidenceRecord(
              identifier="EX-A",
              description="Duplicate.",
              region=REGION,
              provenanced_timestamp=None))

    with self.assertRaises(KeyError):
      library.GetRecord("EX-MISSING")


if __name__ == "__main__":
  unittest.main()
