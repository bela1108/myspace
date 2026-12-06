#!/usr/bin/env python3
"""Simulation of a partial withdrawal of a historical time zone announcement.

Scenario:
  The backup repository relies on announcement BUL-1931 for the historical
  UTC offsets of the Port-Meridian region. Revision 1 of the announcement
  contains two time periods:

  * A-1901 (1901-1920): UTC+05:00
  * A-1920 (1920-1940): UTC+06:00

  Part of the announcement is withdrawn: only rule A-1901 is retracted.
  Revision 2 reissues A-1901 with the corrected offset UTC+04:00 while the
  other period is untouched.

  Three exhibits exist:

  * EX-A depends on the withdrawn rule A-1901 and must be reviewed;
  * EX-B depends on the untouched rule A-1920 and keeps its admission;
  * EX-C records a genuine UTC offset itself and never depends on the
    announcement, so it also keeps its admission.

Run with:
  PYTHONPATH=. python3 examples/announcement_retraction_simulation.py
"""

import datetime

from dfdatetime import conversion_provenance
from dfdatetime import evidence_review
from dfdatetime import time_zone_rules


REGION = "Port-Meridian"
ANNOUNCEMENT = "BUL-1931"
RETRACTION_DATE = datetime.date(2026, 12, 7)


def BuildRuleRegistry():
  """Builds the registry with the original and corrected revisions."""
  original_first_period = time_zone_rules.TimeZoneRule(
      identifier="A-1901",
      region=REGION,
      offset_minutes=300,
      period_start=datetime.date(1901, 1, 1),
      period_end=datetime.date(1920, 1, 1))
  second_period = time_zone_rules.TimeZoneRule(
      identifier="A-1920",
      region=REGION,
      offset_minutes=360,
      period_start=datetime.date(1920, 1, 1),
      period_end=datetime.date(1940, 1, 1))

  revision_one = time_zone_rules.TimeZoneAnnouncement(
      reference=ANNOUNCEMENT,
      version="1",
      region=REGION,
      published_on=datetime.date(1931, 6, 1),
      rules=[original_first_period, second_period])

  corrected_first_period = time_zone_rules.TimeZoneRule(
      identifier="A-1901",
      region=REGION,
      offset_minutes=240,
      period_start=datetime.date(1901, 1, 1),
      period_end=datetime.date(1920, 1, 1),
      rule_version="2")
  revision_two = time_zone_rules.TimeZoneAnnouncement(
      reference=ANNOUNCEMENT,
      version="2",
      region=REGION,
      published_on=datetime.date(2026, 12, 1),
      rules=[corrected_first_period, second_period])

  registry = time_zone_rules.TimeZoneRuleRegistry()
  registry.RegisterAnnouncement(revision_one)
  registry.RegisterAnnouncement(revision_two)
  return registry


def BuildEvidenceLibrary():
  """Builds the library with the three exhibit categories."""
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

  announcement_based_timestamp = (
      conversion_provenance.ProvenancedTimestamp.ConvertWithRule(
          local_timestamp=-1720000000,
          rule=withdrawn_rule,
          announcement_reference=ANNOUNCEMENT,
          region=REGION,
          effective_date=datetime.date(1915, 6, 1)))
  untouched_period_timestamp = (
      conversion_provenance.ProvenancedTimestamp.ConvertWithRule(
          local_timestamp=-1260000000,
          rule=surviving_rule,
          announcement_reference=ANNOUNCEMENT,
          region=REGION,
          effective_date=datetime.date(1930, 6, 1)))
  independent_offset_timestamp = (
      conversion_provenance.ProvenancedTimestamp
      .ConvertWithIndependentOffset(
          local_timestamp=1281643591,
          offset_minutes=480,
          region=REGION))

  library = evidence_review.EvidenceLibrary()
  library.AddRecord(
      evidence_review.EvidenceRecord(
          identifier="EX-A",
          description="1915 ledger page, offset derived from A-1901.",
          region=REGION,
          provenanced_timestamp=announcement_based_timestamp))
  library.AddRecord(
      evidence_review.EvidenceRecord(
          identifier="EX-B",
          description="1930 ledger page, offset derived from A-1920.",
          region=REGION,
          provenanced_timestamp=untouched_period_timestamp))
  library.AddRecord(
      evidence_review.EvidenceRecord(
          identifier="EX-C",
          description="Server log with an explicit UTC+08:00 offset.",
          region=REGION,
          provenanced_timestamp=independent_offset_timestamp))
  return library


def PrintRecordState(library, title):
  """Prints the current state of every evidence record."""
  print(f"\n=== {title:s} ===")
  for record in library.GetRecords():
    provenance = record.provenance
    print(
        f"{record.identifier:s} [{record.status.value:s}] "
        f"UTC={str(record.provenanced_timestamp.utc_timestamp):s} "
        f"basis={provenance.basis:s} "
        f"version={str(provenance.rule_version):s} "
        f"rule={str(provenance.rule_identifier):s} "
        f"applied_offset={str(provenance.rule_offset_minutes):s} "
        f"original_offset={str(provenance.original_offset_minutes):s}")


def Main():
  """Runs the partial retraction simulation."""
  registry = BuildRuleRegistry()
  library = BuildEvidenceLibrary()
  coordinator = evidence_review.ReviewCoordinator(registry, library)

  PrintRecordState(library, "Admissions before the retraction")

  retraction = time_zone_rules.RuleRetraction(
      announcement_reference=ANNOUNCEMENT,
      rule_identifiers=["A-1901"],
      reason=(
          "1901-1920 entry of BUL-1931 withdrawn after the source ledger "
          "was re-examined."),
      effective_date=RETRACTION_DATE,
      announcement_version="1")

  requests = coordinator.WithdrawAnnouncementRules(retraction)

  print("\n=== Raised review requests ===")
  for request in requests:
    print(
        f"{request.request_identifier:s}: exhibit "
        f"{request.exhibit_identifier:s}, withdrawn rule "
        f"{request.withdrawn_rule_identifier:s}, status "
        f"{request.status.value:s}")

  PrintRecordState(library, "Admissions immediately after the retraction")

  final_status = coordinator.ResolveWithReplacementRule(
      exhibit_identifier="EX-A",
      announcement_reference=ANNOUNCEMENT,
      rule_version="2",
      resolution_note=(
          "Re-converted under BUL-1931 revision 2; UTC+04:00 replaces "
          "the withdrawn UTC+05:00 rule."),
      resolved_on=datetime.date(2026, 12, 8))

  print("\n=== Retroactive review of EX-A ===")
  print(f"Final status: {final_status.value:s}")
  record_a = library.GetRecord("EX-A")
  print(
      f"Resolved on: {record_a.review_request.resolved_on.isoformat():s}")
  print(f"Resolution: {record_a.review_request.resolution_note:s}")
  print(
      "New provenance rule version: "
      f"{record_a.provenance.rule_version:s}")

  PrintRecordState(library, "Final admissions")

  assert not coordinator.GetOpenRequests()
  assert library.GetRecord("EX-A").status == (
      evidence_review.ReviewStatus.SUPERSEDED)
  assert library.GetRecord("EX-B").is_admitted
  assert library.GetRecord("EX-C").is_admitted
  print("\nSimulation assertions passed.")


if __name__ == "__main__":
  Main()
