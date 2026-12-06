#!/usr/bin/env python3
"""Tests for the conversion provenance implementation."""

import datetime
import decimal
import unittest

from dfdatetime import conversion_provenance
from dfdatetime import time_zone_rules


class ConversionProvenanceTest(unittest.TestCase):
  """Tests for conversion provenance records."""

  def testFromRule(self):
    """Tests the FromRule function."""
    rule = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region="Port-Meridian",
        offset_minutes=300,
        period_start=datetime.date(1901, 1, 1),
        period_end=datetime.date(1920, 1, 1))

    provenance = conversion_provenance.ConversionProvenance.FromRule(
        rule=rule,
        announcement_reference="BUL-1931",
        region="Port-Meridian",
        original_offset_minutes=None,
        effective_date=datetime.date(1915, 6, 1))

    self.assertTrue(provenance.depends_on_announcement)
    self.assertEqual(provenance.rule_version, "1")
    self.assertEqual(provenance.rule_identifier, "A-1901")
    self.assertEqual(provenance.rule_offset_minutes, 300)
    self.assertIsNone(provenance.original_offset_minutes)

  def testFromRuleRequiresAnnouncementDetails(self):
    """Tests that announcement provenance requires full details."""
    with self.assertRaises(ValueError):
      conversion_provenance.ConversionProvenance(
          basis=conversion_provenance.BASIS_ANNOUNCEMENT_RULE,
          region="Port-Meridian",
          rule_offset_minutes=300)

  def testFromIndependentOffset(self):
    """Tests the FromIndependentOffset function."""
    provenance = (
        conversion_provenance.ConversionProvenance.FromIndependentOffset(
            region="Port-Meridian", offset_minutes=480))

    self.assertFalse(provenance.depends_on_announcement)
    self.assertEqual(
        provenance.basis,
        conversion_provenance.BASIS_INDEPENDENT_OFFSET)
    self.assertEqual(provenance.original_offset_minutes, 480)
    self.assertEqual(provenance.rule_offset_minutes, 480)

  def testMatchesRetraction(self):
    """Tests the MatchesRetraction function."""
    rule = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region="Port-Meridian",
        offset_minutes=300,
        period_start=datetime.date(1901, 1, 1),
        period_end=datetime.date(1920, 1, 1))
    provenance = conversion_provenance.ConversionProvenance.FromRule(
        rule=rule,
        announcement_reference="BUL-1931",
        region="Port-Meridian",
        effective_date=datetime.date(1915, 6, 1))

    matching_retraction = time_zone_rules.RuleRetraction(
        announcement_reference="BUL-1931",
        rule_identifiers=["A-1901"])
    other_rule_retraction = time_zone_rules.RuleRetraction(
        announcement_reference="BUL-1931",
        rule_identifiers=["A-1920"])
    other_announcement_retraction = time_zone_rules.RuleRetraction(
        announcement_reference="BUL-OTHER",
        rule_identifiers=["A-1901"])
    other_version_retraction = time_zone_rules.RuleRetraction(
        announcement_reference="BUL-1931",
        rule_identifiers=["A-1901"],
        announcement_version="2")

    self.assertTrue(provenance.MatchesRetraction(matching_retraction))
    self.assertFalse(provenance.MatchesRetraction(other_rule_retraction))
    self.assertFalse(
        provenance.MatchesRetraction(other_announcement_retraction))
    self.assertFalse(
        provenance.MatchesRetraction(other_version_retraction))

  def testIndependentOffsetNeverMatchesRetraction(self):
    """Tests that independent offsets survive every retraction."""
    provenance = (
        conversion_provenance.ConversionProvenance.FromIndependentOffset(
            region="Port-Meridian", offset_minutes=480))
    retraction = time_zone_rules.RuleRetraction(
        announcement_reference="BUL-1931",
        rule_identifiers=["A-1901", "A-1920"])

    self.assertFalse(provenance.MatchesRetraction(retraction))

  def testCopyToDict(self):
    """Tests the CopyToDict function."""
    rule = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region="Port-Meridian",
        offset_minutes=300,
        period_start=datetime.date(1901, 1, 1))
    provenance = conversion_provenance.ConversionProvenance.FromRule(
        rule=rule,
        announcement_reference="BUL-1931",
        region="Port-Meridian",
        effective_date=datetime.date(1915, 6, 1))

    serializable_dict = provenance.CopyToDict()

    self.assertEqual(
        serializable_dict["announcement_reference"], "BUL-1931")
    self.assertEqual(serializable_dict["rule_version"], "1")
    self.assertEqual(serializable_dict["effective_date"], "1915-06-01")
    self.assertEqual(serializable_dict["rule_offset_minutes"], 300)


class ProvenancedTimestampTest(unittest.TestCase):
  """Tests for provenanced timestamps."""

  def testConvertWithRule(self):
    """Tests the ConvertWithRule function."""
    rule = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region="Port-Meridian",
        offset_minutes=300,
        period_start=datetime.date(1901, 1, 1),
        period_end=datetime.date(1920, 1, 1))

    provenanced = (
        conversion_provenance.ProvenancedTimestamp.ConvertWithRule(
            local_timestamp=-1720000000,
            rule=rule,
            announcement_reference="BUL-1931",
            region="Port-Meridian",
            effective_date=datetime.date(1915, 6, 1)))

    self.assertEqual(
        provenanced.local_timestamp, decimal.Decimal("-1720000000"))
    self.assertEqual(
        provenanced.utc_timestamp,
        decimal.Decimal("-1720000000") - decimal.Decimal(18000))
    self.assertEqual(provenanced.applied_offset_minutes, 300)
    self.assertEqual(
        provenanced.provenance.announcement_reference, "BUL-1931")

  def testConvertWithIndependentOffset(self):
    """Tests the ConvertWithIndependentOffset function."""
    provenanced = (
        conversion_provenance.ProvenancedTimestamp
        .ConvertWithIndependentOffset(
            local_timestamp=1281643591,
            offset_minutes=480,
            region="Port-Meridian"))

    self.assertEqual(
        provenanced.utc_timestamp, decimal.Decimal("1281614791"))
    self.assertFalse(
        provenanced.provenance.depends_on_announcement)
    self.assertEqual(
        provenanced.provenance.original_offset_minutes, 480)

  def testIsAffectedByRetraction(self):
    """Tests the IsAffectedByRetraction function."""
    rule = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region="Port-Meridian",
        offset_minutes=300,
        period_start=datetime.date(1901, 1, 1))
    provenanced = (
        conversion_provenance.ProvenancedTimestamp.ConvertWithRule(
            local_timestamp=-1720000000,
            rule=rule,
            announcement_reference="BUL-1931",
            region="Port-Meridian",
            effective_date=datetime.date(1915, 6, 1)))
    retraction = time_zone_rules.RuleRetraction(
        announcement_reference="BUL-1931",
        rule_identifiers=["A-1901"])

    self.assertTrue(provenanced.IsAffectedByRetraction(retraction))

  def testCopyToDict(self):
    """Tests the CopyToDict function."""
    provenanced = (
        conversion_provenance.ProvenancedTimestamp
        .ConvertWithIndependentOffset(
            local_timestamp=1281643591,
            offset_minutes=-60,
            region="Port-Meridian"))

    serializable_dict = provenanced.CopyToDict()

    self.assertEqual(
        serializable_dict["utc_timestamp"], "1281647191")
    self.assertEqual(
        serializable_dict["applied_offset_minutes"], -60)
    self.assertEqual(
        serializable_dict["provenance"]["basis"],
        conversion_provenance.BASIS_INDEPENDENT_OFFSET)


if __name__ == "__main__":
  unittest.main()
