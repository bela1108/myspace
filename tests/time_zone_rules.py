#!/usr/bin/env python3
"""Tests for the historical time zone rule implementation."""

import datetime
import unittest

from dfdatetime import time_zone_rules


class TimeZoneRuleTest(unittest.TestCase):
  """Tests for the time zone rule."""

  def testInitialize(self):
    """Tests the __init__ function."""
    rule = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region="Port-Meridian",
        offset_minutes=300,
        period_start=datetime.date(1901, 1, 1),
        period_end=datetime.date(1920, 1, 1),
        abbreviation="PMT")

    self.assertEqual(rule.identifier, "A-1901")
    self.assertEqual(rule.offset_minutes, 300)
    self.assertEqual(rule.rule_version, "1")

  def testInitializeInvalidPeriod(self):
    """Tests the __init__ function with an invalid period."""
    with self.assertRaises(ValueError):
      time_zone_rules.TimeZoneRule(
          identifier="A-1901",
          region="Port-Meridian",
          offset_minutes=300,
          period_start=datetime.date(1920, 1, 1),
          period_end=datetime.date(1901, 1, 1))

  def testCoversDate(self):
    """Tests the CoversDate function."""
    rule = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region="Port-Meridian",
        offset_minutes=300,
        period_start=datetime.date(1901, 1, 1),
        period_end=datetime.date(1920, 1, 1))

    self.assertTrue(rule.CoversDate(datetime.date(1901, 1, 1)))
    self.assertTrue(rule.CoversDate(datetime.date(1919, 12, 31)))
    self.assertFalse(rule.CoversDate(datetime.date(1920, 1, 1)))
    self.assertFalse(rule.CoversDate(datetime.date(1900, 12, 31)))

  def testCoversDateOpenEnded(self):
    """Tests the CoversDate function for an open ended rule."""
    rule = time_zone_rules.TimeZoneRule(
        identifier="A-1980",
        region="Port-Meridian",
        offset_minutes=480,
        period_start=datetime.date(1980, 1, 1))

    self.assertTrue(rule.CoversDate(datetime.date(2026, 12, 7)))

  def testCopyAsVersion(self):
    """Tests the CopyAsVersion function."""
    rule = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region="Port-Meridian",
        offset_minutes=300,
        period_start=datetime.date(1901, 1, 1),
        period_end=datetime.date(1920, 1, 1))

    copied_rule = rule.CopyAsVersion("2", offset_minutes=360)

    self.assertEqual(copied_rule.rule_version, "2")
    self.assertEqual(copied_rule.offset_minutes, 360)
    self.assertEqual(copied_rule.identifier, rule.identifier)
    self.assertEqual(rule.offset_minutes, 300)


class TimeZoneAnnouncementTest(unittest.TestCase):
  """Tests for the time zone announcement."""

  def testInitialize(self):
    """Tests the __init__ function."""
    rule = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region="Port-Meridian",
        offset_minutes=300,
        period_start=datetime.date(1901, 1, 1),
        period_end=datetime.date(1920, 1, 1))

    announcement = time_zone_rules.TimeZoneAnnouncement(
        reference="BUL-1931",
        version="1",
        region="Port-Meridian",
        published_on=datetime.date(1931, 6, 1),
        rules=[rule])

    self.assertEqual(announcement.rule_identifiers, frozenset(["A-1901"]))
    self.assertEqual(announcement.GetRule("A-1901").rule_version, "1")

  def testInitializeForeignRegion(self):
    """Tests the __init__ function with a rule from another region."""
    rule = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region="Elsewhere",
        offset_minutes=300,
        period_start=datetime.date(1901, 1, 1))

    with self.assertRaises(ValueError):
      time_zone_rules.TimeZoneAnnouncement(
          reference="BUL-1931",
          version="1",
          region="Port-Meridian",
          published_on=datetime.date(1931, 6, 1),
          rules=[rule])

  def testInitializeDuplicateIdentifier(self):
    """Tests the __init__ function with duplicate rule identifiers."""
    rules = [
        time_zone_rules.TimeZoneRule(
            identifier="A-1901",
            region="Port-Meridian",
            offset_minutes=300,
            period_start=datetime.date(1901, 1, 1),
            period_end=datetime.date(1910, 1, 1)),
        time_zone_rules.TimeZoneRule(
            identifier="A-1901",
            region="Port-Meridian",
            offset_minutes=360,
            period_start=datetime.date(1910, 1, 1),
            period_end=datetime.date(1920, 1, 1)),
    ]

    with self.assertRaises(ValueError):
      time_zone_rules.TimeZoneAnnouncement(
          reference="BUL-1931",
          version="1",
          region="Port-Meridian",
          published_on=datetime.date(1931, 6, 1),
          rules=rules)

  def testFindRuleForDate(self):
    """Tests the FindRuleForDate function."""
    first_rule = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region="Port-Meridian",
        offset_minutes=300,
        period_start=datetime.date(1901, 1, 1),
        period_end=datetime.date(1920, 1, 1))
    second_rule = time_zone_rules.TimeZoneRule(
        identifier="A-1920",
        region="Port-Meridian",
        offset_minutes=360,
        period_start=datetime.date(1920, 1, 1),
        period_end=datetime.date(1940, 1, 1))

    announcement = time_zone_rules.TimeZoneAnnouncement(
        reference="BUL-1931",
        version="1",
        region="Port-Meridian",
        published_on=datetime.date(1931, 6, 1),
        rules=[first_rule, second_rule])

    self.assertIsNone(
        announcement.FindRuleForDate(datetime.date(1899, 1, 1)))
    self.assertEqual(
        announcement.FindRuleForDate(datetime.date(1915, 6, 1)).identifier,
        "A-1901")
    self.assertEqual(
        announcement.FindRuleForDate(datetime.date(1925, 6, 1)).identifier,
        "A-1920")


class TimeZoneRuleRegistryTest(unittest.TestCase):
  """Tests for the time zone rule registry."""

  def _BuildRegistry(self):
    """Builds a registry with two announcement revisions."""
    first_period = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region="Port-Meridian",
        offset_minutes=300,
        period_start=datetime.date(1901, 1, 1),
        period_end=datetime.date(1920, 1, 1))
    second_period = time_zone_rules.TimeZoneRule(
        identifier="A-1920",
        region="Port-Meridian",
        offset_minutes=360,
        period_start=datetime.date(1920, 1, 1),
        period_end=datetime.date(1940, 1, 1))

    version_one = time_zone_rules.TimeZoneAnnouncement(
        reference="BUL-1931",
        version="1",
        region="Port-Meridian",
        published_on=datetime.date(1931, 6, 1),
        rules=[first_period, second_period])

    corrected_period = time_zone_rules.TimeZoneRule(
        identifier="A-1901",
        region="Port-Meridian",
        offset_minutes=240,
        period_start=datetime.date(1901, 1, 1),
        period_end=datetime.date(1920, 1, 1),
        rule_version="2")
    version_two = time_zone_rules.TimeZoneAnnouncement(
        reference="BUL-1931",
        version="2",
        region="Port-Meridian",
        published_on=datetime.date(2026, 12, 1),
        rules=[corrected_period, second_period])

    registry = time_zone_rules.TimeZoneRuleRegistry()
    registry.RegisterAnnouncement(version_one)
    registry.RegisterAnnouncement(version_two)
    return registry

  def testRegisterDuplicateRevision(self):
    """Tests registering an announcement revision twice."""
    registry = self._BuildRegistry()

    with self.assertRaises(KeyError):
      registry.RegisterAnnouncement(
          time_zone_rules.TimeZoneAnnouncement(
              reference="BUL-1931",
              version="1",
              region="Port-Meridian",
              published_on=datetime.date(1931, 6, 1)))

  def testRetractionIsScopedToRule(self):
    """Tests that a retraction only withdraws the named rule."""
    registry = self._BuildRegistry()
    retraction = time_zone_rules.RuleRetraction(
        announcement_reference="BUL-1931",
        rule_identifiers=["A-1901"],
        reason="Source ledger re-examined.",
        effective_date=datetime.date(2026, 12, 7),
        announcement_version="1")

    registry.RegisterRetraction(retraction)

    self.assertTrue(
        registry.IsRuleWithdrawn(
            "BUL-1931", "A-1901", announcement_version="1"))
    self.assertFalse(
        registry.IsRuleWithdrawn(
            "BUL-1931", "A-1901", announcement_version="2"))
    self.assertFalse(
        registry.IsRuleWithdrawn(
            "BUL-1931", "A-1920", announcement_version="1"))

    with self.assertRaises(KeyError):
      registry.ResolveRule(
          "BUL-1931", "1", datetime.date(1915, 6, 1))

    surviving_rule = registry.ResolveRule(
        "BUL-1931", "1", datetime.date(1925, 6, 1))
    self.assertEqual(surviving_rule.identifier, "A-1920")

  def testRetractionKeepsOldRevisionReadable(self):
    """Tests that the withdrawn rule remains in the frozen old revision."""
    registry = self._BuildRegistry()
    retraction = time_zone_rules.RuleRetraction(
        announcement_reference="BUL-1931",
        rule_identifiers=["A-1901"],
        effective_date=datetime.date(2026, 12, 7),
        announcement_version="1")
    registry.RegisterRetraction(retraction)

    frozen_rule = registry.GetAnnouncement(
        "BUL-1931", "1").GetRule("A-1901")
    self.assertEqual(frozen_rule.offset_minutes, 300)

    replacement_rule = registry.ResolveRule(
        "BUL-1931", "2", datetime.date(1915, 6, 1))
    self.assertEqual(replacement_rule.offset_minutes, 240)
    self.assertEqual(replacement_rule.rule_version, "2")

  def testRetractionForUnknownAnnouncement(self):
    """Tests registering a retraction for an unknown announcement."""
    registry = self._BuildRegistry()
    retraction = time_zone_rules.RuleRetraction(
        announcement_reference="BUL-UNKNOWN",
        rule_identifiers=["A-1901"])

    with self.assertRaises(KeyError):
      registry.RegisterRetraction(retraction)

  def testResolveRuleWithoutCoverage(self):
    """Tests resolving a rule for a date that no rule covers."""
    registry = self._BuildRegistry()

    with self.assertRaises(ValueError):
      registry.ResolveRule(
          "BUL-1931", "1", datetime.date(1899, 1, 1))

  def testResolveUnknownAnnouncementRevision(self):
    """Tests resolving a rule from an unregistered revision."""
    registry = self._BuildRegistry()

    with self.assertRaises(KeyError):
      registry.ResolveRule(
          "BUL-1931", "99", datetime.date(1915, 6, 1))

  def testCumulativeRetractions(self):
    """Tests that multiple retractions accumulate."""
    registry = self._BuildRegistry()

    registry.RegisterRetraction(
        time_zone_rules.RuleRetraction(
            announcement_reference="BUL-1931",
            rule_identifiers=["A-1901"],
            announcement_version="1",
            effective_date=datetime.date(2026, 12, 7)))
    registry.RegisterRetraction(
        time_zone_rules.RuleRetraction(
            announcement_reference="BUL-1931",
            rule_identifiers=["A-1920"],
            announcement_version="1",
            effective_date=datetime.date(2026, 12, 8)))

    retraction = registry.GetRetraction("BUL-1931", "1")
    self.assertEqual(
        retraction.rule_identifiers, frozenset(["A-1901", "A-1920"]))
    self.assertEqual(
        retraction.effective_date, datetime.date(2026, 12, 8))

  def testUnscopedRetractionAppliesToEveryRevision(self):
    """Tests that a retraction without a version spans every revision."""
    registry = self._BuildRegistry()
    registry.RegisterRetraction(
        time_zone_rules.RuleRetraction(
            announcement_reference="BUL-1931",
            rule_identifiers=["A-1901"],
            effective_date=datetime.date(2026, 12, 7)))

    self.assertTrue(
        registry.IsRuleWithdrawn(
            "BUL-1931", "A-1901", announcement_version="1"))
    self.assertTrue(
        registry.IsRuleWithdrawn(
            "BUL-1931", "A-1901", announcement_version="2"))


if __name__ == "__main__":
  unittest.main()
