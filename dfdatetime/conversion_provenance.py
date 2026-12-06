"""Provenance records for time zone conversions of date and time values.

Forensic conversions must remain reproducible after the publication that
justified a historical UTC offset changes. A provenance record therefore
captures three pieces of information separately:

* the exact announcement revision (rule version) that was consulted;
* the concrete rule and arithmetic that were applied during the conversion;
* the original local time and raw UTC offset recorded on the exhibit.

An exhibit that carries its own genuine UTC offset never depends on an
announcement and keeps an empty provenance trail.
"""

import datetime
import decimal

from dfdatetime import time_zone_rules


# Evidence recorded the UTC offset directly, for example in a log line or a
# structured file format, without consulting an announcement.
BASIS_INDEPENDENT_OFFSET = "independent-utc-offset"

# Evidence was converted using a rule taken from a historical announcement.
BASIS_ANNOUNCEMENT_RULE = "announcement-rule"


class ConversionProvenance:
  """Provenance of a single time zone conversion.

  Attributes:
    basis (str): one of the BASIS_* constants, indicating whether the
        conversion relied on an announcement or on an independent offset.
    announcement_reference (str | None): reference of the announcement
        revision that was consulted, or None for an independent offset.
    rule_version (str | None): version of the announcement revision that was
        consulted, or None for an independent offset.
    rule_identifier (str | None): identifier of the rule that was applied, or
        None for an independent offset.
    region (str): region that the conversion applies to.
    rule_offset_minutes (int | None): UTC offset in number of minutes defined
        by the applied rule, or None for an independent offset.
    original_offset_minutes (int | None): raw UTC offset in number of minutes
        recorded on the exhibit, or None if the exhibit did not record one.
    effective_date (datetime.date | None): date on which the applied rule was
        in effect, or None for an independent offset.
    converted_on (datetime.datetime): timestamp at which the conversion was
        performed.
  """

  def __init__(
      self,
      basis,
      region,
      rule_offset_minutes=None,
      original_offset_minutes=None,
      announcement_reference=None,
      rule_version=None,
      rule_identifier=None,
      effective_date=None,
      converted_on=None):
    """Initializes conversion provenance.

    Args:
      basis (str): one of the BASIS_* constants.
      region (str): region that the conversion applies to.
      rule_offset_minutes (Optional[int]): UTC offset in number of minutes
          defined by the applied rule.
      original_offset_minutes (Optional[int]): raw UTC offset in number of
          minutes recorded on the exhibit.
      announcement_reference (Optional[str]): reference of the announcement
          revision that was consulted.
      rule_version (Optional[str]): version of the announcement revision
          that was consulted.
      rule_identifier (Optional[str]): identifier of the rule that was
          applied.
      effective_date (Optional[datetime.date]): date on which the applied
          rule was in effect.
      converted_on (Optional[datetime.datetime]): timestamp at which the
          conversion was performed, which defaults to the current time.

    Raises:
      ValueError: if the basis is unknown or the announcement details are
          incomplete for an announcement based conversion.
    """
    super().__init__()
    if basis not in (
        BASIS_ANNOUNCEMENT_RULE, BASIS_INDEPENDENT_OFFSET):
      raise ValueError(f"Unsupported conversion basis: {basis:s}.")

    if basis == BASIS_ANNOUNCEMENT_RULE and not all(
        (announcement_reference, rule_version, rule_identifier)):
      raise ValueError(
          "Announcement based provenance requires an announcement reference, "
          "rule version and rule identifier.")

    self.basis = basis
    self.region = region
    self.rule_offset_minutes = rule_offset_minutes
    self.original_offset_minutes = original_offset_minutes
    self.announcement_reference = announcement_reference
    self.rule_version = rule_version
    self.rule_identifier = rule_identifier
    self.effective_date = effective_date
    self.converted_on = converted_on or datetime.datetime.now(tz=datetime.timezone.utc)

  @property
  def depends_on_announcement(self):
    """bool: True if the conversion relied on an announcement."""
    return self.basis == BASIS_ANNOUNCEMENT_RULE

  @classmethod
  def FromRule(
      cls,
      rule,
      announcement_reference,
      region,
      original_offset_minutes=None,
      effective_date=None,
      converted_on=None):
    """Creates provenance for a conversion based on an announcement rule.

    Args:
      rule (time_zone_rules.TimeZoneRule): rule that was applied.
      announcement_reference (str): reference of the announcement revision
          that was consulted.
      region (str): region that the conversion applies to.
      original_offset_minutes (Optional[int]): raw UTC offset in number of
          minutes recorded on the exhibit.
      effective_date (Optional[datetime.date]): date on which the rule was
          in effect.
      converted_on (Optional[datetime.datetime]): timestamp at which the
          conversion was performed.

    Returns:
      ConversionProvenance: announcement based provenance record.
    """
    return cls(
        basis=BASIS_ANNOUNCEMENT_RULE,
        region=region,
        rule_offset_minutes=rule.offset_minutes,
        original_offset_minutes=original_offset_minutes,
        announcement_reference=announcement_reference,
        rule_version=rule.rule_version,
        rule_identifier=rule.identifier,
        effective_date=effective_date,
        converted_on=converted_on)

  @classmethod
  def FromIndependentOffset(cls, region, offset_minutes, converted_on=None):
    """Creates provenance for an exhibit with a genuine recorded UTC offset.

    Args:
      region (str): region that the conversion applies to.
      offset_minutes (int): genuine UTC offset in number of minutes recorded
          by the exhibit.
      converted_on (Optional[datetime.datetime]): timestamp at which the
          conversion was performed.

    Returns:
      ConversionProvenance: independent offset provenance record.
    """
    return cls(
        basis=BASIS_INDEPENDENT_OFFSET,
        region=region,
        rule_offset_minutes=offset_minutes,
        original_offset_minutes=offset_minutes,
        converted_on=converted_on)

  def MatchesRetraction(self, retraction):
    """Determines whether a retraction invalidates this conversion.

    Independent offset conversions are never invalidated by an announcement
    retraction.

    Args:
      retraction (time_zone_rules.RuleRetraction): partial announcement
          withdrawal.

    Returns:
      bool: True if this conversion depends on one of the withdrawn rules.
    """
    if not self.depends_on_announcement:
      return False

    if retraction.announcement_reference != self.announcement_reference:
      return False

    if (
        retraction.announcement_version is not None
        and retraction.announcement_version != self.rule_version):
      return False

    return retraction.WithdrawsRule(self.rule_identifier)

  def CopyToDict(self):
    """Copies the provenance to a serializable dictionary.

    Returns:
      dict[str, object]: serializable dictionary.
    """
    serializable_dict = {
        "basis": self.basis,
        "region": self.region,
        "rule_offset_minutes": self.rule_offset_minutes,
        "original_offset_minutes": self.original_offset_minutes,
        "announcement_reference": self.announcement_reference,
        "rule_version": self.rule_version,
        "rule_identifier": self.rule_identifier,
        "effective_date": (
            self.effective_date.isoformat()
            if self.effective_date is not None else None),
        "converted_on": self.converted_on.isoformat(),
    }
    return serializable_dict


class ProvenancedTimestamp:
  """Local timestamp paired with the conversion that derived its UTC value.

  Attributes:
    local_timestamp (decimal.Decimal): local timestamp in number of seconds
        since the POSIX epoch, before applying the offset.
    utc_timestamp (decimal.Decimal): UTC timestamp in number of seconds since
        the POSIX epoch.
    provenance (ConversionProvenance): provenance of the conversion.
  """

  def __init__(self, local_timestamp, utc_timestamp, provenance):
    """Initializes a provenanced timestamp.

    Args:
      local_timestamp (decimal.Decimal | int | float): local timestamp in
          number of seconds since the POSIX epoch.
      utc_timestamp (decimal.Decimal | int | float): UTC timestamp in number
          of seconds since the POSIX epoch.
      provenance (ConversionProvenance): provenance of the conversion.

    Raises:
      ValueError: if the provenance is missing its applied offset.
    """
    super().__init__()
    if provenance.rule_offset_minutes is None:
      raise ValueError(
          "Provenanced timestamp requires the offset that was applied.")

    self.local_timestamp = decimal.Decimal(local_timestamp)
    self.utc_timestamp = decimal.Decimal(utc_timestamp)
    self.provenance = provenance

  @property
  def applied_offset_minutes(self):
    """int: UTC offset in number of minutes applied during conversion."""
    return self.provenance.rule_offset_minutes

  @classmethod
  def ConvertWithRule(
      cls,
      local_timestamp,
      rule,
      announcement_reference,
      region,
      original_offset_minutes=None,
      effective_date=None,
      converted_on=None):
    """Converts a local timestamp using an announcement rule.

    Args:
      local_timestamp (decimal.Decimal | int | float): local timestamp in
          number of seconds since the POSIX epoch.
      rule (time_zone_rules.TimeZoneRule): rule that determines the UTC
          offset.
      announcement_reference (str): reference of the announcement revision
          that was consulted.
      region (str): region that the conversion applies to.
      original_offset_minutes (Optional[int]): raw UTC offset in number of
          minutes recorded on the exhibit.
      effective_date (Optional[datetime.date]): date on which the rule was
          in effect.
      converted_on (Optional[datetime.datetime]): timestamp at which the
          conversion was performed.

    Returns:
      ProvenancedTimestamp: timestamp and full conversion provenance.
    """
    local_value = decimal.Decimal(local_timestamp)
    utc_value = local_value - decimal.Decimal(rule.offset_minutes * 60)
    provenance = ConversionProvenance.FromRule(
        rule=rule,
        announcement_reference=announcement_reference,
        region=region,
        original_offset_minutes=original_offset_minutes,
        effective_date=effective_date,
        converted_on=converted_on)
    return cls(local_value, utc_value, provenance)

  @classmethod
  def ConvertWithIndependentOffset(
      cls, local_timestamp, offset_minutes, region, converted_on=None):
    """Converts a local timestamp using a genuinely recorded UTC offset.

    Args:
      local_timestamp (decimal.Decimal | int | float): local timestamp in
          number of seconds since the POSIX epoch.
      offset_minutes (int): genuine UTC offset in number of minutes recorded
          by the exhibit.
      region (str): region that the conversion applies to.
      converted_on (Optional[datetime.datetime]): timestamp at which the
          conversion was performed.

    Returns:
      ProvenancedTimestamp: timestamp and independent offset provenance.
    """
    local_value = decimal.Decimal(local_timestamp)
    utc_value = local_value - decimal.Decimal(offset_minutes * 60)
    provenance = ConversionProvenance.FromIndependentOffset(
        region=region,
        offset_minutes=offset_minutes,
        converted_on=converted_on)
    return cls(local_value, utc_value, provenance)

  def IsAffectedByRetraction(self, retraction):
    """Determines whether a retraction invalidates this conversion.

    Args:
      retraction (time_zone_rules.RuleRetraction): partial announcement
          withdrawal.

    Returns:
      bool: True if this timestamp must be re-examined.
    """
    return self.provenance.MatchesRetraction(retraction)

  def CopyToDict(self):
    """Copies the provenanced timestamp to a serializable dictionary.

    Returns:
      dict[str, object]: serializable dictionary.
    """
    return {
        "local_timestamp": str(self.local_timestamp),
        "utc_timestamp": str(self.utc_timestamp),
        "applied_offset_minutes": self.applied_offset_minutes,
        "provenance": self.provenance.CopyToDict(),
    }
