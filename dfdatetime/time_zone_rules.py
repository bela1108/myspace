"""Historical time zone announcements and versioned rules.

A time zone announcement (also referred to as a bulletin) is a published
document that records the UTC offset that was in effect in a region during
historical time periods. Different revisions of the same announcement can
change individual time periods while leaving the remainder untouched. This
module keeps every revision immutable so that a conversion performed against
an older revision can always be reconstructed, even after parts of that
revision are withdrawn.
"""

import datetime


class RuleRetraction:
  """Partial withdrawal of one or more rules from an announcement.

  Attributes:
    announcement_reference (str): reference of the announcement that is
        partially withdrawn.
    announcement_version (str | None): version of the announcement revision
        that is partially withdrawn, or None if the withdrawal applies to
        every registered revision of the announcement.
    rule_identifiers (frozenset[str]): identifiers of the withdrawn rules.
    reason (str): human readable reason for the withdrawal.
    effective_date (datetime.date): date on which the withdrawal takes
        effect.
  """

  def __init__(
      self,
      announcement_reference,
      rule_identifiers,
      reason="",
      effective_date=None,
      announcement_version=None):
    """Initializes a rule retraction.

    Args:
      announcement_reference (str): reference of the announcement that is
          partially withdrawn.
      rule_identifiers (collections.abc.Iterable[str]): identifiers of the
          withdrawn rules.
      reason (Optional[str]): human readable reason for the withdrawal.
      effective_date (Optional[datetime.date]): date on which the withdrawal
          takes effect, which defaults to the current date.
      announcement_version (Optional[str]): version of the announcement
          revision that is partially withdrawn, or None if the withdrawal
          applies to every registered revision of the announcement.
    """
    super().__init__()
    self.announcement_reference = announcement_reference
    self.announcement_version = announcement_version
    self.rule_identifiers = frozenset(rule_identifiers)
    self.reason = reason
    self.effective_date = effective_date or datetime.date.today()

  def WithdrawsRule(self, rule_identifier):
    """Determines whether a specific rule is withdrawn.

    Args:
      rule_identifier (str): identifier of the rule.

    Returns:
      bool: True if the rule is part of this retraction.
    """
    return rule_identifier in self.rule_identifiers


class TimeZoneRule:
  """Versioned time zone rule for a single historical time period.

  The rule describes the offset from UTC that was in effect in a region from
  the inclusive start of the period up to, but not including, the end of the
  period.

  Attributes:
    identifier (str): unique identifier of the rule within the announcement.
    region (str): region to which the rule applies.
    offset_minutes (int): signed offset from UTC in number of minutes.
    period_start (datetime.date): inclusive first day on which the rule
        applies.
    period_end (datetime.date | None): exclusive day after the last day on
        which the rule applies, or None if the rule remains in effect
        indefinitely.
    rule_version (str): version of the announcement that introduced the rule.
    abbreviation (str | None): time zone abbreviation recorded by the
        announcement, or None if not set.
  """

  def __init__(
      self,
      identifier,
      region,
      offset_minutes,
      period_start,
      period_end=None,
      rule_version="1",
      abbreviation=None):
    """Initializes a time zone rule.

    Args:
      identifier (str): unique identifier of the rule within the
          announcement.
      region (str): region to which the rule applies.
      offset_minutes (int): signed offset from UTC in number of minutes.
      period_start (datetime.date): inclusive first day on which the rule
          applies.
      period_end (Optional[datetime.date]): exclusive day after the last day
          on which the rule applies, or None if the rule remains in effect
          indefinitely.
      rule_version (Optional[str]): version of the announcement that
          introduced the rule.
      abbreviation (Optional[str]): time zone abbreviation recorded by the
          announcement.

    Raises:
      ValueError: if the period bounds are invalid.
    """
    super().__init__()
    if period_end is not None and period_end <= period_start:
      raise ValueError("Rule period end must be later than period start.")

    self.identifier = identifier
    self.region = region
    self.offset_minutes = offset_minutes
    self.period_start = period_start
    self.period_end = period_end
    self.rule_version = rule_version
    self.abbreviation = abbreviation

  def CoversDate(self, date_value):
    """Determines whether the rule is in effect on a specific date.

    Args:
      date_value (datetime.date): date for which to check the rule.

    Returns:
      bool: True if the rule is in effect on the date.
    """
    if date_value < self.period_start:
      return False

    return self.period_end is None or date_value < self.period_end

  def CopyAsVersion(self, rule_version, offset_minutes=None):
    """Creates a copy of the rule carrying a new announcement version.

    Args:
      rule_version (str): version of the announcement that reissues the rule.
      offset_minutes (Optional[int]): replacement signed offset from UTC in
          number of minutes, or None to keep the offset of the original rule.

    Returns:
      TimeZoneRule: copy of the rule carrying the new version information.
    """
    return TimeZoneRule(
        identifier=self.identifier,
        region=self.region,
        offset_minutes=(
            self.offset_minutes if offset_minutes is None else offset_minutes),
        period_start=self.period_start,
        period_end=self.period_end,
        rule_version=rule_version,
        abbreviation=self.abbreviation)


class TimeZoneAnnouncement:
  """Immutable revision of a historical time zone announcement.

  Attributes:
    reference (str): stable reference of the announcement, shared by all of
        its revisions.
    version (str): version of this revision.
    region (str): region described by the announcement.
    published_on (datetime.date): date on which this revision was published.
  """

  def __init__(self, reference, version, region, published_on, rules=None):
    """Initializes a time zone announcement revision.

    Args:
      reference (str): stable reference of the announcement.
      version (str): version of this revision.
      region (str): region described by the announcement.
      published_on (datetime.date): date on which this revision was
          published.
      rules (Optional[collections.abc.Iterable[TimeZoneRule]]): time zone
          rules carried by this revision.

    Raises:
      ValueError: if a rule belongs to another region or duplicates an
          identifier.
    """
    super().__init__()
    self.reference = reference
    self.version = version
    self.region = region
    self.published_on = published_on

    self._rules = {}
    for rule in rules or ():
      if rule.region != region:
        raise ValueError(
            f"Rule: {rule.identifier:s} belongs to region: "
            f"{rule.region:s}.")
      if rule.identifier in self._rules:
        raise ValueError(f"Duplicate rule identifier: {rule.identifier:s}.")

      versioned_rule = rule
      if rule.rule_version != version:
        versioned_rule = rule.CopyAsVersion(version)
      self._rules[rule.identifier] = versioned_rule

  @property
  def rule_identifiers(self):
    """frozenset[str]: identifiers of the rules in this revision."""
    return frozenset(self._rules)

  def GetRule(self, rule_identifier):
    """Retrieves a specific rule.

    Args:
      rule_identifier (str): identifier of the rule.

    Returns:
      TimeZoneRule: time zone rule.

    Raises:
      KeyError: if the rule is not part of this revision.
    """
    if rule_identifier not in self._rules:
      raise KeyError(
          f"Rule: {rule_identifier:s} not in announcement: "
          f"{self.reference:s}.")
    return self._rules[rule_identifier]

  def GetRules(self):
    """Retrieves all rules in this revision.

    Returns:
      tuple[TimeZoneRule, ...]: time zone rules ordered by identifier.
    """
    return tuple(
        self._rules[identifier] for identifier in sorted(self._rules))

  def FindRuleForDate(self, date_value, region=None):
    """Retrieves the rule that is in effect on a specific date.

    Args:
      date_value (datetime.date): date for which to resolve the rule.
      region (Optional[str]): region that must match the rule, which
          defaults to the region of the announcement.

    Returns:
      TimeZoneRule | None: matching time zone rule, or None if no rule
          covers the date.
    """
    expected_region = region or self.region
    for rule in self._rules.values():
      if rule.region == expected_region and rule.CoversDate(date_value):
        return rule
    return None


class TimeZoneRuleRegistry:
  """Registry of announcement revisions with support for partial retraction."""

  def __init__(self):
    """Initializes a time zone rule registry."""
    super().__init__()
    self._announcements = {}
    self._retractions = {}

  def RegisterAnnouncement(self, announcement):
    """Registers an announcement revision.

    Args:
      announcement (TimeZoneAnnouncement): announcement revision.

    Raises:
      KeyError: if this revision was already registered.
    """
    version_key = (announcement.reference, announcement.version)
    if version_key in self._announcements:
      raise KeyError(
          "Announcement revision: "
          f"{announcement.reference:s} {announcement.version:s} already "
          "set.")
    self._announcements[version_key] = announcement

  def GetAnnouncement(self, reference, version):
    """Retrieves a specific announcement revision.

    Args:
      reference (str): stable reference of the announcement.
      version (str): version of the revision.

    Returns:
      TimeZoneAnnouncement: announcement revision.

    Raises:
      KeyError: if the revision is not registered.
    """
    version_key = (reference, version)
    if version_key not in self._announcements:
      raise KeyError(
          f"Announcement revision: {reference:s} {version:s} not set.")
    return self._announcements[version_key]

  def RegisterRetraction(self, retraction):
    """Registers a partial withdrawal of an announcement.

    Retractions are cumulative. The rules named in every registered
    retraction are considered withdrawn.

    Args:
      retraction (RuleRetraction): partial rule withdrawal.

    Raises:
      KeyError: if the referenced announcement is not registered.
    """
    announcement_reference = retraction.announcement_reference
    references = {
        reference for reference, _version in self._announcements}
    if announcement_reference not in references:
      raise KeyError(
          f"Announcement: {announcement_reference:s} not set.")

    retraction_key = (
        announcement_reference, retraction.announcement_version)
    existing = self._retractions.get(retraction_key)
    if existing is None:
      self._retractions[retraction_key] = retraction
      return

    merged_identifiers = existing.rule_identifiers | retraction.rule_identifiers
    self._retractions[retraction_key] = RuleRetraction(
        announcement_reference=announcement_reference,
        rule_identifiers=merged_identifiers,
        announcement_version=existing.announcement_version,
        reason="; ".join(
            part for part in (existing.reason, retraction.reason) if part),
        effective_date=max(
            existing.effective_date, retraction.effective_date))

  def GetRetraction(self, announcement_reference, announcement_version=None):
    """Retrieves the cumulative retraction of an announcement.

    Args:
      announcement_reference (str): reference of the announcement.
      announcement_version (Optional[str]): version of the announcement
          revision, or None to retrieve a revision independent retraction.

    Returns:
      RuleRetraction | None: cumulative retraction, or None if no part of
          the announcement was withdrawn.
    """
    retraction = self._retractions.get(
        (announcement_reference, announcement_version))
    if retraction is not None or announcement_version is None:
      return retraction
    return self._retractions.get((announcement_reference, None))

  def IsRuleWithdrawn(
      self,
      announcement_reference,
      rule_identifier,
      announcement_version=None):
    """Determines whether a specific rule is currently withdrawn.

    Args:
      announcement_reference (str): reference of the announcement.
      rule_identifier (str): identifier of the rule.
      announcement_version (Optional[str]): version of the announcement
          revision in which the rule was published.

    Returns:
      bool: True if the rule is part of a registered retraction.
    """
    retraction = self._retractions.get(
        (announcement_reference, announcement_version))
    if retraction is None and announcement_version is not None:
      retraction = self._retractions.get(
          (announcement_reference, None))
    if retraction is None:
      return False
    return retraction.WithdrawsRule(rule_identifier)

  def ResolveRule(self, reference, version, date_value, region=None):
    """Resolves the rule that applies on a date under a specific revision.

    Args:
      reference (str): stable reference of the announcement.
      version (str): version of the revision that was used for the original
          conversion.
      date_value (datetime.date): date for which to resolve the rule.
      region (Optional[str]): region that must match the rule.

    Returns:
      TimeZoneRule: time zone rule in effect on the date.

    Raises:
      KeyError: if the announcement revision is not registered or the rule
          is withdrawn.
      ValueError: if no rule in the revision covers the date.
    """
    announcement = self.GetAnnouncement(reference, version)
    rule = announcement.FindRuleForDate(date_value, region=region)
    if rule is None:
      raise ValueError(
          "No rule covers the requested date in announcement: "
          f"{reference:s} {version:s}.")

    if self.IsRuleWithdrawn(reference, rule.identifier, version):
      raise KeyError(
          f"Rule: {rule.identifier:s} of announcement: {reference:s} was "
          "withdrawn.")
    return rule
