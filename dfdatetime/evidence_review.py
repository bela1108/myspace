"""Exhibit library and review workflow for withdrawn time zone announcements.

Exhibit reports are admitted once their date and time values have been
converted to UTC. Every admission keeps the provenance of the conversion.
When part of an announcement is withdrawn, only exhibits whose provenance
points at a withdrawn rule lose their basis. Exhibits in an unaffected time
period, and exhibits carrying a genuine independent UTC offset, keep their
previous admission without being reopened.
"""

import datetime
import enum

from dfdatetime import conversion_provenance


class ReviewStatus(enum.Enum):
  """Status of an exhibit review."""

  ADMITTED = "admitted"
  OPEN = "open"
  REAFFIRMED = "reaffirmed"
  SUPERSEDED = "superseded"


class ReviewRequest:
  """Retroactively openable request to re-examine an exhibit.

  A review request can be created before a replacement rule exists. It
  remains open until an analyst re-converts the exhibit against a rule that
  is not withdrawn, at which point the original admission is retroactively
  reaffirmed or superseded.

  Attributes:
    request_identifier (str): unique identifier of the request.
    exhibit_identifier (str): identifier of the affected exhibit.
    announcement_reference (str): reference of the partially withdrawn
        announcement.
    withdrawn_rule_identifier (str): identifier of the withdrawn rule.
    reason (str): human readable reason for the request.
    raised_on (datetime.date): date on which the request was raised.
    status (ReviewStatus): current status of the request.
    resolved_on (datetime.date | None): date on which the request was
        resolved.
    resolution_note (str | None): note recorded when the request was
        resolved.
  """

  def __init__(
      self,
      request_identifier,
      exhibit_identifier,
      announcement_reference,
      withdrawn_rule_identifier,
      reason,
      raised_on=None):
    """Initializes a review request.

    Args:
      request_identifier (str): unique identifier of the request.
      exhibit_identifier (str): identifier of the affected exhibit.
      announcement_reference (str): reference of the partially withdrawn
          announcement.
      withdrawn_rule_identifier (str): identifier of the withdrawn rule.
      reason (str): human readable reason for the request.
      raised_on (Optional[datetime.date]): date on which the request was
          raised, which defaults to the current date.
    """
    super().__init__()
    self.request_identifier = request_identifier
    self.exhibit_identifier = exhibit_identifier
    self.announcement_reference = announcement_reference
    self.withdrawn_rule_identifier = withdrawn_rule_identifier
    self.reason = reason
    self.raised_on = raised_on or datetime.date.today()
    self.status = ReviewStatus.OPEN
    self.resolved_on = None
    self.resolution_note = None

  @property
  def is_open(self):
    """bool: True if the request still awaits resolution."""
    return self.status == ReviewStatus.OPEN

  def Resolve(self, status, resolution_note, resolved_on=None):
    """Resolves the review request.

    Args:
      status (ReviewStatus): final status, either REAFFIRMED or
          SUPERSEDED.
      resolution_note (str): note describing the resolution.
      resolved_on (Optional[datetime.date]): date on which the request was
          resolved, which defaults to the current date.

    Raises:
      ValueError: if the status is not a valid final review status.
    """
    if status not in (ReviewStatus.REAFFIRMED, ReviewStatus.SUPERSEDED):
      raise ValueError(
          "Review requests can only be resolved as reaffirmed or "
          "superseded.")

    self.status = status
    self.resolution_note = resolution_note
    self.resolved_on = resolved_on or datetime.date.today()


class EvidenceRecord:
  """Forensic exhibit with a converted timestamp and its admission state.

  Attributes:
    identifier (str): unique identifier of the exhibit.
    description (str): human readable description of the exhibit.
    region (str): region that the exhibit relates to.
    provenanced_timestamp
        (conversion_provenance.ProvenancedTimestamp): converted timestamp
        and its provenance.
    status (ReviewStatus): current admission status.
    review_request (ReviewRequest | None): open or resolved review request,
        or None if the exhibit was never reopened.
  """

  def __init__(
      self, identifier, description, region, provenanced_timestamp):
    """Initializes an evidence record.

    Args:
      identifier (str): unique identifier of the exhibit.
      description (str): human readable description of the exhibit.
      region (str): region that the exhibit relates to.
      provenanced_timestamp
          (conversion_provenance.ProvenancedTimestamp): converted
          timestamp and its provenance.
    """
    super().__init__()
    self.identifier = identifier
    self.description = description
    self.region = region
    self.provenanced_timestamp = provenanced_timestamp
    self.status = ReviewStatus.ADMITTED
    self.review_request = None

  @property
  def provenance(self):
    """ConversionProvenance: provenance of the underlying conversion."""
    return self.provenanced_timestamp.provenance

  @property
  def has_independent_offset(self):
    """bool: True if the exhibit carries a genuine independent UTC offset."""
    return (
        self.provenance.basis
        == conversion_provenance.BASIS_INDEPENDENT_OFFSET)

  @property
  def is_admitted(self):
    """bool: True while the current admission remains in force."""
    return self.status in (
        ReviewStatus.ADMITTED, ReviewStatus.REAFFIRMED)

  def OpenReview(self, review_request):
    """Opens a review request against the exhibit.

    Args:
      review_request (ReviewRequest): review request to attach.

    Raises:
      ValueError: if the request targets another exhibit.
    """
    if review_request.exhibit_identifier != self.identifier:
      raise ValueError("Review request targets a different exhibit.")

    self.review_request = review_request
    self.status = ReviewStatus.OPEN

  def Reaffirm(self, resolution_note, resolved_on=None):
    """Reaffirms the admission after review.

    Args:
      resolution_note (str): note describing the reaffirmation.
      resolved_on (Optional[datetime.date]): date on which the review was
          resolved.
    """
    if self.review_request is None:
      raise ValueError("No open review request exists for this exhibit.")

    self.review_request.Resolve(
        ReviewStatus.REAFFIRMED, resolution_note,
        resolved_on=resolved_on)
    self.status = ReviewStatus.REAFFIRMED

  def Supersede(
      self,
      replacement_timestamp,
      resolution_note,
      resolved_on=None):
    """Supersedes the admission with a replacement conversion.

    Args:
      replacement_timestamp
          (conversion_provenance.ProvenancedTimestamp): replacement
          converted timestamp.
      resolution_note (str): note describing the supersession.
      resolved_on (Optional[datetime.date]): date on which the review was
          resolved.
    """
    if self.review_request is None:
      raise ValueError("No open review request exists for this exhibit.")

    self.review_request.Resolve(
        ReviewStatus.SUPERSEDED, resolution_note,
        resolved_on=resolved_on)
    self.provenanced_timestamp = replacement_timestamp
    self.status = ReviewStatus.SUPERSEDED


class EvidenceLibrary:
  """Collection of evidence records supporting retraction driven review."""

  def __init__(self):
    """Initializes an evidence library."""
    super().__init__()
    self._records = {}

  def AddRecord(self, record):
    """Adds an evidence record.

    Args:
      record (EvidenceRecord): evidence record.

    Raises:
      KeyError: if the exhibit identifier is already present.
    """
    if record.identifier in self._records:
      raise KeyError(f"Evidence record: {record.identifier:s} already set.")
    self._records[record.identifier] = record

  def GetRecord(self, identifier):
    """Retrieves an evidence record.

    Args:
      identifier (str): identifier of the exhibit.

    Returns:
      EvidenceRecord: evidence record.

    Raises:
      KeyError: if the exhibit is not present.
    """
    if identifier not in self._records:
      raise KeyError(f"Evidence record: {identifier:s} not set.")
    return self._records[identifier]

  def GetRecords(self):
    """Retrieves all evidence records.

    Returns:
      tuple[EvidenceRecord, ...]: evidence records ordered by identifier.
    """
    return tuple(
        self._records[identifier] for identifier in sorted(self._records))

  def GetRecordsDependingOn(self, announcement_reference):
    """Retrieves records whose conversion relies on an announcement.

    Independent offset records are never returned.

    Args:
      announcement_reference (str): reference of the announcement.

    Returns:
      tuple[EvidenceRecord, ...]: announcement dependent evidence records.
    """
    return tuple(
        record for record in self.GetRecords()
        if record.provenance.depends_on_announcement
        and record.provenance.announcement_reference
        == announcement_reference)

  def GetAffectedRecords(self, retraction):
    """Retrieves records invalidated by a partial retraction.

    Args:
      retraction (time_zone_rules.RuleRetraction): partial announcement
          withdrawal.

    Returns:
      tuple[EvidenceRecord, ...]: records whose provenance points at a
          withdrawn rule.
    """
    return tuple(
        record for record in self.GetRecords()
        if record.provenanced_timestamp.IsAffectedByRetraction(retraction))


class ReviewCoordinator:
  """Coordinates review requests after an announcement is withdrawn."""

  def __init__(self, rule_registry, evidence_library):
    """Initializes a review coordinator.

    Args:
      rule_registry (time_zone_rules.TimeZoneRuleRegistry): registry
          holding announcement revisions and retractions.
      evidence_library (EvidenceLibrary): library of evidence records.
    """
    super().__init__()
    self.rule_registry = rule_registry
    self.evidence_library = evidence_library
    self._review_requests = {}

  @property
  def review_requests(self):
    """tuple[ReviewRequest, ...]: requests ordered by identifier."""
    return tuple(
        self._review_requests[identifier]
        for identifier in sorted(self._review_requests))

  def WithdrawAnnouncementRules(self, retraction):
    """Registers a retraction and raises requests for affected exhibits.

    Only exhibits whose provenance names one of the withdrawn rules are
    reopened. Exhibits in unaffected time periods and exhibits with an
    independent UTC offset retain their previous admission.

    Args:
      retraction (time_zone_rules.RuleRetraction): partial announcement
          withdrawal.

    Returns:
      tuple[ReviewRequest, ...]: review requests raised for affected
          exhibits.
    """
    self.rule_registry.RegisterRetraction(retraction)

    affected_records = self.evidence_library.GetAffectedRecords(retraction)
    raised_requests = []
    for record in affected_records:
      request_identifier = (
          f"RR-{record.identifier}-{retraction.effective_date.isoformat()}")
      review_request = ReviewRequest(
          request_identifier=request_identifier,
          exhibit_identifier=record.identifier,
          announcement_reference=retraction.announcement_reference,
          withdrawn_rule_identifier=record.provenance.rule_identifier,
          reason=retraction.reason or "Announcement rule withdrawn.",
          raised_on=retraction.effective_date)
      record.OpenReview(review_request)
      self._review_requests[request_identifier] = review_request
      raised_requests.append(review_request)

    return tuple(raised_requests)

  def GetOpenRequests(self):
    """Retrieves review requests that have not yet been resolved.

    Returns:
      tuple[ReviewRequest, ...]: open review requests.
    """
    return tuple(
        request for request in self.review_requests if request.is_open)

  def ReaffirmWithCurrentRule(
      self,
      exhibit_identifier,
      resolution_note,
      resolved_on=None):
    """Reaffirms an exhibit when its rule is still valid.

    Args:
      exhibit_identifier (str): identifier of the exhibit.
      resolution_note (str): note describing the reaffirmation.
      resolved_on (Optional[datetime.date]): date on which the review was
          resolved.

    Raises:
      KeyError: if the announcement rule was withdrawn and cannot support
          reaffirmation.
      ValueError: if the exhibit has no open review request.
    """
    record = self.evidence_library.GetRecord(exhibit_identifier)
    if record.review_request is None or not record.review_request.is_open:
      raise ValueError(
          f"Exhibit: {exhibit_identifier:s} has no open review request.")

    provenance = record.provenance
    self.rule_registry.ResolveRule(
        provenance.announcement_reference,
        provenance.rule_version,
        provenance.effective_date,
        region=provenance.region)
    record.Reaffirm(resolution_note, resolved_on=resolved_on)

  def ResolveWithReplacementRule(
      self,
      exhibit_identifier,
      announcement_reference,
      rule_version,
      resolution_note,
      resolved_on=None):
    """Re-converts an exhibit against a replacement announcement revision.

    The replacement rule must be in effect and must not itself be
    withdrawn. If the resulting UTC timestamp is unchanged the original
    admission is reaffirmed, otherwise it is superseded.

    Args:
      exhibit_identifier (str): identifier of the exhibit.
      announcement_reference (str): reference of the replacement
          announcement revision.
      rule_version (str): version of the replacement announcement
          revision.
      resolution_note (str): note describing the resolution.
      resolved_on (Optional[datetime.date]): date on which the review was
          resolved.

    Returns:
      ReviewStatus: final status of the exhibit.

    Raises:
      ValueError: if the exhibit has no open review request.
    """
    record = self.evidence_library.GetRecord(exhibit_identifier)
    if record.review_request is None or not record.review_request.is_open:
      raise ValueError(
          f"Exhibit: {exhibit_identifier:s} has no open review request.")

    provenance = record.provenance
    replacement_rule = self.rule_registry.ResolveRule(
        announcement_reference,
        rule_version,
        provenance.effective_date,
        region=provenance.region)

    replacement_converted_on = None
    if resolved_on is not None:
      replacement_converted_on = datetime.datetime.combine(
          resolved_on, datetime.time(tzinfo=datetime.timezone.utc))

    replacement_timestamp = (
        conversion_provenance.ProvenancedTimestamp.ConvertWithRule(
            local_timestamp=record.provenanced_timestamp.local_timestamp,
            rule=replacement_rule,
            announcement_reference=announcement_reference,
            region=provenance.region,
            original_offset_minutes=provenance.original_offset_minutes,
            effective_date=provenance.effective_date,
            converted_on=replacement_converted_on))

    if (
        replacement_timestamp.utc_timestamp
        == record.provenanced_timestamp.utc_timestamp):
      record.Reaffirm(resolution_note, resolved_on=resolved_on)
      return ReviewStatus.REAFFIRMED

    record.Supersede(
        replacement_timestamp, resolution_note, resolved_on=resolved_on)
    return ReviewStatus.SUPERSEDED
