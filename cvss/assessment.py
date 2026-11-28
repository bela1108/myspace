# Copyright (c) 2026 Red Hat, Inc.
# License: LGPLv3+

"""
Versioned, zone-aware security assessments on top of CVSS vectors.

A single advisory can affect more than one deployment ("zone"). Each zone may
apply different environmental metrics and a different remediation threshold, so
the single shared conclusion produced by a plain CVSS vector is not enough. This
module keeps one independent :class:`ZoneAssessment` per zone and snapshots every
change inside an :class:`AssessmentReport`, leaving all previous versions
available.

Zones are strictly isolated: a zone without sufficient environmental evidence is
flagged for follow-up instead of inheriting the metrics, thresholds, or
assumptions of another zone.
"""

from __future__ import unicode_literals

import copy
from datetime import datetime

try:
    from datetime import timezone
except ImportError:  # pragma: no cover - Python 2 fallback
    timezone = None

from .cvss2 import CVSS2
from .cvss3 import CVSS3
from .cvss4 import CVSS4
from .exceptions import (
    AssessmentDuplicateZoneError,
    AssessmentError,
    AssessmentMissingEvidenceError,
    AssessmentZoneNotFoundError,
)


def _utc_now_iso():
    if timezone is not None:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return datetime.utcnow().isoformat() + "Z"


#: Severity levels ordered from least to most severe.
SEVERITY_ORDER = ("None", "Low", "Medium", "High", "Critical")

#: Not-defined marker per CVSS generation (CVSS2 uses ``ND``, v3/v4 use ``X``).
NOT_DEFINED_VALUES = {
    2: frozenset(("ND",)),
    3: frozenset(("X",)),
    4: frozenset(("X",)),
}

#: Environmental (deployment-specific) metrics per supported CVSS generation.
ENVIRONMENTAL_METRICS = {
    # CVSS2 has no modified metrics; the optional environmental group describes
    # the deployment via collateral damage, target distribution and requirements.
    2: ("CDP", "TD", "CR", "IR", "AR"),
    3: (
        "CR",
        "IR",
        "AR",
        "MAV",
        "MAC",
        "MPR",
        "MUI",
        "MS",
        "MC",
        "MI",
        "MA",
    ),
    4: (
        "E",
        "CR",
        "IR",
        "AR",
        "MAV",
        "MAC",
        "MAT",
        "MPR",
        "MUI",
        "MVC",
        "MVI",
        "MVA",
        "MSC",
        "MSI",
        "MSA",
        "S",
        "AU",
        "R",
        "V",
        "RE",
        "U",
    ),
}

#: Human-readable remediation decisions, ordered from least to most urgent.
DISPOSITION_ORDER = ("monitor", "schedule", "expedite")


def _cvss_generation(vector):
    """Returns the CVSS generation (2, 3 or 4) for a vector string."""
    if vector.startswith("CVSS:4."):
        return 4
    if vector.startswith("CVSS:3."):
        return 3
    if not vector.startswith("CVSS:"):
        return 2
    raise AssessmentError('Unable to determine CVSS generation for vector "{0}"'.format(vector))


def _parse_cvss(vector):
    """Builds the matching CVSS object for a vector string."""
    generation = _cvss_generation(vector)
    if generation == 2:
        return CVSS2(vector)
    if generation == 3:
        return CVSS3(vector)
    return CVSS4(vector)


def _raw_metrics(cvss_object):
    """
    Returns only the metrics that were present in the original vector. Metrics
    filled in from base values or marked as not defined are excluded so that
    missing evidence can be detected.
    """
    original = getattr(cvss_object, "original_metrics", None)
    if original is None:
        original = cvss_object.metrics
    return dict(original)


def _severity_rank(severity):
    return SEVERITY_ORDER.index(severity)


class ZoneAssessment(object):
    """
    Independent assessment of an advisory for a single deployment zone.

    Each zone owns its own CVSS vector (with its own environmental metrics),
    remediation threshold and supporting evidence. Assessments never share state:
    changing one zone can never alter the score, metrics or rationale of another.

    Args:
        zone (str): unique zone identifier, e.g. ``"zone-a"``.
        vector (str): full CVSS vector including the zone's environmental metrics.
        threshold (str): minimum severity that triggers expedited remediation, one
            of :data:`SEVERITY_ORDER`.
        evidence (dict|None): optional mapping of evidence references. Values that
            evaluate to false are treated as missing evidence.
        required_evidence (iterable|None): evidence keys that must be present and
            non-empty before the assessment is accepted.

    Raises:
        AssessmentError: if the threshold is not a valid severity.
        AssessmentMissingEvidenceError: if required or environmental evidence is
            missing for this zone.
    """

    def __init__(self, zone, vector, threshold, evidence=None, required_evidence=None):
        self.zone = zone
        self.threshold = self._check_threshold(threshold)
        self.evidence = dict(evidence) if evidence else {}
        self.required_evidence = tuple(required_evidence) if required_evidence else ()

        self.cvss = _parse_cvss(vector)
        self.generation = _cvss_generation(vector)
        self.vector = self.cvss.clean_vector()

        self.missing_evidence = self._check_evidence()
        if self.missing_evidence:
            raise AssessmentMissingEvidenceError(
                'Zone "{0}" is missing evidence: {1}. Provide the evidence for this '
                "zone; assumptions from another zone are not accepted.".format(
                    zone, ", ".join(self.missing_evidence)
                )
            )

        self.score = self._score()
        self.severity = self._severity()
        self.disposition, self.rationale = self._disposition()

    @staticmethod
    def _check_threshold(threshold):
        if threshold not in SEVERITY_ORDER:
            raise AssessmentError(
                'Invalid threshold "{0}", expected one of {1}'.format(
                    threshold, ", ".join(SEVERITY_ORDER)
                )
            )
        return threshold

    def _check_evidence(self):
        missing = []
        for key in self.required_evidence:
            if not self.evidence.get(key):
                missing.append(key)

        raw_metrics = _raw_metrics(self.cvss)
        undefined = NOT_DEFINED_VALUES[self.generation]
        for metric in ENVIRONMENTAL_METRICS[self.generation]:
            value = raw_metrics.get(metric)
            if value is None or value in undefined:
                missing.append(metric)
        # Preserve insertion order while removing duplicates.
        return list(dict.fromkeys(missing))

    def _score(self):
        scores = self.cvss.scores()
        if self.generation == 4:
            return scores[0]
        # CVSS2/3 expose (base, temporal, environmental); the environmental score
        # is the one that reflects the zone's deployment context.
        return scores[-1]

    def _severity(self):
        severities = self.cvss.severities()
        if self.generation == 4:
            return severities[0]
        return severities[-1]

    def _disposition(self):
        if _severity_rank(self.severity) >= _severity_rank(self.threshold):
            disposition = DISPOSITION_ORDER[2]
            rationale = (
                'severity "{0}" meets or exceeds zone "{1}" threshold "{2}"'.format(
                    self.severity, self.zone, self.threshold
                )
            )
        else:
            disposition = DISPOSITION_ORDER[1]
            rationale = (
                'severity "{0}" is below zone "{1}" threshold "{2}"'.format(
                    self.severity, self.zone, self.threshold
                )
            )
        return disposition, rationale

    def with_threshold(self, threshold):
        """
        Returns a copy of this assessment with a new threshold. The CVSS vector,
        score, severity and evidence are preserved; only the threshold and the
        derived disposition can change.
        """
        return ZoneAssessment(
            self.zone,
            self.vector,
            threshold,
            evidence=copy.deepcopy(self.evidence),
            required_evidence=self.required_evidence,
        )

    def snapshot(self):
        """Returns a plain, JSON-serializable snapshot of this assessment."""
        return {
            "zone": self.zone,
            "generation": self.generation,
            "vector": self.vector,
            "score": self.score,
            "severity": self.severity,
            "threshold": self.threshold,
            "disposition": self.disposition,
            "rationale": self.rationale,
            "evidence": copy.deepcopy(self.evidence),
            "missing_evidence": list(self.missing_evidence),
        }

    def __eq__(self, other):
        if not isinstance(other, ZoneAssessment):
            return NotImplemented
        return self.snapshot() == other.snapshot()

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __repr__(self):
        return "ZoneAssessment({0!r}, {1!r}, {2!r}) -> {3}".format(
            self.zone, self.vector, self.threshold, self.disposition
        )


class AssessmentReport(object):
    """
    Versioned collection of independent :class:`ZoneAssessment` results.

    Every mutation (adding a zone or changing a threshold) appends a new immutable
    version instead of overwriting the previous conclusion. Each version holds one
    result per affected zone, replacing the old model of a single report-wide
    conclusion.
    """

    def __init__(self, advisory_id):
        self.advisory_id = advisory_id
        self.versions = []
        self._zones = {}
        self._record("created")

    def _record(self, reason):
        snapshot = {
            "version": len(self.versions) + 1,
            "advisory_id": self.advisory_id,
            "reason": reason,
            "timestamp": _utc_now_iso(),
            "zones": {zone: assessment.snapshot() for zone, assessment in self._zones.items()},
        }
        self.versions.append(snapshot)
        return snapshot

    @property
    def current_version(self):
        return self.versions[-1]["version"]

    def zones(self):
        """Returns the sorted identifiers of all assessed zones."""
        return sorted(self._zones)

    def add_zone(self, assessment, reason="zone added"):
        """
        Registers a zone assessment and records a new report version.

        Raises:
            AssessmentDuplicateZoneError: if the zone is already assessed.
        """
        if not isinstance(assessment, ZoneAssessment):
            raise AssessmentError("add_zone() expects a ZoneAssessment instance")
        if assessment.zone in self._zones:
            raise AssessmentDuplicateZoneError(
                'Zone "{0}" is already assessed in report "{1}"'.format(
                    assessment.zone, self.advisory_id
                )
            )
        self._zones[assessment.zone] = assessment
        return self._record(reason)

    def get_zone(self, zone):
        """
        Returns the current assessment for a zone.

        Raises:
            AssessmentZoneNotFoundError: if no such zone exists.
        """
        try:
            return self._zones[zone]
        except KeyError:
            raise AssessmentZoneNotFoundError(
                'Unknown zone "{0}" in report "{1}"'.format(zone, self.advisory_id)
            )

    def change_threshold(self, zone, threshold, reason="threshold changed"):
        """
        Re-evaluates a single zone with a new threshold and records a new version.

        Only the targeted zone is rebuilt. Its vector, score and severity stay
        unchanged, and every other zone keeps the exact same metrics, score and
        disposition rationale.
        """
        previous = self.get_zone(zone)
        updated = previous.with_threshold(threshold)
        self._zones[zone] = updated
        self._record('{0}: {1}'.format(reason, zone))
        return updated

    def results(self, version=None):
        """
        Returns the mapping of zone identifier to assessment snapshot. By default
        the current version is returned; an explicit version number returns the
        historical, immutable snapshot.
        """
        if version is None:
            return copy.deepcopy(self.versions[-1]["zones"])
        if not isinstance(version, int) or version < 1 or version > len(self.versions):
            raise AssessmentError(
                "Unknown report version {0!r}, report has {1} version(s)".format(
                    version, len(self.versions)
                )
            )
        return copy.deepcopy(self.versions[version - 1]["zones"])

    def export(self, version=None):
        """
        Exports a report version as a plain, JSON-serializable dictionary. The
        current version is exported unless an explicit version is requested.
        """
        if version is None:
            source = self.versions[-1]
        else:
            if not isinstance(version, int) or version < 1 or version > len(self.versions):
                raise AssessmentError(
                    "Unknown report version {0!r}, report has {1} version(s)".format(
                        version, len(self.versions)
                    )
                )
            source = self.versions[version - 1]
        return copy.deepcopy(source)
