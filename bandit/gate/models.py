"""Data model for gate observations, coverage and findings."""

from dataclasses import dataclass
from dataclasses import field
from typing import Any

from bandit.gate.config import config_fingerprint
from bandit.gate.config import normalise_config_path


SEVERITIES = ("UNDEFINED", "LOW", "MEDIUM", "HIGH")


def _severity(value):
    value = str(value or "UNDEFINED").upper()
    if value not in SEVERITIES:
        raise ValueError("unknown severity %r" % (value,))
    return value


def _optional_int(value):
    if value is None:
        return None
    return int(value)


@dataclass(frozen=True)
class Finding:
    """One Bandit result, before provenance is attached."""

    filename: str
    test_id: str
    test_name: str
    severity: str
    confidence: str = "UNDEFINED"
    line_number: int | None = None
    line_range: tuple[int, ...] = ()
    issue_text: str = ""
    cwe_id: int | None = None
    col_offset: int | None = None

    def __post_init__(self):
        object.__setattr__(
            self, "filename", normalise_config_path(self.filename)
        )
        object.__setattr__(self, "severity", _severity(self.severity))
        object.__setattr__(self, "confidence", _severity(self.confidence))
        object.__setattr__(
            self, "line_number", _optional_int(self.line_number)
        )
        object.__setattr__(
            self,
            "line_range",
            tuple(int(item) for item in (self.line_range or ())),
        )
        for name in ("test_id", "test_name", "issue_text"):
            object.__setattr__(self, name, str(getattr(self, name) or ""))

    @property
    def key(self):
        return (
            self.filename,
            self.line_number,
            self.test_id,
            self.severity,
            self.confidence,
        )

    @classmethod
    def from_mapping(cls, data):
        if isinstance(data, Finding):
            return data
        cwe = data.get("issue_cwe") or {}
        return cls(
            filename=data.get("filename", ""),
            test_id=data.get("test_id", ""),
            test_name=data.get("test_name", ""),
            severity=data.get("issue_severity", "UNDEFINED"),
            confidence=data.get("issue_confidence", "UNDEFINED"),
            line_number=data.get("line_number"),
            line_range=tuple(data.get("line_range") or ()),
            issue_text=data.get("issue_text", ""),
            cwe_id=cwe.get("id") if isinstance(cwe, dict) else None,
            col_offset=data.get("col_offset"),
        )

    def to_dict(self):
        return {
            "filename": self.filename,
            "test_id": self.test_id,
            "test_name": self.test_name,
            "severity": self.severity,
            "confidence": self.confidence,
            "line_number": self.line_number,
            "line_range": list(self.line_range),
            "issue_text": self.issue_text,
            "cwe_id": self.cwe_id,
            "col_offset": self.col_offset,
        }


@dataclass(frozen=True)
class ScanError:
    """A file Bandit could not observe (for example, a parse failure)."""

    filename: str
    reason: str

    def __post_init__(self):
        object.__setattr__(
            self, "filename", normalise_config_path(self.filename)
        )
        object.__setattr__(self, "reason", str(self.reason or ""))

    @classmethod
    def from_mapping(cls, data):
        if isinstance(data, ScanError):
            return data
        if isinstance(data, str):
            return cls(filename="", reason=data)
        return cls(
            filename=data.get("filename", ""),
            reason=data.get("reason", data.get("message", "")),
        )

    def to_dict(self):
        return {"filename": self.filename, "reason": self.reason}


@dataclass(frozen=True)
class FindingSource:
    """Provenance for an occurrence of a finding."""

    observation_id: str
    lens_id: str
    config_fingerprint: str
    domain: str
    source: str | None = None
    scanner: str = "bandit"
    scanner_version: str | None = None

    def to_dict(self):
        return {
            "observation_id": self.observation_id,
            "lens_id": self.lens_id,
            "config_fingerprint": self.config_fingerprint,
            "domain": self.domain,
            "source": self.source,
            "scanner": self.scanner,
            "scanner_version": self.scanner_version,
        }


@dataclass(frozen=True)
class Observation:
    """One Bandit run and the scope it actually observed."""

    observation_id: str
    config: Any = None
    lens_id: str | None = None
    config_fingerprint: str | None = None
    domain: str = "unspecified"
    covered_paths: tuple[str, ...] = ()
    findings: tuple[Finding, ...] = ()
    errors: tuple[ScanError, ...] = ()
    source: str | None = None
    scanner: str = "bandit"
    scanner_version: str | None = None

    def __post_init__(self):
        observation_id = str(self.observation_id or "").strip()
        if not observation_id:
            raise ValueError("observation_id must not be empty")
        object.__setattr__(self, "observation_id", observation_id)
        object.__setattr__(
            self,
            "covered_paths",
            tuple(
                normalise_config_path(str(item))
                for item in (self.covered_paths or ())
            ),
        )
        object.__setattr__(
            self,
            "findings",
            tuple(
                Finding.from_mapping(item)
                for item in (self.findings or ())
            ),
        )
        object.__setattr__(
            self,
            "errors",
            tuple(
                ScanError.from_mapping(item)
                for item in (self.errors or ())
            ),
        )
        fingerprint = self.config_fingerprint
        if fingerprint is None and (self.config is None or self.config == {}):
            fingerprint = "default:no-config"
        elif fingerprint is None:
            fingerprint = config_fingerprint(self.config)
        object.__setattr__(self, "config_fingerprint", fingerprint)
        object.__setattr__(self, "domain", str(self.domain or "unspecified"))
        object.__setattr__(self, "scanner", str(self.scanner or "bandit"))
        if self.scanner_version is not None:
            object.__setattr__(
                self, "scanner_version", str(self.scanner_version)
            )

    @property
    def lens_key(self):
        """Identity of the observation method.

        Repeated run IDs do not create a new lens.  Only a distinct effective
        configuration does.  An explicit lens ID is used only when the
        observation has no configuration identity at all.
        """
        # An effective configuration always defines the lens.  Two runs that
        # share it remain duplicates even if they carry different run IDs or
        # labels.  An explicit lens ID is only used when no configuration was
        # supplied at all.
        if self.config_fingerprint != "default:no-config":
            return (
                "config",
                self.scanner,
                self.scanner_version or "",
                self.config_fingerprint,
            )
        if self.lens_id:
            return ("explicit", str(self.lens_id))
        return (
            "default",
            self.scanner,
            self.scanner_version or "",
        )

    @property
    def effective_lens_id(self):
        if (
            self.config_fingerprint == "default:no-config"
            and self.lens_id
        ):
            return str(self.lens_id)
        suffix = self.config_fingerprint.split(":")[-1][:12]
        version = "/%s" % self.scanner_version if self.scanner_version else ""
        return "%s%s:%s" % (self.scanner, version, suffix)

    @property
    def finding_count(self):
        return len(self.findings)

    @property
    def error_count(self):
        return len(self.errors)

    def to_summary_dict(self):
        return {
            "observation_id": self.observation_id,
            "lens_id": self.effective_lens_id,
            "config_fingerprint": self.config_fingerprint,
            "domain": self.domain,
            "source": self.source,
            "scanner": self.scanner,
            "scanner_version": self.scanner_version,
            "covered_paths": list(self.covered_paths),
            "finding_count": self.finding_count,
            "error_count": self.error_count,
        }


def _default_blocking_severities():
    return frozenset({"HIGH"})


@dataclass(frozen=True)
class GatePolicy:
    """Caller-controlled gate thresholds.

    ``min_independent_observations`` is the number of distinct observation
    lenses the environment must have.  ``min_observers_per_artifact`` can be
    raised to 2 when every artifact must itself be observed twice; the
    default allows complementary lenses to cover different parts of the scope.
    """

    min_independent_observations: int = 2
    min_observers_per_artifact: int = 1
    blocking_severities: frozenset[str] = field(
        default_factory=_default_blocking_severities
    )
    block_on_scan_errors: bool = True

    def __post_init__(self):
        if int(self.min_independent_observations) < 1:
            raise ValueError("min_independent_observations must be >= 1")
        if int(self.min_observers_per_artifact) < 1:
            raise ValueError("min_observers_per_artifact must be >= 1")
        object.__setattr__(
            self,
            "min_independent_observations",
            int(self.min_independent_observations),
        )
        object.__setattr__(
            self,
            "min_observers_per_artifact",
            int(self.min_observers_per_artifact),
        )
        severities = self.blocking_severities
        if severities is None:
            severities = _default_blocking_severities()
        if isinstance(severities, str):
            severities = {severities}
        object.__setattr__(
            self,
            "blocking_severities",
            frozenset(_severity(item) for item in severities),
        )
        object.__setattr__(
            self, "block_on_scan_errors", bool(self.block_on_scan_errors)
        )

    @classmethod
    def from_mapping(cls, data):
        if isinstance(data, GatePolicy):
            return data
        data = data or {}
        return cls(
            min_independent_observations=data.get(
                "min_independent_observations", 2
            ),
            min_observers_per_artifact=data.get(
                "min_observers_per_artifact", 1
            ),
            blocking_severities=data.get(
                "blocking_severities", _default_blocking_severities()
            ),
            block_on_scan_errors=data.get("block_on_scan_errors", True),
        )


@dataclass(frozen=True)
class GateReason:
    code: str
    detail: str
    data: dict = field(default_factory=dict)

    def to_dict(self):
        return {
            "code": self.code,
            "detail": self.detail,
            "data": self.data,
        }


@dataclass(frozen=True)
class LensSummary:
    lens_id: str
    config_fingerprint: str
    scanner: str
    scanner_version: str | None
    observation_ids: tuple[str, ...]
    domains: tuple[str, ...]
    covered_paths: tuple[str, ...]
    observed_artifacts: tuple[str, ...]

    def to_dict(self):
        return {
            "lens_id": self.lens_id,
            "config_fingerprint": self.config_fingerprint,
            "scanner": self.scanner,
            "scanner_version": self.scanner_version,
            "observation_ids": list(self.observation_ids),
            "domains": list(self.domains),
            "covered_paths": list(self.covered_paths),
            "observed_artifacts": list(self.observed_artifacts),
        }


@dataclass(frozen=True)
class DuplicateGroup:
    lens_id: str
    config_fingerprint: str
    observation_ids: tuple[str, ...]
    observation_sources: tuple[str | None, ...]

    def to_dict(self):
        return {
            "lens_id": self.lens_id,
            "config_fingerprint": self.config_fingerprint,
            "observation_ids": list(self.observation_ids),
            "observation_sources": list(self.observation_sources),
        }


@dataclass(frozen=True)
class ArtifactCoverage:
    path: str
    observers: tuple[str, ...]
    observation_ids: tuple[str, ...]
    covered: bool
    required_observers: int

    @property
    def observer_count(self):
        return len(self.observers)

    def to_dict(self):
        return {
            "path": self.path,
            "covered": self.covered,
            "observer_count": self.observer_count,
            "observers": list(self.observers),
            "observation_ids": list(self.observation_ids),
            "required_observers": self.required_observers,
        }


@dataclass(frozen=True)
class CoverageReport:
    required: tuple[str, ...]
    artifacts: tuple[str, ...]
    items: tuple[ArtifactCoverage, ...]
    complete: bool
    mode: str
    union_covers_scope: bool

    @property
    def uncovered(self):
        return tuple(item.path for item in self.items if not item.covered)

    def to_dict(self):
        return {
            "required": list(self.required),
            "artifacts": list(self.artifacts),
            "complete": self.complete,
            "mode": self.mode,
            "union_covers_scope": self.union_covers_scope,
            "uncovered": list(self.uncovered),
            "items": [item.to_dict() for item in self.items],
        }


@dataclass(frozen=True)
class MergedFinding:
    finding: Finding
    sources: tuple[FindingSource, ...]
    in_scope: bool = True
    blocking: bool = False

    def to_dict(self):
        data = self.finding.to_dict()
        data.update(
            {
                "in_scope": self.in_scope,
                "blocking": self.blocking,
                "sources": [source.to_dict() for source in self.sources],
            }
        )
        return data


@dataclass(frozen=True)
class ErrorRecord:
    error: ScanError
    observation_id: str
    lens_id: str
    source: str | None

    def to_dict(self):
        data = self.error.to_dict()
        data.update(
            {
                "observation_id": self.observation_id,
                "lens_id": self.lens_id,
                "source": self.source,
            }
        )
        return data


@dataclass(frozen=True)
class GateResult:
    passed: bool
    reasons: tuple[GateReason, ...]
    scope: Any
    policy: GatePolicy
    observations: tuple[Observation, ...]
    lenses: tuple[LensSummary, ...]
    duplicates: tuple[DuplicateGroup, ...]
    coverage: CoverageReport
    findings: tuple[MergedFinding, ...]
    scan_errors: tuple[ErrorRecord, ...]

    @property
    def failed(self):
        return not self.passed

    @property
    def status(self):
        return "pass" if self.passed else "fail"

    @property
    def independent_observation_count(self):
        return len(self.lenses)

    @property
    def independent_observations_satisfied(self):
        return (
            self.independent_observation_count
            >= self.policy.min_independent_observations
        )

    @property
    def coverage_satisfied(self):
        return self.coverage.complete

    @property
    def findings_clear(self):
        return not self.blocking_findings

    @property
    def scan_errors_clear(self):
        return not self.scan_errors or not self.policy.block_on_scan_errors

    @property
    def blocking_findings(self):
        return tuple(item for item in self.findings if item.blocking)

    def counts_by_severity(self):
        counts = {severity: 0 for severity in SEVERITIES}
        for item in self.findings:
            counts[item.finding.severity] += 1
        return counts

    def to_dict(self):
        return {
            "passed": self.passed,
            "status": self.status,
            "checks": {
                "independent_observations": (
                    self.independent_observations_satisfied
                ),
                "coverage": self.coverage_satisfied,
                "findings": self.findings_clear,
                "scan_errors": self.scan_errors_clear,
            },
            "reasons": [reason.to_dict() for reason in self.reasons],
            "scope": {
                "root": self.scope.root,
                "required": list(self.scope.required),
                "artifacts": list(self.coverage.artifacts),
            },
            "policy": {
                "min_independent_observations": (
                    self.policy.min_independent_observations
                ),
                "min_observers_per_artifact": (
                    self.policy.min_observers_per_artifact
                ),
                "blocking_severities": sorted(
                    self.policy.blocking_severities
                ),
                "block_on_scan_errors": self.policy.block_on_scan_errors,
            },
            "observations": [
                observation.to_summary_dict()
                for observation in self.observations
            ],
            "independent_observations": {
                "count": self.independent_observation_count,
                "required": self.policy.min_independent_observations,
                "lenses": [lens.to_dict() for lens in self.lenses],
            },
            "duplicates": [group.to_dict() for group in self.duplicates],
            "coverage": self.coverage.to_dict(),
            "findings": {
                "counts_by_severity": self.counts_by_severity(),
                "blocking": [
                    item.to_dict() for item in self.blocking_findings
                ],
                "all": [item.to_dict() for item in self.findings],
            },
            "scan_errors": [
                error.to_dict() for error in self.scan_errors
            ],
        }
