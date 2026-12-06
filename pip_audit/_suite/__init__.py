"""
Suite-matrix adjudication for mutually exclusive Python extras.

This subpackage keeps a reviewable boundary for each combination of mutually
exclusive extras across the directory dependency source, environment
resolution and signed approval output stages. Vulnerability descriptions are
summarized across suites, but release eligibility is always adjudicated per
suite combination; a waiver scoped to one combination never covers another
combination, even when the same physical package and the same vulnerability
record are present in both.
"""

from pip_audit._suite.adjudicator import SuiteMatrixAdjudicator, merge_suite_findings
from pip_audit._suite.advisory import AdvisoryLoadError, OfflineAdvisoryService
from pip_audit._suite.loading import (
    MatrixLoadError,
    SuiteMatrixError,
    WaiverError,
    load_matrix,
    load_waiver,
    recognize_build_environment,
    validate_waiver_against_matrix,
)
from pip_audit._suite.model import (
    ENVIRONMENT_SCHEMA,
    MATRIX_SCHEMA,
    REPORT_SCHEMA,
    SIGNOFF_SCHEMA,
    WAIVER_SCHEMA,
    BuildEnvironment,
    ExclusiveGroup,
    FindingDisposition,
    GateStatus,
    MergedVulnerability,
    PackageUse,
    ReviewBoundary,
    StageRef,
    SuiteDecision,
    SuiteFinding,
    SuiteMatrixReport,
    SuiteResult,
    SuiteSpec,
    VulnerabilityOccurrence,
    WaiverDocument,
    WaiverScope,
)
from pip_audit._suite.report import (
    build_signoff,
    render_json,
    render_markdown,
    render_signoff_json,
)

__all__ = [
    "AdvisoryLoadError",
    "BuildEnvironment",
    "ENVIRONMENT_SCHEMA",
    "ExclusiveGroup",
    "FindingDisposition",
    "GateDecision",
    "GateStatus",
    "MATRIX_SCHEMA",
    "MatrixLoadError",
    "MergedVulnerability",
    "OfflineAdvisoryService",
    "PackageUse",
    "REPORT_SCHEMA",
    "ReviewBoundary",
    "SIGNOFF_SCHEMA",
    "StageRef",
    "SuiteDecision",
    "SuiteFinding",
    "SuiteMatrixAdjudicator",
    "SuiteMatrixError",
    "SuiteMatrixReport",
    "SuiteResult",
    "SuiteSpec",
    "WAIVER_SCHEMA",
    "WaiverDocument",
    "WaiverError",
    "WaiverScope",
    "VulnerabilityOccurrence",
    "build_signoff",
    "load_matrix",
    "load_waiver",
    "merge_suite_findings",
    "recognize_build_environment",
    "render_json",
    "render_markdown",
    "render_signoff_json",
    "validate_waiver_against_matrix",
]
