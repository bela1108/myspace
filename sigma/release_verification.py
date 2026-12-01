"""Release verification module alias.

The implementation of the endpoint-by-endpoint release (publish) check lives in
sigma.release; this module provides the long descriptive module name and re-exports
the full public API for callers and tests that use the release_verification
vocabulary.
"""

from sigma.release import (
    SCHEMA_VERSION,
    EVIDENCE_KIND_LABELS_ZH,
    PACKAGE_STATUS_LABELS_ZH,
    STATUS_LABELS_ZH,
    CoverageReport,
    EndpointStatus,
    EndpointTarget,
    EndpointVerificationReport,
    EvidenceKind,
    ExternalEvidence,
    FieldCheck,
    FieldStatus,
    PackageReference,
    PackageStatus,
    PipelineItemScope,
    PipelineScope,
    ReleaseApproval,
    ReleaseVerificationReport,
    ReleaseVerifier,
    RuleConversionRecord,
    SigmaReleaseApprovalError,
    SigmaReleaseCheckError,
    check_backend_endpoint,
    check_release,
    extract_rule_fields,
    verify_release,
)

__all__ = [
    "SCHEMA_VERSION",
    "STATUS_LABELS_ZH",
    "PACKAGE_STATUS_LABELS_ZH",
    "EVIDENCE_KIND_LABELS_ZH",
    "EndpointStatus",
    "PackageStatus",
    "FieldStatus",
    "EvidenceKind",
    "ExternalEvidence",
    "FieldCheck",
    "PipelineItemScope",
    "PipelineScope",
    "RuleConversionRecord",
    "CoverageReport",
    "PackageReference",
    "EndpointTarget",
    "EndpointVerificationReport",
    "ReleaseApproval",
    "ReleaseVerificationReport",
    "ReleaseVerifier",
    "SigmaReleaseCheckError",
    "SigmaReleaseApprovalError",
    "verify_release",
    "check_release",
    "check_backend_endpoint",
    "extract_rule_fields",
    "ReleaseVerification",
    "ReleaseVerificationChecker",
    "verify_release_verification",
]

ReleaseVerification = ReleaseVerificationReport
ReleaseVerificationChecker = ReleaseVerifier
verify_release_verification = verify_release
