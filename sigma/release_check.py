"""Compatibility alias module for :mod:`sigma.release`.

The release verification (publish check) implementation lives in
:mod:`sigma.release`; this module exposes the same public API under names that
match the "release check" vocabulary used in tooling and tests.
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
    check_rule_package,
    check_release,
    extract_rule_fields,
    verify_release,
    verify_rule_package,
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
    "verify_rule_package",
    "check_rule_package",
    "check_backend_endpoint",
    "extract_rule_fields",
    # Descriptive aliases for the release-check vocabulary.
    "ReleaseChecker",
    "ReleaseCheckReport",
    "ReleaseCheckResult",
    "EndpointCheck",
    "SiteEndpoint",
    "EndpointSpec",
    "PublishVerifier",
    "verify_publish",
    "publish_check",
]

ReleaseChecker = ReleaseVerifier
PublishVerifier = ReleaseVerifier
ReleaseCheckReport = ReleaseVerificationReport
ReleaseCheckResult = EndpointVerificationReport
EndpointCheck = EndpointVerificationReport
SiteEndpoint = EndpointTarget
EndpointSpec = EndpointTarget
verify_publish = verify_release
publish_check = verify_release

# Additional vocabulary aliases matching common release-check naming.
ReleaseCheck = ReleaseVerifier
ReleaseGate = ReleaseVerifier
ReleaseReport = ReleaseVerificationReport
EndpointReport = EndpointVerificationReport
EndpointResult = EndpointVerificationReport
SiteReport = EndpointVerificationReport
EndpointConfig = EndpointTarget
SiteConfig = EndpointTarget
ReleaseEndpoint = EndpointTarget
VerifiedField = FieldCheck
FieldVerification = FieldCheck
Evidence = ExternalEvidence
SupplementaryEvidence = ExternalEvidence
PipelineApplicability = PipelineScope
run_release_check = verify_release
release_check = verify_release
check_release_package = verify_release
verify_package_release = verify_release
run_release_verification = verify_release
verify_endpoint = check_backend_endpoint
check_endpoint = check_backend_endpoint
