"""Publish-check entry point for the release verification subsystem.

The canonical implementation lives in sigma.release; this module re-exports the
public API under the publish-check vocabulary used by rule-package release
workflows (发布核查 / 规则包批准).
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
    "PublishChecker",
    "PublishReport",
    "PublishEndpoint",
    "publish_check",
    "verify_publish",
]

PublishChecker = ReleaseVerifier
PublishReport = ReleaseVerificationReport
PublishEndpoint = EndpointTarget
publish_check = verify_release
verify_publish = verify_release
