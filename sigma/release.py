"""
Release verification (publish check) for pySigma conversion backends.

A rule package is often deployed to several endpoints (for example a main site
``主站`` and a sub-site ``分站``) that use *different* field mappings and maintain
different field dictionaries. Every rule may compile successfully on every endpoint
while only the main site actually satisfies the review prerequisites:

* the mapped target fields are known to the endpoint (field catalogue / schema);
* the pipeline applicability scope (backend, allowed backends, conditions and
  mapping items) is recorded;
* external supplementary evidence (field dictionaries, sample logs, vendor docs,
  manual attestations) is attached to the verified fields;
* the rule package is approved only after an explicit endpoint-by-endpoint check.

This module provides the records and orchestration for that gate. The main entry
points are :class:`ReleaseVerifier` and :func:`verify_release`. A single backend can
also run the check directly through :meth:`sigma.conversion.base.Backend.release_check`.

Endpoint verdicts are:

* ``passed`` (``核查通过``): conversion succeeded and every used field is verified;
* ``pending_review`` (``留待复核``): conversion may have succeeded but required
  inputs/evidence are missing or some fields are not yet verified. The endpoint is
  explicitly reported as awaiting review instead of being silently approved;
* ``failed`` (``核查不通过``): conversion errors, mappings targeting unknown fields
  or pipeline/backend scope mismatches.

The package verdict is ``approved`` only when *all* endpoints pass. If both
endpoints convert the package, each report still carries its own coverage scope
(rules, queries, source/target fields and verification ratios).
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Collection,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
)

import yaml

from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaReleaseApprovalError, SigmaReleaseCheckError
from sigma.processing.pipeline import ProcessingPipeline
from sigma.processing.transformations.fields import FieldMappingTransformation
from sigma.rule import SigmaRule
from sigma.rule.detection import SigmaDetection, SigmaDetectionItem

if TYPE_CHECKING:
    from sigma.conversion.base import Backend

__all__ = [
    "SCHEMA_VERSION",
    "EndpointStatus",
    "PackageStatus",
    "FieldStatus",
    "EvidenceKind",
    "STATUS_LABELS_ZH",
    "PACKAGE_STATUS_LABELS_ZH",
    "EVIDENCE_KIND_LABELS_ZH",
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
    "verify_release",
    "check_release",
    "verify_rule_package",
    "check_rule_package",
    "check_backend_endpoint",
    "extract_rule_fields",
    "SigmaReleaseCheckError",
    "SigmaReleaseApprovalError",
]

SCHEMA_VERSION = "1.0"


class EndpointStatus(str, Enum):
    """Verdict of a single endpoint release check."""

    PASSED = "passed"
    PENDING_REVIEW = "pending_review"
    FAILED = "failed"


class PackageStatus(str, Enum):
    """Aggregated verdict of a rule package across all endpoints."""

    APPROVED = "approved"
    PENDING_REVIEW = "pending_review"
    REJECTED = "rejected"


class FieldStatus(str, Enum):
    """Verification state of a single source field on an endpoint."""

    VERIFIED = "verified"
    MAPPED = "mapped"
    PASSTHROUGH = "passthrough"
    UNKNOWN_TARGET = "unknown_target"
    KEYWORD = "keyword"


class EvidenceKind(str, Enum):
    """Kind of external supplementary evidence."""

    FIELD_DICTIONARY = "field_dictionary"
    SCHEMA = "schema"
    SAMPLE_LOG = "sample_log"
    VENDOR_DOCUMENTATION = "vendor_documentation"
    MANUAL_ATTESTATION = "manual_attestation"
    EXTERNAL_SOURCE = "external_source"
    OTHER = "other"


STATUS_LABELS_ZH: dict[str, str] = {
    EndpointStatus.PASSED.value: "核查通过",
    EndpointStatus.PENDING_REVIEW.value: "留待复核",
    EndpointStatus.FAILED.value: "核查不通过",
}

PACKAGE_STATUS_LABELS_ZH: dict[str, str] = {
    PackageStatus.APPROVED.value: "发布批准",
    PackageStatus.PENDING_REVIEW.value: "待复核",
    PackageStatus.REJECTED.value: "发布驳回",
}

EVIDENCE_KIND_LABELS_ZH: dict[str, str] = {
    EvidenceKind.FIELD_DICTIONARY.value: "字段字典",
    EvidenceKind.SCHEMA.value: "日志Schema",
    EvidenceKind.SAMPLE_LOG.value: "样例日志",
    EvidenceKind.VENDOR_DOCUMENTATION.value: "厂商文档",
    EvidenceKind.MANUAL_ATTESTATION.value: "人工确认",
    EvidenceKind.EXTERNAL_SOURCE.value: "外部来源",
    EvidenceKind.OTHER.value: "其他补证",
}

_REQUIRED_INPUT_ALIASES: dict[str, str] = {
    "backend": "backend",
    "conversion_backend": "backend",
    "field_mapping": "field_mapping",
    "mapping": "field_mapping",
    "field_catalog": "field_catalog",
    "catalog": "field_catalog",
    "known_fields": "field_catalog",
    "field_dictionary": "field_catalog",
    "field_attestation": "field_attestation",
    "attestation": "field_attestation",
    "verified_fields": "field_attestation",
    "external_evidence": "external_evidence",
    "evidence": "external_evidence",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _jsonable(value: Any) -> Any:
    """Convert report structures into JSON/YAML friendly plain data."""
    if isinstance(value, Enum):
        return value.value
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return value.to_dict()
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: _jsonable(getattr(value, field.name)) for field in dataclasses.fields(value)
        }
    if isinstance(value, (datetime, Path)):
        return str(value)
    if isinstance(value, (set, frozenset, tuple)):
        return [_jsonable(item) for item in sorted(value, key=lambda item: str(item))]
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_jsonable(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _dc_dict(obj: Any) -> dict[str, Any]:
    return {field.name: _jsonable(getattr(obj, field.name)) for field in dataclasses.fields(obj)}


def _snake_case_identifier(name: str) -> str:
    identifier = name.removesuffix("Backend").removesuffix("backend").removesuffix("_")
    words = re.findall(r"[A-Z](?:[A-Z0-9]*(?![a-z0-9])|[a-z0-9]*)", identifier)
    if not words:
        return identifier.lower()
    return "_".join(words).lower()


def _backend_identifier(backend: "Backend") -> str:
    """Derive the canonical backend identifier, mirroring plugin identifier resolution."""
    for attr in ("identifier", "__identifier__"):
        value = getattr(backend, attr, None)
        if isinstance(value, str) and value:
            return _snake_case_identifier(value)
    return _snake_case_identifier(type(backend).__name__)


def _walk_detection(detection: SigmaDetection) -> Iterator[SigmaDetectionItem]:
    for item in detection.detection_items:
        if isinstance(item, SigmaDetection):
            yield from _walk_detection(item)
        else:
            yield item


def extract_rule_fields(rule: SigmaRule) -> list[str | None]:
    """Return the ordered, de-duplicated source field names used by a Sigma rule.

    ``None`` denotes a keyword detection item (unbound field).
    """
    fields: list[str | None] = []
    for detection in rule.detection.detections.values():
        for item in _walk_detection(detection):
            if item.field not in fields:
                fields.append(item.field)
    return fields


def _extract_converted_fields(rule: SigmaRule) -> list[str]:
    fields: list[str] = []
    for detection in rule.detection.detections.values():
        for item in _walk_detection(detection):
            if item.field is not None and item.field not in fields:
                fields.append(item.field)
    return fields


def _rule_identifier(rule: SigmaRule | SigmaCorrelationRule, index: int) -> str:
    rule_id = getattr(rule, "id", None)
    if rule_id is not None:
        return str(rule_id)
    name = getattr(rule, "name", None)
    if name:
        return str(name)
    title = getattr(rule, "title", None)
    if title:
        return str(title)
    source = getattr(rule, "source", None)
    if source is not None:
        return str(source)
    return f"rule-{index + 1}"


@dataclass
class ExternalEvidence:
    """A piece of external supplementary evidence supporting field verification."""

    title: str
    kind: str = EvidenceKind.OTHER.value
    reference: str | None = None
    summary: str | None = None
    provider: str | None = None
    captured_at: str | None = None
    checksum: str | None = None
    fields: list[str] = field(default_factory=list)
    covers_all_fields: bool = False
    evidence_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return _dc_dict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ExternalEvidence":
        known = {field.name for field in dataclasses.fields(cls)}
        kwargs = {key: value for key, value in data.items() if key in known}
        if isinstance(kwargs.get("kind"), EvidenceKind):
            kwargs["kind"] = kwargs["kind"].value
        return cls(**kwargs)

    def covers_field(self, source_field: str | None) -> bool:
        """Whether this evidence supports verification of the given source field."""
        if source_field is None:
            return False
        if self.covers_all_fields or source_field in self.fields:
            return True
        # A field dictionary / schema document without an explicit field list is
        # understood as evidence covering the endpoint's complete field model.
        if not self.fields and self.kind in (
            EvidenceKind.FIELD_DICTIONARY.value,
            EvidenceKind.SCHEMA.value,
        ):
            return True
        return False


@dataclass
class FieldCheck:
    """Verification record for one source field on one endpoint."""

    source_field: str | None
    target_fields: list[str] = field(default_factory=list)
    status: str = FieldStatus.MAPPED.value
    mapping_source: str = "unknown"
    rule_ids: list[str] = field(default_factory=list)
    occurrences: int = 0
    evidence_ids: list[str] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)
    is_keyword: bool = False

    def to_dict(self) -> dict[str, Any]:
        return _dc_dict(self)

    @property
    def verified(self) -> bool:
        return self.status == FieldStatus.VERIFIED.value

    @property
    def field(self) -> str | None:
        """Alias for the source Sigma field name."""
        return self.source_field

    @property
    def target(self) -> str | None:
        """First resolved target field (None for unbound keywords)."""
        return self.target_fields[0] if self.target_fields else None


@dataclass
class PipelineItemScope:
    """Applicability record for a single processing pipeline item."""

    identifier: str | None = None
    transformation: str = ""
    mapping: dict[str, list[str]] | None = None
    conditions: list[str] = field(default_factory=list)
    applied_rule_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return _dc_dict(self)


@dataclass
class PipelineScope:
    """Record of the pipeline applicability scope for one endpoint."""

    name: str | None = None
    priority: int = 0
    allowed_backends: list[str] = field(default_factory=list)
    backend_name: str | None = None
    backend_identifier: str | None = None
    items: list[PipelineItemScope] = field(default_factory=list)
    declared_field_mappings: dict[str, list[str]] = field(default_factory=dict)
    applied_item_ids: list[str] = field(default_factory=list)
    variables: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return _dc_dict(self)


@dataclass
class RuleConversionRecord:
    """Conversion outcome of one rule on one endpoint."""

    rule_id: str
    title: str | None = None
    source: str | None = None
    rule_kind: str = "sigma"
    converted: bool = False
    query_count: int = 0
    queries: list[Any] = field(default_factory=list)
    source_fields: list[str | None] = field(default_factory=list)
    target_fields: list[str] = field(default_factory=list)
    applied_items: list[str] = field(default_factory=list)
    error_type: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _dc_dict(self)


@dataclass
class CoverageReport:
    """Per-endpoint coverage scope of a rule package conversion and verification."""

    total_rules: int = 0
    converted_rules: int = 0
    failed_rules: int = 0
    correlation_rules: int = 0
    total_queries: int = 0
    total_source_fields: int = 0
    mapped_fields: int = 0
    verified_fields: int = 0
    target_fields: list[str] = field(default_factory=list)
    converted_rule_ids: list[str] = field(default_factory=list)
    failed_rule_ids: list[str] = field(default_factory=list)
    rule_coverage_ratio: float = 0.0
    field_mapping_ratio: float = 0.0
    field_verification_ratio: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return _dc_dict(self)


@dataclass
class PackageReference:
    """Optional identity of the rule package under verification."""

    name: str | None = None
    version: str | None = None
    source: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _dc_dict(self)


@dataclass
class EndpointTarget:
    """Description of one deployment endpoint (main site or sub-site).

    An endpoint binds a conversion backend (with its site-specific processing pipeline)
    to the field mapping table, the verified field catalogue and external evidence that
    prove the mapping is valid for this endpoint.
    """

    name: str
    backend: "Backend | None" = None
    pipeline: ProcessingPipeline | None = None
    backend_class: type["Backend"] | None = None
    backend_factory: Callable[[], "Backend"] | None = None
    backend_options: dict[str, Any] = field(default_factory=dict)
    backend_identifier: str | None = None
    output_format: str | None = None
    label: str | None = None
    field_mapping: dict[str, str | list[str]] | None = None
    known_fields: Collection[str] | Mapping[str, Any] | None = None
    verified_fields: Collection[str] | Mapping[str, str | Collection[str]] | None = None
    evidence: list[ExternalEvidence | Mapping[str, Any]] = field(default_factory=list)
    required_inputs: Collection[str] = field(default_factory=tuple)
    require_complete_mapping: bool = False
    strict_field_catalog: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.display_label: str = self.label or self.name
        self.evidence_records: list[ExternalEvidence] = [
            item if isinstance(item, ExternalEvidence) else ExternalEvidence.from_dict(dict(item))
            for item in self.evidence
        ]
        for index, evidence in enumerate(self.evidence_records):
            if evidence.evidence_id is None:
                evidence.evidence_id = f"{self.name}-evidence-{index + 1}"

        self.known_field_names: frozenset[str] = self._normalize_known_fields(self.known_fields)
        self.verified_source_set: frozenset[str] = frozenset()
        self.verified_target_map: dict[str, tuple[str, ...]] = {}
        self._normalize_verified_fields(self.verified_fields)

        normalized_required: list[str] = []
        for required in self.required_inputs:
            canonical = _REQUIRED_INPUT_ALIASES.get(str(required))
            if canonical is None:
                raise SigmaReleaseCheckError(
                    f"Endpoint '{self.name}': unknown required input '{required}'. "
                    f"Supported inputs: {sorted(set(_REQUIRED_INPUT_ALIASES.values()))}"
                )
            if canonical not in normalized_required:
                normalized_required.append(canonical)
        self.required_inputs_canonical: tuple[str, ...] = tuple(normalized_required)

    @staticmethod
    def _normalize_known_fields(
        known: Collection[str] | Mapping[str, Any] | None,
    ) -> frozenset[str]:
        if known is None:
            return frozenset()
        if isinstance(known, Mapping):
            return frozenset(str(key) for key in known.keys())
        if isinstance(known, str):
            return frozenset({known})
        return frozenset(str(item) for item in known)

    def _normalize_verified_fields(
        self,
        verified: Collection[str] | Mapping[str, str | Collection[str]] | None,
    ) -> None:
        if verified is None:
            return
        if isinstance(verified, Mapping):
            for source, targets in verified.items():
                source_name = str(source)
                if isinstance(targets, str):
                    target_tuple: tuple[str, ...] = (targets,)
                elif isinstance(targets, Collection):
                    target_tuple = tuple(str(target) for target in targets)
                else:
                    target_tuple = ()
                self.verified_target_map[source_name] = target_tuple
            self.verified_source_set = frozenset(self.verified_target_map.keys())
        elif isinstance(verified, str):
            self.verified_source_set = frozenset({verified})
        else:
            self.verified_source_set = frozenset(str(item) for item in verified)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EndpointTarget":
        """Create an endpoint spec from a plain mapping (backends can't be serialized)."""
        known = {field.name for field in dataclasses.fields(cls)}
        kwargs: dict[str, Any] = {key: value for key, value in data.items() if key in known}
        if "evidence" in kwargs and kwargs["evidence"] is not None:
            kwargs["evidence"] = [
                item if isinstance(item, ExternalEvidence) else ExternalEvidence.from_dict(item)
                for item in kwargs["evidence"]
            ]
        return cls(**kwargs)

    def resolve_backend(self) -> "Backend":
        """Resolve the configured backend instance, wiring an explicit pipeline if needed."""
        if self.backend is not None:
            backend = self.backend
            if self.pipeline is not None and getattr(backend, "processing_pipeline", None) is None:
                backend.processing_pipeline = self.pipeline
            return backend
        if self.backend_factory is not None:
            return self.backend_factory()
        if self.backend_class is not None:
            return self.backend_class(processing_pipeline=self.pipeline, **self.backend_options)
        raise SigmaReleaseCheckError(
            f"Endpoint '{self.name}' has no conversion backend configured "
            "(backend, backend_factory or backend_class required)."
        )

    def mapping_table(self) -> dict[str, list[str]]:
        """Normalized declared field mapping table for this endpoint."""
        if not self.field_mapping:
            return {}
        return {
            str(source): ([target] if isinstance(target, str) else [str(item) for item in target])
            for source, target in self.field_mapping.items()
        }

    def describe(self, backend: "Backend | None" = None) -> dict[str, Any]:
        return {
            "name": self.name,
            "label": self.label,
            "display_label": self.display_label,
            "backend": getattr(backend, "name", None) if backend is not None else None,
            "backend_identifier": self.backend_identifier
            or (_backend_identifier(backend) if backend is not None else None),
            "output_format": self.output_format,
            "declared_field_mapping": self.mapping_table(),
            "known_field_count": len(self.known_field_names),
            "verified_source_field_count": len(self.verified_source_set),
            "evidence_count": len(self.evidence_records),
            "required_inputs": list(self.required_inputs_canonical),
            "require_complete_mapping": self.require_complete_mapping,
            "strict_field_catalog": self.strict_field_catalog,
            "metadata": _jsonable(self.metadata),
        }


@dataclass
class EndpointVerificationReport:
    """Full release verification record for one endpoint (main or sub-site)."""

    endpoint: str
    status: str = EndpointStatus.PENDING_REVIEW.value
    label: str | None = None
    status_label: str = ""
    can_approve: bool = False
    backend_name: str | None = None
    backend_identifier: str | None = None
    output_format: str | None = None
    missing_inputs: list[str] = field(default_factory=list)
    review_reasons: list[str] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)
    coverage: CoverageReport = field(default_factory=CoverageReport)
    field_checks: list[FieldCheck] = field(default_factory=list)
    pipeline_scope: PipelineScope | None = None
    evidence: list[ExternalEvidence] = field(default_factory=list)
    rule_records: list[RuleConversionRecord] = field(default_factory=list)
    endpoint_config: dict[str, Any] = field(default_factory=dict)
    checked_at: str = field(default_factory=_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return _dc_dict(self)

    @property
    def approved(self) -> bool:
        return self.status == EndpointStatus.PASSED.value

    @property
    def verified_fields(self) -> list[FieldCheck]:
        """Field records that passed verification on this endpoint."""
        return [check for check in self.field_checks if check.status == FieldStatus.VERIFIED.value]

    @property
    def verified_field_names(self) -> list[str]:
        return [
            check.source_field for check in self.verified_fields if check.source_field is not None
        ]

    @property
    def unverified_fields(self) -> list[FieldCheck]:
        return [
            check
            for check in self.field_checks
            if check.status in (FieldStatus.MAPPED.value, FieldStatus.PASSTHROUGH.value)
        ]

    @property
    def conversion_errors(self) -> list[dict[str, Any]]:
        return [
            {
                "rule_id": record.rule_id,
                "error_type": record.error_type,
                "error": record.error,
            }
            for record in self.rule_records
            if not record.converted
        ]

    def render_text(self) -> str:
        marker = {
            EndpointStatus.PASSED.value: "[核查通过]",
            EndpointStatus.PENDING_REVIEW.value: "[留待复核]",
            EndpointStatus.FAILED.value: "[核查不通过]",
        }.get(self.status, f"[{self.status}]")
        lines = [
            f"端点 {self.label or self.endpoint} ({self.endpoint}) {marker} {self.status_label}"
        ]
        coverage = self.coverage
        lines.append(
            f"  转换覆盖: {coverage.converted_rules}/{coverage.total_rules} 条规则成功, "
            f"{coverage.total_queries} 条查询; 失败 {coverage.failed_rules} 条; "
            f"规则覆盖率 {coverage.rule_coverage_ratio:.0%}"
        )
        lines.append(
            f"  字段覆盖: {coverage.mapped_fields}/{coverage.total_source_fields} 个源字段有映射, "
            f"{coverage.verified_fields}/{coverage.total_source_fields} 个已验证; "
            f"目标字段 {', '.join(coverage.target_fields) or '-'}"
        )
        for check in self.field_checks:
            targets = ", ".join(check.target_fields) or "(keyword/unbound)"
            lines.append(
                f"    - {check.source_field if check.source_field is not None else '<keyword>'} "
                f"-> {targets} [{check.status}] ({check.mapping_source})"
            )
            for issue in check.issues:
                lines.append(f"        ! {issue}")
        if self.pipeline_scope is not None:
            scope = self.pipeline_scope
            lines.append(
                f"  管线范围: {scope.name or '-'}; allowed_backends={sorted(scope.allowed_backends) or '-'}; "
                f"映射项 {len(scope.items)} 个; 已应用项 {scope.applied_item_ids or '-'}"
            )
            for source, targets in scope.declared_field_mappings.items():
                lines.append(f"      映射 {source} -> {', '.join(targets)}")
        lines.append(f"  外部补证: {len(self.evidence)} 项")
        for evidence in self.evidence:
            lines.append(
                f"    * [{EVIDENCE_KIND_LABELS_ZH.get(evidence.kind, evidence.kind)}] "
                f"{evidence.title} ({evidence.reference or '-'})"
            )
        if self.missing_inputs:
            lines.append(f"  缺少输入: {', '.join(self.missing_inputs)}")
        for reason in self.review_reasons:
            lines.append(f"  复核说明: {reason}")
        for issue in self.issues:
            lines.append(f"  问题: {issue}")
        return "\n".join(lines)


@dataclass
class ReleaseApproval:
    """Endpoint-by-endpoint approval decision for a rule package."""

    approved: bool
    status: str
    decided_at: str = field(default_factory=_now_iso)
    approver: str | None = None
    note: str | None = None
    report_digest: str | None = None
    endpoints: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return _dc_dict(self)


@dataclass
class ReleaseVerificationReport:
    """Aggregated release verification report covering all configured endpoints."""

    endpoints: list[EndpointVerificationReport]
    package: PackageReference = field(default_factory=PackageReference)
    schema_version: str = SCHEMA_VERSION
    generated_at: str = field(default_factory=_now_iso)
    verifier: str = "sigma.release.ReleaseVerifier"
    approval: ReleaseApproval | None = None

    def to_dict(self) -> dict[str, Any]:
        return _dc_dict(self)

    @property
    def status(self) -> str:
        """Aggregated package status: rejected if any endpoint failed, pending if any
        endpoint awaits review, approved only when every endpoint passed."""
        if any(endpoint.status == EndpointStatus.FAILED.value for endpoint in self.endpoints):
            return PackageStatus.REJECTED.value
        if any(
            endpoint.status == EndpointStatus.PENDING_REVIEW.value for endpoint in self.endpoints
        ):
            return PackageStatus.PENDING_REVIEW.value
        return PackageStatus.APPROVED.value

    @property
    def can_approve(self) -> bool:
        return bool(self.endpoints) and all(
            endpoint.can_approve and endpoint.status == EndpointStatus.PASSED.value
            for endpoint in self.endpoints
        )

    @property
    def approved(self) -> bool:
        return self.can_approve

    @property
    def endpoint_reports(self) -> list[EndpointVerificationReport]:
        """Alias for the per-endpoint reports list."""
        return self.endpoints

    @property
    def overall_status(self) -> str:
        """Alias for the aggregated package status."""
        return self.status

    def endpoint(self, name: str) -> EndpointVerificationReport | None:
        for endpoint in self.endpoints:
            if endpoint.endpoint == name:
                return endpoint
        return None

    def report_digest(self) -> str:
        canonical = json.dumps(
            [endpoint.to_dict() for endpoint in self.endpoints],
            sort_keys=True,
            ensure_ascii=False,
            default=str,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def evaluate_approval(
        self, approver: str | None = None, note: str | None = None
    ) -> ReleaseApproval:
        """Build the per-endpoint approval record without requiring a signer."""
        return ReleaseApproval(
            approved=self.can_approve,
            status=self.status,
            approver=approver,
            note=note,
            report_digest=self.report_digest(),
            endpoints=[
                {
                    "endpoint": endpoint.endpoint,
                    "label": endpoint.label,
                    "status": endpoint.status,
                    "status_label": endpoint.status_label,
                    "can_approve": endpoint.can_approve,
                    "missing_inputs": list(endpoint.missing_inputs),
                }
                for endpoint in self.endpoints
            ],
        )

    def approve(
        self,
        approver: str | None = None,
        note: str | None = None,
        *,
        strict: bool = True,
    ) -> ReleaseApproval:
        """Approve the package after endpoint-by-endpoint verification.

        With ``strict=True`` (default) :class:`SigmaReleaseApprovalError` is raised when
        any endpoint did not pass. With ``strict=False`` the non-approved decision is
        returned as a :class:`ReleaseApproval` record instead.
        """
        approval = self.evaluate_approval(approver=approver, note=note)
        self.approval = approval
        if not self.can_approve and strict:
            blocked = [
                f"{endpoint.label or endpoint.endpoint}={endpoint.status_label or endpoint.status}"
                for endpoint in self.endpoints
                if endpoint.status != EndpointStatus.PASSED.value
            ]
            raise SigmaReleaseApprovalError(
                "规则包未通过逐端发布核查，不能批准；未通过端点: " + "; ".join(blocked),
                report=self,
            )
        return approval

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent, default=str)

    def to_yaml(self) -> str:
        return yaml.safe_dump(self.to_dict(), allow_unicode=True, sort_keys=False)

    def write(self, path: str | Path) -> Path:
        """Write the verification record as JSON (``.json``) or YAML (``.yaml``/``.yml``)."""
        output_path = Path(path)
        if output_path.suffix.lower() in (".yaml", ".yml"):
            content = self.to_yaml()
        else:
            content = self.to_json()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(content, encoding="utf-8")
        return output_path

    def render_text(self) -> str:
        lines = [
            "=== Sigma 规则包发布核查 (Release Verification) ===",
            f"规则包: {self.package.name or '-'}{(' ' + self.package.version) if self.package.version else ''}"
            + (f"  来源: {self.package.source}" if self.package.source else ""),
            f"总体结论: {PACKAGE_STATUS_LABELS_ZH.get(self.status, self.status)} ({self.status})",
            f"报告摘要: {self.generated_at}  digest={self.report_digest()[:12]}",
            "",
        ]
        for endpoint in self.endpoints:
            lines.append(endpoint.render_text())
            lines.append("")
        if self.approval is None:
            self.approval = self.evaluate_approval()
        lines.append(
            "逐端批准核对: "
            + "; ".join(f"{item['endpoint']}={item['status']}" for item in self.approval.endpoints)
        )
        return "\n".join(lines)


class _FieldUsage:

    __slots__ = ("rule_ids", "occurrences", "tracked_targets", "pipeline_mapped")

    def __init__(self) -> None:
        self.rule_ids: list[str] = []
        self.occurrences = 0
        self.tracked_targets: set[str] = set()
        self.pipeline_mapped = False


def _coerce_endpoints(
    endpoints: (
        Iterable[EndpointTarget | Mapping[str, Any]]
        | Mapping[str, EndpointTarget | Mapping[str, Any]]
    ),
) -> list[EndpointTarget]:
    if isinstance(endpoints, Mapping):
        return [
            (
                value
                if isinstance(value, EndpointTarget)
                else EndpointTarget.from_dict({"name": key, **dict(value)})
            )
            for key, value in endpoints.items()
        ]
    result: list[EndpointTarget] = []
    for endpoint in endpoints:
        if isinstance(endpoint, EndpointTarget):
            result.append(endpoint)
        elif isinstance(endpoint, Mapping):
            result.append(EndpointTarget.from_dict(dict(endpoint)))
        else:
            raise SigmaReleaseCheckError(
                f"Unsupported endpoint specification type: {type(endpoint).__name__}"
            )
    if not result:
        raise SigmaReleaseCheckError("At least one endpoint is required for release verification.")
    names = [endpoint.name for endpoint in result]
    if len(set(names)) != len(names):
        raise SigmaReleaseCheckError(f"Endpoint names must be unique, got: {names}")
    return result


def _coerce_rules(
    rules: SigmaCollection | Iterable[SigmaRule | SigmaCorrelationRule] | str | Path,
) -> list[SigmaRule | SigmaCorrelationRule]:
    if isinstance(rules, SigmaCollection):
        return list(rules.rules)
    if isinstance(rules, (str, Path)):
        yaml_text: str
        if isinstance(rules, Path):
            yaml_text = rules.read_text(encoding="utf-8")
        elif "\n" not in rules and len(rules) <= 4096:
            # A short single-line string may be a filesystem path; only treat it
            # as such when stat succeeds, otherwise fall back to inline YAML.
            try:
                path = Path(rules)
                yaml_text = path.read_text(encoding="utf-8") if path.is_file() else rules
            except OSError:
                yaml_text = rules
        else:
            yaml_text = rules
        return list(SigmaCollection.from_yaml(yaml_text).rules)
    return list(rules)


def _condition_summary(condition: Any) -> str:
    if dataclasses.is_dataclass(condition) and not isinstance(condition, type):
        try:
            return f"{type(condition).__name__}({json.dumps(_jsonable(dataclasses.asdict(condition)), ensure_ascii=False, default=str)})"
        except Exception:
            return type(condition).__name__
    description = getattr(condition, "description", None)
    if isinstance(description, str) and description:
        return description
    return type(condition).__name__


class ReleaseVerifier:
    """Run the endpoint-by-endpoint release verification for a rule package."""

    def __init__(
        self,
        endpoints: (
            Iterable[EndpointTarget | Mapping[str, Any]]
            | Mapping[str, EndpointTarget | Mapping[str, Any]]
        ),
        *,
        package_name: str | None = None,
        package_version: str | None = None,
        package_source: str | None = None,
        verifier_name: str = "sigma.release.ReleaseVerifier",
    ) -> None:
        self.endpoints = _coerce_endpoints(endpoints)
        self.package = PackageReference(
            name=package_name,
            version=package_version,
            source=package_source,
        )
        self.verifier_name = verifier_name

    def verify(
        self,
        rules: SigmaCollection | Iterable[SigmaRule | SigmaCorrelationRule] | str | Path,
    ) -> ReleaseVerificationReport:
        """Convert and verify the rule package on every configured endpoint."""
        rule_list = _coerce_rules(rules)
        endpoint_reports = [
            self._verify_endpoint(endpoint, rule_list) for endpoint in self.endpoints
        ]
        report = ReleaseVerificationReport(
            endpoints=endpoint_reports,
            package=self.package,
            verifier=self.verifier_name,
        )
        report.approval = report.evaluate_approval()
        return report

    def _build_pipeline_scope(
        self,
        target: EndpointTarget,
        backend: "Backend",
        scope_pipeline: ProcessingPipeline | None,
        item_rule_map: dict[str, list[str]],
        applied_item_ids: set[str],
    ) -> PipelineScope:
        pipeline = scope_pipeline or getattr(backend, "processing_pipeline", None)
        backend_id = target.backend_identifier or _backend_identifier(backend)
        scope = PipelineScope(
            name=getattr(pipeline, "name", None) if pipeline is not None else None,
            priority=getattr(pipeline, "priority", 0) if pipeline is not None else 0,
            allowed_backends=sorted(
                getattr(pipeline, "allowed_backends", frozenset()) or frozenset()
            ),
            backend_name=getattr(backend, "name", None),
            backend_identifier=backend_id,
            applied_item_ids=sorted(applied_item_ids),
            variables=_jsonable(dict(getattr(pipeline, "vars", {}) or {})),
        )
        if pipeline is None:
            return scope
        for item in pipeline.items:
            transformation = item.transformation
            mapping: dict[str, list[str]] | None = None
            if isinstance(transformation, FieldMappingTransformation):
                raw_mapping = getattr(transformation, "mapping", {}) or {}
                mapping = {
                    str(source): (
                        [target]
                        if isinstance(target, str)
                        else [str(item_value) for item_value in target]
                    )
                    for source, target in raw_mapping.items()
                }
                scope.declared_field_mappings.update(mapping)
            conditions = [
                _condition_summary(condition)
                for condition in (
                    item.rule_conditions.values()
                    if isinstance(item.rule_conditions, Mapping)
                    else item.rule_conditions
                )
            ]
            scope.items.append(
                PipelineItemScope(
                    identifier=item.identifier,
                    transformation=type(transformation).__name__,
                    mapping=mapping,
                    conditions=conditions,
                    applied_rule_ids=list(item_rule_map.get(item.identifier or "", [])),
                )
            )
        return scope

    def _input_available(
        self, canonical_input: str, target: EndpointTarget, mapping_table: Mapping[str, list[str]]
    ) -> bool:
        if canonical_input == "backend":
            return True  # resolved successfully before this check
        if canonical_input == "field_mapping":
            return bool(mapping_table) or bool(target.mapping_table())
        if canonical_input == "field_catalog":
            return bool(target.known_field_names)
        if canonical_input == "field_attestation":
            return bool(target.verified_source_set)
        if canonical_input == "external_evidence":
            return bool(target.evidence_records)
        return False

    def _verify_endpoint(
        self,
        target: EndpointTarget,
        rules: Sequence[SigmaRule | SigmaCorrelationRule],
    ) -> EndpointVerificationReport:
        checked_at = _now_iso()
        report = EndpointVerificationReport(
            endpoint=target.name,
            label=target.label,
            checked_at=checked_at,
            evidence=list(target.evidence_records),
            endpoint_config=target.describe(),
        )

        try:
            backend = target.resolve_backend()
        except SigmaReleaseCheckError as exc:
            report.status = EndpointStatus.PENDING_REVIEW.value
            report.status_label = STATUS_LABELS_ZH[EndpointStatus.PENDING_REVIEW.value]
            report.can_approve = False
            report.missing_inputs = ["backend"]
            report.review_reasons = [
                f"端点 '{target.display_label}' 缺少可用转换后端，转换与字段核查无法执行，明确留待复核: {exc}"
            ]
            report.coverage = CoverageReport(total_rules=len(rules))
            report.endpoint_config = target.describe(None)
            return report

        output_format = target.output_format
        backend.init_processing_pipeline(output_format)
        report.backend_name = getattr(backend, "name", None)
        report.backend_identifier = target.backend_identifier or _backend_identifier(backend)
        report.output_format = output_format or backend.default_format
        report.endpoint_config = target.describe(backend)

        field_usage: dict[str | None, _FieldUsage] = {}
        rule_records: list[RuleConversionRecord] = []
        item_rule_map: dict[str, list[str]] = {}
        applied_item_ids: set[str] = set()
        final_targets: set[str] = set()

        for index, rule in enumerate(rules):
            rule_id = _rule_identifier(rule, index)
            source_fields = extract_rule_fields(rule) if isinstance(rule, SigmaRule) else []
            record = RuleConversionRecord(
                rule_id=rule_id,
                title=getattr(rule, "title", None),
                source=str(rule.source) if getattr(rule, "source", None) is not None else None,
                rule_kind="sigma" if isinstance(rule, SigmaRule) else "correlation",
                source_fields=source_fields,
            )
            errors_before = len(getattr(backend, "errors", []) or [])
            try:
                rule_copy = copy.deepcopy(rule)
                if isinstance(rule_copy, SigmaRule):
                    queries = backend.convert_rule(rule_copy, output_format)
                    tracking = dict(backend.last_processing_pipeline.field_mappings)
                    converted_fields = _extract_converted_fields(rule_copy)
                else:
                    queries = backend.convert_correlation_rule(rule_copy, output_format)
                    tracking = {}
                    converted_fields = []

                backend_errors = getattr(backend, "errors", []) or []
                if len(backend_errors) > errors_before:
                    _, backend_error = backend_errors[-1]
                    raise backend_error

                query_list = list(queries) if isinstance(queries, (list, tuple)) else [queries]
                applied_items = sorted(
                    getattr(rule_copy, "applied_processing_items", set()) or set()
                )
                record.converted = True
                record.query_count = len(query_list)
                record.queries = query_list
                record.target_fields = sorted(set(converted_fields))
                record.applied_items = applied_items
                for item_id in applied_items:
                    applied_item_ids.add(item_id)
                    item_rule_map.setdefault(item_id, [])
                    if rule_id not in item_rule_map[item_id]:
                        item_rule_map[item_id].append(rule_id)
                final_targets.update(converted_fields)

                for source_field in source_fields:
                    usage = field_usage.setdefault(source_field, _FieldUsage())
                    usage.rule_ids.append(rule_id)
                    usage.occurrences += 1
                    if source_field in tracking:
                        usage.pipeline_mapped = True
                        usage.tracked_targets.update(tracking[source_field])
            except Exception as exc:  # per-rule failure must not abort endpoint check
                record.converted = False
                record.error_type = type(exc).__name__
                record.error = str(exc)
            rule_records.append(record)

        report.rule_records = rule_records
        scope_pipeline = target.pipeline or getattr(backend, "processing_pipeline", None)
        pipeline_scope = self._build_pipeline_scope(
            target, backend, scope_pipeline, item_rule_map, applied_item_ids
        )
        report.pipeline_scope = pipeline_scope

        declared_mapping = target.mapping_table()
        for source, targets in pipeline_scope.declared_field_mappings.items():
            declared_mapping.setdefault(source, targets)

        field_checks: list[FieldCheck] = []
        for source_field, usage in field_usage.items():
            is_keyword = source_field is None
            issues: list[str] = []
            if not is_keyword and usage.pipeline_mapped:
                targets = sorted(usage.tracked_targets)
                mapping_source = "pipeline_tracking"
            elif source_field is not None and source_field in declared_mapping:
                targets = list(declared_mapping[source_field])
                mapping_source = "mapping_table"
                if not usage.tracked_targets:
                    issues.append(
                        f"声明的字段映射 '{source_field}' 未在实际转换中观察到（管线未生效或被条件跳过）"
                    )
            elif not is_keyword:
                targets = [source_field]
                mapping_source = "passthrough"
            else:
                targets = sorted(usage.tracked_targets)
                mapping_source = "pipeline_tracking" if targets else "unbound_keyword"

            evidence_ids = [
                evidence.evidence_id or f"evidence-{index}"
                for index, evidence in enumerate(target.evidence_records)
                if evidence.covers_field(source_field)
            ]

            status = FieldStatus.MAPPED.value
            if is_keyword and not targets:
                status = FieldStatus.KEYWORD.value
            else:
                unknown_targets = [
                    target_name
                    for target_name in targets
                    if target.known_field_names and target_name not in target.known_field_names
                ]
                if unknown_targets and target.strict_field_catalog:
                    status = FieldStatus.UNKNOWN_TARGET.value
                    issues.append("映射目标字段不在该端字段字典中: " + ", ".join(unknown_targets))
                else:
                    catalog_verified = (
                        bool(targets)
                        and bool(target.known_field_names)
                        and all(target_name in target.known_field_names for target_name in targets)
                    )
                    attestation_verified = source_field in target.verified_source_set
                    evidence_verified = bool(evidence_ids)
                    if catalog_verified or attestation_verified or evidence_verified:
                        status = FieldStatus.VERIFIED.value
                    elif mapping_source == "passthrough":
                        status = FieldStatus.PASSTHROUGH.value
                    else:
                        status = FieldStatus.MAPPED.value

            field_checks.append(
                FieldCheck(
                    source_field=source_field,
                    target_fields=targets,
                    status=status,
                    mapping_source=mapping_source,
                    rule_ids=sorted(set(usage.rule_ids)),
                    occurrences=usage.occurrences,
                    evidence_ids=evidence_ids,
                    issues=issues,
                    is_keyword=is_keyword,
                )
            )
        report.field_checks = field_checks

        failed_records = [record for record in rule_records if not record.converted]
        source_field_checks = [check for check in field_checks if not check.is_keyword]
        mapped_checks = [
            check
            for check in source_field_checks
            if check.mapping_source in ("pipeline_tracking", "mapping_table")
        ]
        verified_checks = [
            check for check in source_field_checks if check.status == FieldStatus.VERIFIED.value
        ]
        target_fields = sorted(
            final_targets | {target for check in field_checks for target in check.target_fields}
        )

        total_rules = len(rules)
        converted_count = sum(1 for record in rule_records if record.converted)
        total_source_fields = len(source_field_checks)
        coverage = CoverageReport(
            total_rules=total_rules,
            converted_rules=converted_count,
            failed_rules=total_rules - converted_count,
            correlation_rules=sum(
                1 for record in rule_records if record.rule_kind == "correlation"
            ),
            total_queries=sum(record.query_count for record in rule_records if record.converted),
            total_source_fields=total_source_fields,
            mapped_fields=len(mapped_checks),
            verified_fields=len(verified_checks),
            target_fields=target_fields,
            converted_rule_ids=[record.rule_id for record in rule_records if record.converted],
            failed_rule_ids=[record.rule_id for record in rule_records if not record.converted],
            rule_coverage_ratio=(converted_count / total_rules) if total_rules else 0.0,
            field_mapping_ratio=(
                (len(mapped_checks) / total_source_fields) if total_source_fields else 0.0
            ),
            field_verification_ratio=(
                len(verified_checks) / total_source_fields if total_source_fields else 0.0
            ),
        )
        report.coverage = coverage

        for record in failed_records:
            report.issues.append(
                f"规则 {record.rule_id} 转换失败 ({record.error_type}): {record.error}"
            )
        for check in field_checks:
            report.issues.extend(check.issues)

        compatibility_issue = self._pipeline_compatibility_issue(target, pipeline_scope)
        if compatibility_issue is not None:
            report.issues.append(compatibility_issue)

        missing_inputs: list[str] = []
        review_reasons: list[str] = []
        hard_failure = bool(failed_records)
        if any(check.status == FieldStatus.UNKNOWN_TARGET.value for check in field_checks):
            hard_failure = True
        if compatibility_issue is not None:
            hard_failure = True

        missing_required = [
            canonical
            for canonical in target.required_inputs_canonical
            if not self._input_available(canonical, target, declared_mapping)
        ]
        if missing_required:
            missing_inputs.extend(missing_required)
            review_reasons.append(
                f"端点 '{target.display_label}' 缺少规则包批准所要求的输入: {', '.join(missing_required)}。"
            )

        unverified_checks = [
            check
            for check in source_field_checks
            if check.status in (FieldStatus.MAPPED.value, FieldStatus.PASSTHROUGH.value)
        ]
        if not hard_failure and not missing_required and unverified_checks:
            if not target.known_field_names:
                missing_inputs.append("field_catalog")
            if not target.verified_source_set:
                missing_inputs.append("field_attestation")
            if not target.evidence_records:
                missing_inputs.append("external_evidence")
            if target.require_complete_mapping and any(
                check.mapping_source == "passthrough" for check in unverified_checks
            ):
                missing_inputs.append("field_mapping")
            review_reasons.append(
                f"端点 '{target.display_label}' 上 {len(unverified_checks)} 个字段仅完成编译映射，"
                "尚未取得字段字典/人工确认/外部补证等审阅前提；转换成功不代表满足发布条件，明确留待复核。"
            )

        if hard_failure:
            report.status = EndpointStatus.FAILED.value
        elif missing_inputs or unverified_checks or missing_required:
            report.status = EndpointStatus.PENDING_REVIEW.value
        else:
            report.status = EndpointStatus.PASSED.value

        report.status_label = STATUS_LABELS_ZH[report.status]
        report.can_approve = report.status == EndpointStatus.PASSED.value
        report.missing_inputs = sorted(set(missing_inputs))
        report.review_reasons = review_reasons
        return report

    @staticmethod
    def _pipeline_compatibility_issue(
        target: EndpointTarget,
        scope: PipelineScope,
    ) -> str | None:
        allowed = set(scope.allowed_backends)
        backend_id = target.backend_identifier or scope.backend_identifier
        if allowed and backend_id and backend_id not in allowed:
            scope_name = scope.name or "<unnamed>"
            return (
                f"管线 '{scope_name}' 的适用后端范围为 {sorted(allowed)}，"
                f"与端点后端标识 '{backend_id}' 不匹配，管线适用范围不覆盖该端。"
            )
        return None

    # Vocabulary aliases for the main orchestration entry point.
    check = verify
    run = verify


def verify_release(
    rules: SigmaCollection | Iterable[SigmaRule | SigmaCorrelationRule] | str | Path,
    endpoints: (
        Iterable[EndpointTarget | Mapping[str, Any]]
        | Mapping[str, EndpointTarget | Mapping[str, Any]]
    ),
    *,
    package_name: str | None = None,
    package_version: str | None = None,
    package_source: str | None = None,
) -> ReleaseVerificationReport:
    """Verify a rule package on all endpoints and return the full release record."""
    return ReleaseVerifier(
        endpoints,
        package_name=package_name,
        package_version=package_version,
        package_source=package_source,
    ).verify(rules)


check_release = verify_release
verify_rule_package = verify_release
check_rule_package = verify_release


def check_backend_endpoint(
    backend: "Backend",
    rules: SigmaCollection | Iterable[SigmaRule | SigmaCorrelationRule] | str | Path,
    *,
    endpoint_name: str = "default",
    label: str | None = None,
    pipeline: ProcessingPipeline | None = None,
    field_mapping: dict[str, str | list[str]] | None = None,
    known_fields: Collection[str] | Mapping[str, Any] | None = None,
    verified_fields: Collection[str] | Mapping[str, str | Collection[str]] | None = None,
    evidence: list[ExternalEvidence | Mapping[str, Any]] | None = None,
    required_inputs: Collection[str] = (),
    output_format: str | None = None,
) -> EndpointVerificationReport:
    """Run the release check for a single endpoint backed by ``backend``."""
    target = EndpointTarget(
        name=endpoint_name,
        label=label,
        backend=backend,
        pipeline=pipeline,
        field_mapping=field_mapping,
        known_fields=known_fields,
        verified_fields=verified_fields,
        evidence=evidence or [],
        required_inputs=required_inputs,
        output_format=output_format,
    )
    return ReleaseVerifier([target]).verify(rules).endpoints[0]


# Descriptive aliases for callers that prefer the "release check" vocabulary.
ReleaseCheck = ReleaseVerifier
ReleaseGate = ReleaseVerifier
PublishVerifier = ReleaseVerifier
ReleaseCheckReport = ReleaseVerificationReport
ReleaseReport = ReleaseVerificationReport
EndpointCheckReport = EndpointVerificationReport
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
