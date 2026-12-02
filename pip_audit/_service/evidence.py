"""
Provider evidence records for offline audit reconciliation.

The remediation workflow sometimes receives two pip-audit JSON reports that
disagree about a registered vulnerability. Without provider-side evidence, it
is impossible to tell whether the provider had no record of the package,
returned an empty result, refused the read under a policy, or the request
itself failed.

This module defines the small, serialization-friendly evidence model shared by
the service adapters, the pip_audit._audit.Auditor aggregation layer and the
JSON formatter. Evidence records intentionally never contain the full request:
only a redacted endpoint descriptor (method plus scheme/host/path, without a
query string) and a SHA-256 digest of the canonical request are stored, so
reports remain safe to share while still allowing offline cross-checking.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from urllib.parse import urlsplit

from packaging.utils import canonicalize_name

EVIDENCE_SCHEMA = "pip-audit.provider-evidence"
EVIDENCE_SCHEMA_VERSION = "1"


class EvidenceStatus(str, Enum):
    """
    The classified outcome of a single provider query.

    The four states called out by the offline reconciliation workflow are
    NO_RECORD (the provider has no record of the target, i.e. 查无数据),
    EMPTY (the query succeeded but returned no vulnerabilities, i.e. 查到为空),
    OUT_OF_SCOPE (the read was blocked by policy, i.e. 超出政策读取范围) and
    ERROR (a per-package request/processing failure that contributes to a
    partial-failure run, i.e. 局部失败). FOUND marks a successful query with
    results and UNKNOWN is used when the outcome cannot be inferred (for
    example, in reports produced by older pip-audit versions without evidence).
    """

    FOUND = "found"
    EMPTY = "empty"
    NO_RECORD = "no_record"
    OUT_OF_SCOPE = "out_of_scope"
    ERROR = "error"
    UNKNOWN = "unknown"


class RunStatus(str, Enum):
    """
    The aggregated status of an evidence report covering a whole audit run.
    """

    COMPLETE = "complete"
    PARTIAL_FAILURE = "partial_failure"
    FAILED = "failed"
    UNKNOWN = "unknown"


def utc_now_iso() -> str:
    """Return the current UTC time as a compact RFC 3339-like string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def redacted_endpoint(url: str | None) -> str | None:
    """
    Return the request endpoint without its query string or fragment.

    The path is retained because it usually identifies the API resource; any
    package coordinates embedded in the path are already recorded separately
    on the evidence record.
    """
    if not url:
        return None
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        return url
    return f"{parts.scheme}://{parts.netloc}{parts.path}"


def request_digest(method: str | None, url: str | None, body: Any = None) -> str | None:
    """
    Compute a stable SHA-256 digest of a canonical request descriptor.

    The digest covers the HTTP method, the full URL (including any query
    string) and the request body, but the request itself is never stored.
    """
    if url is None:
        return None
    if isinstance(body, bytes):
        body_text = body.decode("utf-8", errors="replace")
    elif body is None:
        body_text = ""
    else:
        body_text = str(body)
    canonical = "\n".join([(method or "").upper(), url, body_text])
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


_URL_PATTERN = re.compile(r"https?://[^\s'\"<>]+")


def sanitize_error_message(message: str, limit: int = 240) -> str:
    """
    Redact URL query strings/fragments and truncate an exception message.

    Evidence reasons must not carry full request details; this keeps the
    diagnostic class/message while stripping any query component from URLs
    embedded by third-party exception strings.
    """

    def _redact_url(match: re.Match[str]) -> str:
        return redacted_endpoint(match.group(0)) or "<url>"

    cleaned = _URL_PATTERN.sub(_redact_url, message)
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[:limit]}..."


@dataclass(frozen=True)
class RequestEvidence:
    """
    A redacted description of the request that produced an evidence record.

    No headers, query parameters or body are embedded; only the method, the
    redacted endpoint and a request digest are retained.
    """

    method: str | None = None
    endpoint: str | None = None
    digest: str | None = None

    @classmethod
    def capture(
        cls, method: str | None, url: str | None, body: Any = None
    ) -> RequestEvidence | None:
        """Build request evidence from a live request method/URL/body."""
        if url is None:
            return None
        return cls(
            method=method.upper() if method else None,
            endpoint=redacted_endpoint(url),
            digest=request_digest(method, url, body),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary, omitting unset fields."""
        result: dict[str, Any] = {}
        if self.method is not None:
            result["method"] = self.method
        if self.endpoint is not None:
            result["endpoint"] = self.endpoint
        if self.digest is not None:
            result["digest"] = self.digest
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RequestEvidence | None:
        """Reconstruct request evidence from a serialized dictionary."""
        if not isinstance(data, dict) or not data:
            return None
        return cls(
            method=data.get("method"),
            endpoint=data.get("endpoint"),
            digest=data.get("digest"),
        )


@dataclass(frozen=True)
class ProviderEvidence:
    """
    Evidence for a single provider query against one package version.
    """

    provider: str
    package: str
    status: EvidenceStatus
    recorded_at: str = field(default_factory=utc_now_iso)
    version: str | None = None
    http_status: int | None = None
    reason: str | None = None
    request: RequestEvidence | None = None
    vuln_count: int | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def key(self) -> tuple[str, str, str | None]:
        """Return the identity key used to join evidence to a dependency."""
        return (self.provider, canonicalize_name(self.package), self.version)

    def matches_dependency(self, dep: Any) -> bool:
        """
        Return whether this evidence record describes the given dependency.

        Matching is by canonical package name; a record without a version
        matches a version-less dependency (such as a skipped dependency) and
        vice versa.
        """
        try:
            dep_name = dep.canonical_name
        except AttributeError:
            dep_name = canonicalize_name(str(getattr(dep, "name", "")))
        if canonicalize_name(self.package) != dep_name:
            return False
        dep_version = getattr(dep, "version", None)
        dep_version_text = str(dep_version) if dep_version is not None else None
        if self.version is None or dep_version_text is None:
            return True
        return self.version == dep_version_text

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        result: dict[str, Any] = {
            "provider": self.provider,
            "package": self.package,
            "status": self.status.value,
            "recorded_at": self.recorded_at,
        }
        if self.version is not None:
            result["version"] = self.version
        if self.http_status is not None:
            result["http_status"] = self.http_status
        if self.reason is not None:
            result["reason"] = self.reason
        if self.vuln_count is not None:
            result["vuln_count"] = self.vuln_count
        if self.request is not None:
            request_dict = self.request.to_dict()
            if request_dict:
                result["request"] = request_dict
        if self.detail:
            result["detail"] = dict(self.detail)
        return result

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProviderEvidence:
        """Reconstruct an evidence record from a serialized dictionary."""
        raw_status = data.get("status", EvidenceStatus.UNKNOWN.value)
        try:
            status = EvidenceStatus(raw_status)
        except ValueError:
            status = EvidenceStatus.UNKNOWN
        raw_request = data.get("request")
        request = RequestEvidence.from_dict(raw_request) if isinstance(raw_request, dict) else None
        raw_detail = data.get("detail")
        return cls(
            provider=str(data.get("provider", "unknown")),
            package=str(data.get("package", "")),
            status=status,
            recorded_at=str(data.get("recorded_at", utc_now_iso())),
            version=data.get("version"),
            http_status=data.get("http_status"),
            reason=data.get("reason"),
            request=request,
            vuln_count=data.get("vuln_count"),
            detail=dict(raw_detail) if isinstance(raw_detail, dict) else {},
        )


@dataclass
class EvidenceReport:
    """
    The aggregated provider evidence for one audit run.

    The same mutable report is shared between the service adapters (which
    record the detailed per-query outcome), the Auditor aggregation layer
    (which fills gaps for services that do not record evidence themselves)
    and the JSON formatter (which renders it).

    capture_failures controls whether the default VulnerabilityService.query_all
    loop turns per-package exceptions into ERROR evidence records and continues
    the audit (a partial failure) instead of aborting the whole run.
    """

    provider: str = "unknown"
    schema: str = EVIDENCE_SCHEMA
    schema_version: str = EVIDENCE_SCHEMA_VERSION
    generated_at: str = field(default_factory=utc_now_iso)
    capture_failures: bool = False
    records: list[ProviderEvidence] = field(default_factory=list)

    def add(self, evidence: ProviderEvidence) -> ProviderEvidence:
        """Append an evidence record and return it."""
        self.records.append(evidence)
        return evidence

    def record(
        self,
        *,
        package: str,
        status: EvidenceStatus,
        provider: str | None = None,
        version: str | None = None,
        http_status: int | None = None,
        reason: str | None = None,
        request: RequestEvidence | None = None,
        vuln_count: int | None = None,
        detail: dict[str, Any] | None = None,
        recorded_at: str | None = None,
    ) -> ProviderEvidence:
        """Construct and append a ProviderEvidence record."""
        evidence = ProviderEvidence(
            provider=provider or self.provider,
            package=package,
            status=status,
            recorded_at=recorded_at or utc_now_iso(),
            version=version,
            http_status=http_status,
            reason=reason,
            request=request,
            vuln_count=vuln_count,
            detail=detail or {},
        )
        # One authoritative evidence record per provider/package/version:
        # later observations of the same target (e.g. the --fix re-query)
        # replace the earlier record instead of duplicating it.
        for index, existing in enumerate(self.records):
            if existing.key() == evidence.key():
                self.records[index] = evidence
                return evidence
        return self.add(evidence)

    def get(self, package: str, version: str | None = None) -> ProviderEvidence | None:
        """Return the most recent record for the given package coordinates."""
        canonical = canonicalize_name(package)
        match: ProviderEvidence | None = None
        for evidence in self.records:
            if canonicalize_name(evidence.package) != canonical:
                continue
            if version is not None and evidence.version is not None and evidence.version != version:
                continue
            match = evidence
        return match

    def for_dep(self, dep: Any) -> ProviderEvidence | None:
        """Return the most recent record matching the given dependency."""
        match: ProviderEvidence | None = None
        for evidence in self.records:
            if evidence.matches_dependency(dep):
                match = evidence
        return match

    def counts(self) -> dict[str, int]:
        """Return the number of records in each EvidenceStatus."""
        counts = {status.value: 0 for status in EvidenceStatus}
        for evidence in self.records:
            counts[evidence.status.value] += 1
        return counts

    def error_records(self) -> list[ProviderEvidence]:
        """Return all per-package failure records."""
        return [evidence for evidence in self.records if evidence.status is EvidenceStatus.ERROR]

    def overall_status(self) -> RunStatus:
        """
        Classify the whole run.

        A run with at least one failed query and at least one definitive
        non-error outcome is a partial_failure; if every recorded query failed
        it is failed; a report without records is unknown.
        """
        if not self.records:
            return RunStatus.UNKNOWN
        errors = self.error_records()
        if not errors:
            if all(evidence.status is EvidenceStatus.UNKNOWN for evidence in self.records):
                return RunStatus.UNKNOWN
            return RunStatus.COMPLETE
        definitive = [
            evidence
            for evidence in self.records
            if evidence.status
            in {
                EvidenceStatus.FOUND,
                EvidenceStatus.EMPTY,
                EvidenceStatus.NO_RECORD,
                EvidenceStatus.OUT_OF_SCOPE,
            }
        ]
        return RunStatus.PARTIAL_FAILURE if definitive else RunStatus.FAILED

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report for embedding in a JSON audit report."""
        return {
            "schema": self.schema,
            "schema_version": self.schema_version,
            "provider": self.provider,
            "generated_at": self.generated_at,
            "overall_status": self.overall_status().value,
            "counts": self.counts(),
            "records": [evidence.to_dict() for evidence in self.records],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EvidenceReport:
        """Reconstruct a report from its serialized JSON form."""
        report = cls(
            provider=str(data.get("provider", "unknown")),
            schema=str(data.get("schema", EVIDENCE_SCHEMA)),
            schema_version=str(data.get("schema_version", EVIDENCE_SCHEMA_VERSION)),
            generated_at=str(data.get("generated_at", utc_now_iso())),
        )
        raw_records = data.get("records", [])
        if isinstance(raw_records, list):
            for raw in raw_records:
                if isinstance(raw, dict):
                    report.add(ProviderEvidence.from_dict(raw))
        return report


@dataclass(frozen=True)
class ReadScopePolicy:
    """
    A policy describing which provider reads an adapter is allowed to perform.

    Adapters consult the policy before issuing a request. A target outside the
    allowed ecosystems or package set produces an OUT_OF_SCOPE evidence record
    and no network request is made. This models the policy read-scope
    distinction required for offline verification.
    """

    allowed_ecosystems: frozenset[str] = field(default_factory=lambda: frozenset({"pypi"}))
    allowed_packages: frozenset[str] | None = None

    def violation_reason(self, dep: Any, ecosystem: str = "pypi") -> str | None:
        """Return a reason string if the dependency is outside the scope."""
        ecosystems = {name.lower() for name in self.allowed_ecosystems}
        if ecosystem.lower() not in ecosystems:
            return f"ecosystem '{ecosystem}' is outside the allowed read scope"
        if self.allowed_packages is not None:
            allowed = {canonicalize_name(name) for name in self.allowed_packages}
            if dep.canonical_name not in allowed:
                return f"package '{dep.canonical_name}' is outside the allowed read scope"
        return None
