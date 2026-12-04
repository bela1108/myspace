"""Optional diagnostic projection for layered urllib3 failure chains.

A failed request through urllib3.PoolManager or urllib3.ProxyManager can
stack several layers on top of each other:

* the urllib3.exceptions.MaxRetryError envelope with the pool and the
  request URL;
* the retry history (Retry.history / RequestHistory), one branch per attempt;
* urllib3.exceptions.ProxyError together with its original_error;
* leaf errors such as urllib3.exceptions.NewConnectionError, which carry the
  live urllib3.connection.HTTPConnection;
* the connection's proxy URL, which may contain userinfo credentials.

A health report only needs a stable host classification and a disposition
label.  project_exception turns the whole graph into a DiagnosticProjection:
a read-only, policy-aware view that keeps the request correlation and the
branch links intact.  The original exception is never modified or replaced,
so existing except clauses (except MaxRetryError, except ProxyError, ...)
keep catching the original types.

Address and credential disclosure is controlled by RedactionPolicy.  Every
repr/str of a projection object is always free of credentials;
DiagnosticProjection.to_dict and DiagnosticProjection.render apply the
supplied policy.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence

from .exceptions import (
    ConnectTimeoutError,
    MaxRetryError,
    NameResolutionError,
    NewConnectionError,
    ProtocolError,
    ProxyError,
    ReadTimeoutError,
    SSLError as Urllib3SSLError,
)
from .util.url import Url, parse_url

try:  # pragma: no cover - ssl is available in every supported runtime
    import ssl as _ssl
except ImportError:  # pragma: no cover
    _SSL_ERROR_TYPES: tuple[type[BaseException], ...] = ()
else:
    _SSL_ERROR_TYPES = (_ssl.SSLError, _ssl.CertificateError)

__all__ = [
    "AddressScope",
    "AttemptProjection",
    "CredentialView",
    "DiagnosticProjector",
    "DiagnosticProjection",
    "Disposition",
    "Endpoint",
    "HealthReport",
    "HostClassification",
    "HostRole",
    "ProjectionNode",
    "RedactionPolicy",
    "SecurityPolicy",
    "attach_projection",
    "classify_address_scope",
    "classify_host",
    "get_projection",
    "project_exception",
    "scrub_text",
    "summarize_projections",
]

_PROJECTION_ATTR = "_urllib3_diagnostic_projection"
_USERINFO_RE = re.compile(r"(?P<prefix>[a-zA-Z][a-zA-Z0-9+.\-]*://)[^/\s@]+@")
_MAX_MESSAGE_RENDER = 240


class HostRole(str, Enum):
    """Which hop of the request path an endpoint belongs to."""

    PROXY = "proxy"
    ORIGIN = "origin"
    DIRECT = "direct"
    UNKNOWN = "unknown"


class AddressScope(str, Enum):
    """Network-location class of a host literal."""

    LOOPBACK = "loopback"
    PRIVATE = "private"
    LINK_LOCAL = "link_local"
    UNIQUE_LOCAL = "unique_local"
    PUBLIC = "public"
    HOSTNAME = "hostname"
    UNKNOWN = "unknown"


class Disposition(str, Enum):
    """Stable handling label consumed by the health report."""

    PROXY_DNS_FAILURE = "proxy_dns_failure"
    PROXY_UNREACHABLE = "proxy_unreachable"
    PROXY_TIMEOUT = "proxy_timeout"
    PROXY_TUNNEL_FAILURE = "proxy_tunnel_failure"
    PROXY_AUTH_REJECTED = "proxy_auth_rejected"
    PROXY_TLS_FAILURE = "proxy_tls_failure"
    ORIGIN_DNS_FAILURE = "origin_dns_failure"
    ORIGIN_UNREACHABLE = "origin_unreachable"
    ORIGIN_TIMEOUT = "origin_timeout"
    ORIGIN_TLS_FAILURE = "origin_tls_failure"
    READ_FAILURE = "read_failure"
    CONNECTION_ABORTED = "connection_aborted"
    RETRY_EXHAUSTED = "retry_exhausted"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class RedactionPolicy:
    """Security policy deciding what a projection may disclose.

    show_addresses controls literal host:port values; show_credentials
    controls URL userinfo (usernames/passwords).  Credentials are never
    rendered by repr regardless of policy.
    """

    show_addresses: bool = False
    show_credentials: bool = False
    placeholder: str = "***"

    @classmethod
    def strict(cls) -> RedactionPolicy:
        """Redact both addresses and credentials (the default)."""
        return cls()

    @classmethod
    def reveal(cls) -> RedactionPolicy:
        """Disclose addresses and credentials in structured output."""
        return cls(show_addresses=True, show_credentials=True)


#: Alternate name for RedactionPolicy.
SecurityPolicy = RedactionPolicy


def classify_address_scope(host: str | None) -> AddressScope:
    """Classify a host literal as loopback/private/... or a DNS name."""
    if not host:
        return AddressScope.UNKNOWN
    candidate = host.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    candidate = candidate.rstrip(".")
    if candidate.lower() in ("localhost", "ip6-localhost", "ip6-loopback"):
        return AddressScope.LOOPBACK
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return AddressScope.HOSTNAME
    if address.is_loopback:
        return AddressScope.LOOPBACK
    if address.is_link_local:
        return AddressScope.LINK_LOCAL
    if address.is_private:
        return (
            AddressScope.UNIQUE_LOCAL if address.version == 6 else AddressScope.PRIVATE
        )
    return AddressScope.PUBLIC


@dataclass(frozen=True)
class HostClassification:
    """Host classification bucket: a hop role plus a network scope."""

    role: HostRole = HostRole.UNKNOWN
    scope: AddressScope = AddressScope.UNKNOWN

    @property
    def category(self) -> str:
        """Primary statistics bucket (the hop role value)."""
        return self.role.value

    @property
    def label(self) -> str:
        return f"{self.role.value}/{self.scope.value}"

    def to_dict(self) -> dict[str, str]:
        return {
            "category": self.category,
            "role": self.role.value,
            "scope": self.scope.value,
            "label": self.label,
        }

    def __str__(self) -> str:
        return self.label

    def __repr__(self) -> str:
        return f"HostClassification({self.label!r})"


#: Alternate name for HostClassification.
HostClass = HostClassification


def classify_host(
    host: str | None,
    port: int | None = None,  # accepted for API symmetry
    *,
    role: HostRole | str = HostRole.UNKNOWN,
) -> HostClassification:
    """Classify host using the optional hop role."""
    resolved_role = role if isinstance(role, HostRole) else HostRole(role)
    return HostClassification(role=resolved_role, scope=classify_address_scope(host))


@dataclass(frozen=True)
class CredentialView:
    """Policy-aware view of URL userinfo.

    Raw values are retained for to_dict under a revealing policy, but
    repr never prints them.
    """

    username: str | None
    password: str | None
    present: bool = True

    def to_dict(self, policy: RedactionPolicy | None = None) -> dict[str, Any]:
        policy = policy or RedactionPolicy()
        if not self.present:
            return {"present": False}
        if policy.show_credentials:
            return {
                "present": True,
                "username": self.username,
                "password": self.password,
            }
        placeholder = policy.placeholder
        return {
            "present": True,
            "username": placeholder if self.username is not None else None,
            "password": placeholder if self.password is not None else None,
        }

    def __repr__(self) -> str:
        if not self.present:
            return "CredentialView(present=False)"
        return "CredentialView(present=True, username='***', password='***')"


@dataclass(frozen=True)
class Endpoint:
    """A host:port endpoint with its classification and credentials."""

    host: str | None
    port: int | None
    role: HostRole = HostRole.UNKNOWN
    scope: AddressScope = AddressScope.UNKNOWN
    credentials: CredentialView | None = None
    source: str | None = None

    @property
    def classification(self) -> HostClassification:
        return HostClassification(role=self.role, scope=self.scope)

    def to_dict(self, policy: RedactionPolicy | None = None) -> dict[str, Any]:
        policy = policy or RedactionPolicy()
        data: dict[str, Any] = {
            "role": self.role.value,
            "scope": self.scope.value,
            "source": self.source,
        }
        if policy.show_addresses:
            data["host"] = self.host
            data["port"] = self.port
        else:
            data["host"] = None
            data["port"] = None
        if self.credentials is not None:
            data["credentials"] = self.credentials.to_dict(policy)
        return data

    def __repr__(self) -> str:
        credential = ", credentials=<redacted>" if self.credentials else ""
        return (
            f"Endpoint({self.classification.label!r}, source={self.source!r}"
            f"{credential})"
        )


def scrub_text(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Remove URL userinfo and known secret substrings from text."""
    if text is None:
        return ""
    scrubbed = _USERINFO_RE.sub(
        lambda match: f"{match.group('prefix')}<redacted-credentials>@", text
    )
    for secret in sorted(
        {secret for secret in secrets if secret}, key=len, reverse=True
    ):
        scrubbed = scrubbed.replace(secret, "***")
    return scrubbed


_URL_AUTHORITY_RE = re.compile(
    r"(?P<prefix>[a-zA-Z][a-zA-Z0-9+.\-]*://)(?:[^\s/@]*@)?[^\s/?#]+"
)
_HOST_REPR_RE = re.compile(r"(?P<key>host=(?P<quote>['\"]))[^'\"\n]*(?P=quote)")
_PORT_REPR_RE = re.compile(r"\bport=\d+\b")
_IPV4_LITERAL_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")


def redact_addresses(text: str | None) -> str | None:
    """Mask literal addresses/hosts in free-text report content."""
    if text is None:
        return None
    masked = _URL_AUTHORITY_RE.sub(
        lambda match: f"{match.group('prefix')}<redacted-address>", text
    )
    masked = _HOST_REPR_RE.sub(
        lambda match: f"{match.group('key')}<redacted-host>{match.group('quote')}",
        masked,
    )
    masked = _PORT_REPR_RE.sub("port=<redacted>", masked)
    masked = _IPV4_LITERAL_RE.sub("<redacted-address>", masked)
    return masked


def policy_text(text: str | None, policy: RedactionPolicy | None = None) -> str | None:
    """Return report text with addresses masked unless the policy allows them."""
    effective = policy or RedactionPolicy.strict()
    if text is None or effective.show_addresses:
        return text
    return redact_addresses(text)


def _url_secrets(url: Url | None) -> set[str]:
    secrets: set[str] = set()
    if url is None or url.auth is None:
        return secrets
    secrets.add(url.auth)
    joined = url.auth_decoded_joined
    if joined:
        secrets.add(joined)
    username, password = url.auth_decoded
    if username:
        secrets.add(username)
    if password:
        secrets.add(password)
    return secrets


def _is_ssl_error(exc: BaseException) -> bool:
    if isinstance(exc, (Urllib3SSLError, *_SSL_ERROR_TYPES)):
        return True
    return type(exc).__name__ in {"SSLError", "CertificateError"} and (
        "ssl" in type(exc).__module__ or "urllib3" in type(exc).__module__
    )


def _is_timeout_like(exc: BaseException) -> bool:
    if isinstance(exc, (ConnectTimeoutError, TimeoutError)):
        return True
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in {
        60,
        110,
        10060,
        10064,
    }:
        return True
    message = str(exc).lower()
    return "timed out" in message or "timeout" in message


@dataclass(frozen=True)
class ProjectionNode:
    """One layer of the exception graph as a safe projection node."""

    node_id: str
    parent_id: str | None
    relation: str
    correlation_id: str
    exception_type: str
    exception_module: str
    layer: str
    message: str
    disposition: Disposition
    host_class: HostClassification | None
    endpoint: Endpoint | None = None
    attempt_index: int | None = None
    child_ids: tuple[str, ...] = ()

    @property
    def disposition_label(self) -> str:
        """String label of this node's disposition."""
        return self.disposition.value

    def to_dict(self, policy: RedactionPolicy | None = None) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "parent_id": self.parent_id,
            "relation": self.relation,
            "correlation_id": self.correlation_id,
            "exception_type": self.exception_type,
            "exception_module": self.exception_module,
            "layer": self.layer,
            "message": policy_text(self.message, policy),
            "disposition": self.disposition.value,
            "host_class": self.host_class.to_dict() if self.host_class else None,
            "endpoint": self.endpoint.to_dict(policy) if self.endpoint else None,
            "attempt_index": self.attempt_index,
            "child_ids": list(self.child_ids),
        }

    def __repr__(self) -> str:
        host = self.host_class.label if self.host_class is not None else None
        return (
            f"ProjectionNode(node_id={self.node_id!r}, relation={self.relation!r}, "
            f"exception_type={self.exception_type!r}, layer={self.layer!r}, "
            f"disposition={self.disposition.value!r}, host_class={host!r}, "
            f"endpoint={self.endpoint!r})"
        )


@dataclass(frozen=True)
class AttemptProjection:
    """One retry-history branch of the same request."""

    index: int
    correlation_id: str
    method: str | None
    url: str | None
    error_type: str
    disposition: Disposition
    host_class: HostClassification | None
    node_id: str

    @property
    def disposition_label(self) -> str:
        """String label of this attempt's disposition."""
        return self.disposition.value

    def to_dict(self, policy: RedactionPolicy | None = None) -> dict[str, Any]:
        return {
            "index": self.index,
            "correlation_id": self.correlation_id,
            "method": self.method,
            "url": policy_text(self.url, policy),
            "error_type": self.error_type,
            "disposition": self.disposition.value,
            "host_class": self.host_class.to_dict() if self.host_class else None,
            "node_id": self.node_id,
        }

    def __repr__(self) -> str:
        host = self.host_class.label if self.host_class is not None else None
        return (
            f"AttemptProjection(index={self.index}, method={self.method!r}, "
            f"error_type={self.error_type!r}, disposition={self.disposition.value!r}, "
            f"host_class={host!r}, correlation_id={self.correlation_id!r})"
        )


@dataclass(frozen=True)
class DiagnosticProjection:
    """A safe, correlated projection of one failed request's exception graph."""

    correlation_id: str
    policy: RedactionPolicy
    root_type: str
    root_module: str
    method: str | None
    request_url: str | None
    request_endpoint: Endpoint | None
    primary_host_class: HostClassification
    primary_disposition: Disposition
    nodes: tuple[ProjectionNode, ...]
    attempts: tuple[AttemptProjection, ...]
    endpoints: tuple[Endpoint, ...]
    edges: tuple[tuple[str, str, str], ...]

    def node(self, node_id: str) -> ProjectionNode | None:
        for node in self.nodes:
            if node.node_id == node_id:
                return node
        return None

    @property
    def request_id(self) -> str:
        """Alias for the request correlation id."""
        return self.correlation_id

    @property
    def disposition_label(self) -> str:
        """Primary disposition label used by the health report."""
        return self.primary_disposition.value

    @property
    def host_category(self) -> str:
        """Primary host classification category (hop role)."""
        return self.primary_host_class.category

    def to_dict(self, policy: RedactionPolicy | None = None) -> dict[str, Any]:
        effective = policy or self.policy
        return {
            "correlation_id": self.correlation_id,
            "root_type": self.root_type,
            "root_module": self.root_module,
            "method": self.method,
            "request_url": policy_text(self.request_url, effective),
            "request_endpoint": (
                self.request_endpoint.to_dict(effective)
                if self.request_endpoint is not None
                else None
            ),
            "host_class": self.primary_host_class.to_dict(),
            "disposition": self.primary_disposition.value,
            "policy": {
                "show_addresses": effective.show_addresses,
                "show_credentials": effective.show_credentials,
            },
            "nodes": [node.to_dict(effective) for node in self.nodes],
            "attempts": [attempt.to_dict(effective) for attempt in self.attempts],
            "endpoints": [endpoint.to_dict(effective) for endpoint in self.endpoints],
            "edges": [
                {"parent": parent, "child": child, "relation": relation}
                for parent, child, relation in self.edges
            ],
        }

    def to_json(self, policy: RedactionPolicy | None = None, **kwargs: Any) -> str:
        kwargs.setdefault("ensure_ascii", False)
        return json.dumps(self.to_dict(policy), **kwargs)

    def render(self, policy: RedactionPolicy | None = None) -> str:
        """Render a compact text report; policy gates address disclosure."""
        effective = policy or self.policy
        lines = [
            f"Diagnostic projection {self.correlation_id} (root={self.root_type})",
            f"  request: {self.method or '?'} "
            f"{policy_text(self.request_url, effective) or '<unknown>'}",
            f"  host_class: {self.primary_host_class.label} "
            f"disposition: {self.primary_disposition.value}",
        ]
        if self.endpoints:
            lines.append("  endpoints:")
            for endpoint in self.endpoints:
                lines.append(f"    - {_endpoint_report_line(endpoint, effective)}")
        lines.append(f"  layers ({len(self.nodes)}):")
        for node in self.nodes:
            host = node.host_class.label if node.host_class is not None else "-"
            message = node.message
            if len(message) > _MAX_MESSAGE_RENDER:
                message = message[: _MAX_MESSAGE_RENDER - 1] + "..."
            message = policy_text(message, effective) or ""
            lines.append(
                f"    [{node.node_id}] {node.relation} {node.exception_type} "
                f"({node.layer}) -> {node.disposition.value} [{host}]"
            )
            if message:
                lines.append(f"        {message}")
        if self.attempts:
            lines.append(f"  retry branches ({len(self.attempts)}):")
            for attempt in self.attempts:
                host = (
                    attempt.host_class.label if attempt.host_class is not None else "-"
                )
                lines.append(
                    f"    #{attempt.index} {attempt.method or '?'} "
                    f"{policy_text(attempt.url, effective) or '<unknown>'} -> "
                    f"{attempt.error_type} "
                    f"{attempt.disposition.value} [{host}]"
                )
        return "\n".join(lines)

    def __repr__(self) -> str:
        return (
            f"<DiagnosticProjection correlation_id={self.correlation_id!r} "
            f"host_class={self.primary_host_class.label!r} "
            f"disposition={self.primary_disposition.value!r} "
            f"nodes={len(self.nodes)} attempts={len(self.attempts)}>"
        )

    def __str__(self) -> str:
        # Human-readable output stays credential-safe even when the
        # projection was built with a revealing policy.
        return self.render(RedactionPolicy.strict())


#: Alternate name for DiagnosticProjection.
Projection = DiagnosticProjection
DiagnosticView = DiagnosticProjection


def _endpoint_report_line(endpoint: Endpoint, policy: RedactionPolicy) -> str:
    base = f"{endpoint.role.value}/{endpoint.scope.value}"
    if policy.show_addresses and endpoint.host is not None:
        port = endpoint.port if endpoint.port is not None else ""
        base += f" {endpoint.host}:{port}"
    if endpoint.credentials is not None and endpoint.credentials.present:
        if policy.show_credentials:
            credentials = endpoint.credentials
            base += f" credentials={credentials.username}:{credentials.password}"
        else:
            base += " credentials=<redacted>"
    if endpoint.source:
        base += f" source={endpoint.source}"
    return base


@dataclass(frozen=True)
class HealthReport:
    """Classification statistics over a collection of projections."""

    projections: int
    by_host_class: Mapping[str, int]
    by_address_scope: Mapping[str, int]
    by_disposition: Mapping[str, int]
    by_host_disposition: Mapping[str, int]

    @property
    def total(self) -> int:
        return self.projections

    def count(self, host_class: str, disposition: str) -> int:
        return self.by_host_disposition.get(f"{host_class}|{disposition}", 0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total": self.projections,
            "by_host_class": dict(self.by_host_class),
            "by_address_scope": dict(self.by_address_scope),
            "by_disposition": dict(self.by_disposition),
            "by_host_disposition": dict(self.by_host_disposition),
        }

    def to_json(self, **kwargs: Any) -> str:
        kwargs.setdefault("ensure_ascii", False)
        return json.dumps(self.to_dict(), **kwargs)

    def render(self) -> str:
        lines = [f"Health report: {self.projections} request projection(s)"]
        lines.append(
            "  by host class: "
            + ", ".join(
                f"{key}={value}" for key, value in sorted(self.by_host_class.items())
            )
        )
        lines.append(
            "  by address scope: "
            + ", ".join(
                f"{key}={value}" for key, value in sorted(self.by_address_scope.items())
            )
        )
        lines.append(
            "  by disposition: "
            + ", ".join(
                f"{key}={value}" for key, value in sorted(self.by_disposition.items())
            )
        )
        lines.append(
            "  host+disposition: "
            + ", ".join(
                f"{key}={value}"
                for key, value in sorted(self.by_host_disposition.items())
            )
        )
        return "\n".join(lines)

    def __repr__(self) -> str:
        return (
            f"HealthReport(total={self.projections}, "
            f"by_host_class={dict(self.by_host_class)!r}, "
            f"by_disposition={dict(self.by_disposition)!r})"
        )


#: Alternate names for HealthReport.
ClassificationStats = HealthReport
ProjectionStatistics = HealthReport


def summarize_projections(
    projections: Iterable[DiagnosticProjection],
) -> HealthReport:
    """Aggregate projections into host-class/disposition counts."""
    items = list(projections)
    by_host_class: dict[str, int] = {}
    by_scope: dict[str, int] = {}
    by_disposition: dict[str, int] = {}
    by_host_disposition: dict[str, int] = {}
    for projection in items:
        host_class = projection.primary_host_class.category
        scope = projection.primary_host_class.scope.value
        disposition = projection.primary_disposition.value
        by_host_class[host_class] = by_host_class.get(host_class, 0) + 1
        by_scope[scope] = by_scope.get(scope, 0) + 1
        by_disposition[disposition] = by_disposition.get(disposition, 0) + 1
        pair_key = f"{host_class}|{disposition}"
        by_host_disposition[pair_key] = by_host_disposition.get(pair_key, 0) + 1
    return HealthReport(
        projections=len(items),
        by_host_class=by_host_class,
        by_address_scope=by_scope,
        by_disposition=by_disposition,
        by_host_disposition=by_host_disposition,
    )


#: Alternate entry-point names for summarize_projections.
summarize = summarize_projections
build_health_report = summarize_projections
classification_statistics = summarize_projections


def _make_correlation_id(
    method: str | None, url: str | None, explicit: str | None
) -> str:
    if explicit:
        return explicit
    digest = hashlib.sha256(
        f"{(method or 'GET').upper()}\x1f{url or ''}".encode("utf-8")
    ).hexdigest()[:12]
    return f"req-{digest}"


def _harvest_traceback(
    root: BaseException,
) -> tuple[tuple[Any, ...] | None, str | None, str | None]:
    history: tuple[Any, ...] | None = None
    method: str | None = None
    url: str | None = None
    tb = root.__traceback__
    while tb is not None:
        frame_locals = tb.tb_frame.f_locals
        for value in frame_locals.values():
            candidate = getattr(value, "history", None)
            if (
                isinstance(candidate, tuple)
                and candidate
                and all(hasattr(item, "error") for item in candidate)
                and (history is None or len(candidate) > len(history))
            ):
                history = candidate
        if method is None:
            candidate_method = frame_locals.get("method")
            if isinstance(candidate_method, str):
                method = candidate_method
        if url is None:
            candidate_url = frame_locals.get("url")
            if isinstance(candidate_url, str) and "://" in candidate_url:
                url = candidate_url
        tb = tb.tb_next
    return history, method, url


def _root_url(exc: BaseException) -> str | None:
    url = getattr(exc, "url", None)
    return url if isinstance(url, str) else None


class _NodeRecord:
    __slots__ = ("node", "child_ids")

    def __init__(self, node: ProjectionNode) -> None:
        self.node = node
        self.child_ids: list[str] = []


class _ProjectionBuilder:
    def __init__(
        self,
        root: BaseException,
        policy: RedactionPolicy,
        correlation_id: str,
        history: Sequence[Any] | None,
        method: str | None,
        request_url: str | None,
    ) -> None:
        self.root = root
        self.policy = policy
        self.correlation_id = correlation_id
        self.history = tuple(history) if history is not None else None
        self.method = method
        self.request_url = request_url
        self.secrets: set[str] = set()
        self.records: list[_NodeRecord] = []
        self.node_id_by_exc: dict[int, str] = {}
        self.edges: list[tuple[str, str, str]] = []
        self._edge_keys: set[tuple[str, str, str]] = set()
        self.endpoints: dict[tuple[str, str | None, int | None], Endpoint] = {}
        self.attempts: list[AttemptProjection] = []
        self.context_proxy: Endpoint | None = None
        self.context_origin: Endpoint | None = None
        self.request_endpoint: Endpoint | None = None

    # -- endpoint extraction -------------------------------------------------

    def register_endpoint(self, endpoint: Endpoint | None) -> Endpoint | None:
        if endpoint is None:
            return None
        key = (endpoint.role.value, endpoint.host, endpoint.port)
        existing = self.endpoints.get(key)
        if existing is None:
            self.endpoints[key] = endpoint
            canonical = endpoint
        else:
            canonical = existing
            if existing.credentials is None and endpoint.credentials is not None:
                merged = Endpoint(
                    host=existing.host,
                    port=existing.port,
                    role=existing.role,
                    scope=existing.scope,
                    credentials=endpoint.credentials,
                    source=existing.source or endpoint.source,
                )
                self.endpoints[key] = merged
                canonical = merged
        if canonical.role is HostRole.PROXY and self.context_proxy is None:
            self.context_proxy = canonical
        if canonical.role in (HostRole.ORIGIN, HostRole.DIRECT):
            if self.context_origin is None or canonical.role is HostRole.ORIGIN:
                self.context_origin = canonical
        return canonical

    def _credential_view(self, url: Url | None) -> CredentialView | None:
        if url is None or url.auth is None:
            return None
        self.secrets.update(_url_secrets(url))
        username, password = url.auth_decoded
        return CredentialView(username=username, password=password, present=True)

    def endpoint_from_url(
        self,
        raw_url: str | Url | None,
        *,
        source: str,
        role: HostRole = HostRole.UNKNOWN,
    ) -> Endpoint | None:
        if raw_url is None:
            return None
        url = raw_url if isinstance(raw_url, Url) else parse_url(str(raw_url))
        self.secrets.update(_url_secrets(url))
        resolved_role = role
        if resolved_role is HostRole.UNKNOWN:
            resolved_role = HostRole.PROXY if url.auth is not None else HostRole.ORIGIN
        scope = classify_address_scope(url.host)
        credentials = self._credential_view(url)
        endpoint = Endpoint(
            host=url.host,
            port=url.port,
            role=resolved_role,
            scope=scope,
            credentials=credentials,
            source=source,
        )
        return self.register_endpoint(endpoint)

    def endpoint_from_conn(self, conn: Any, *, source: str) -> Endpoint | None:
        host = getattr(conn, "host", None)
        port = getattr(conn, "port", None)
        if not isinstance(host, str) and not isinstance(port, int):
            return None
        proxy_url = getattr(conn, "proxy", None)
        if proxy_url is not None and not isinstance(proxy_url, Url):
            try:
                proxy_url = parse_url(str(proxy_url))
            except Exception:  # defensive: never let projection break reporting
                proxy_url = None
        has_proxy = proxy_url is not None and getattr(proxy_url, "host", None)
        role = HostRole.PROXY if has_proxy else HostRole.ORIGIN
        scope = classify_address_scope(host if isinstance(host, str) else None)
        credentials = self._credential_view(proxy_url) if has_proxy else None
        endpoint = Endpoint(
            host=host if isinstance(host, str) else None,
            port=port if isinstance(port, int) else None,
            role=role,
            scope=scope,
            credentials=credentials,
            source=source,
        )
        self.register_endpoint(endpoint)
        if has_proxy:
            self.register_endpoint(
                Endpoint(
                    host=proxy_url.host,
                    port=proxy_url.port,
                    role=HostRole.PROXY,
                    scope=classify_address_scope(proxy_url.host),
                    credentials=credentials,
                    source=f"{source}.proxy",
                )
            )
        tunnel_host = getattr(conn, "_tunnel_host", None)
        tunnel_port = getattr(conn, "_tunnel_port", None)
        if tunnel_host:
            self.register_endpoint(
                Endpoint(
                    host=tunnel_host if isinstance(tunnel_host, str) else None,
                    port=tunnel_port if isinstance(tunnel_port, int) else None,
                    role=HostRole.ORIGIN,
                    scope=classify_address_scope(
                        tunnel_host if isinstance(tunnel_host, str) else None
                    ),
                    source=f"{source}.tunnel",
                )
            )
        return endpoint

    def endpoints_from_pool(self, pool: Any, *, source: str) -> Endpoint | None:
        host = getattr(pool, "host", None)
        port = getattr(pool, "port", None)
        proxy_url = getattr(pool, "proxy", None)
        if proxy_url is not None and not isinstance(proxy_url, Url):
            try:
                proxy_url = parse_url(str(proxy_url))
            except Exception:  # defensive
                proxy_url = None
        proxy_host = getattr(proxy_url, "host", None) if proxy_url is not None else None
        proxy_port = getattr(proxy_url, "port", None) if proxy_url is not None else None
        proxy_is_peer = (
            proxy_host is not None and host == proxy_host and port == proxy_port
        )
        role = HostRole.PROXY if proxy_is_peer else HostRole.ORIGIN
        credentials = (
            self._credential_view(proxy_url) if proxy_url is not None else None
        )
        endpoint = Endpoint(
            host=host if isinstance(host, str) else None,
            port=port if isinstance(port, int) else None,
            role=role,
            scope=classify_address_scope(host if isinstance(host, str) else None),
            credentials=credentials if role is HostRole.PROXY else None,
            source=source,
        )
        self.register_endpoint(endpoint)
        if proxy_url is not None and proxy_host is not None:
            self.register_endpoint(
                Endpoint(
                    host=proxy_host,
                    port=proxy_port if isinstance(proxy_port, int) else None,
                    role=HostRole.PROXY,
                    scope=classify_address_scope(proxy_host),
                    credentials=credentials,
                    source=f"{source}.proxy",
                )
            )
        return endpoint

    def endpoints_from_exception(self, exc: BaseException) -> Endpoint | None:
        conn = getattr(exc, "conn", None)
        if conn is not None and hasattr(conn, "host"):
            return self.endpoint_from_conn(conn, source="exception.conn")
        pool = getattr(exc, "pool", None)
        if (
            pool is not None
            and hasattr(pool, "host")
            and not isinstance(pool, BaseException)
        ):
            return self.endpoints_from_pool(pool, source="exception.pool")
        url = _root_url(exc)
        if url is not None:
            return self.endpoint_from_url(url, source="exception.url")
        for arg in getattr(exc, "args", ()):
            if (
                hasattr(arg, "host")
                and hasattr(arg, "port")
                and not isinstance(arg, BaseException)
            ):
                endpoint = self.endpoint_from_conn(arg, source="exception.args.conn")
                if endpoint is not None:
                    return endpoint
        return None

    def harvest_frame_endpoints(self) -> None:
        tb = self.root.__traceback__
        while tb is not None:
            for value in tb.tb_frame.f_locals.values():
                try:
                    if isinstance(value, type):
                        continue
                    if hasattr(value, "ConnectionCls") and hasattr(value, "retries"):
                        self.endpoints_from_pool(value, source="traceback.pool")
                    elif hasattr(value, "_new_conn") and hasattr(
                        value, "has_connected_to_proxy"
                    ):
                        self.endpoint_from_conn(value, source="traceback.connection")
                except Exception:  # defensive: reporting must not raise
                    continue
            tb = tb.tb_next

    # -- classification ------------------------------------------------------

    def host_class_for(
        self,
        role: HostRole,
        endpoint: Endpoint | None,
    ) -> HostClassification | None:
        if endpoint is not None and endpoint.role is not HostRole.UNKNOWN:
            return endpoint.classification
        if role is HostRole.PROXY:
            return self.context_proxy.classification if self.context_proxy else None
        if role in (HostRole.ORIGIN, HostRole.DIRECT):
            return self.context_origin.classification if self.context_origin else None
        if endpoint is not None:
            return endpoint.classification
        return None

    def classify(
        self,
        exc: BaseException,
        endpoint: Endpoint | None,
        in_proxy_branch: bool,
    ) -> tuple[Disposition, HostClassification | None]:
        if isinstance(exc, MaxRetryError):
            return Disposition.RETRY_EXHAUSTED, self.host_class_for(
                HostRole.ORIGIN, endpoint
            )

        if isinstance(exc, ProxyError):
            inner = exc.original_error
            disposition = _proxy_disposition(
                inner if isinstance(inner, BaseException) else None
            )
            return disposition, self.host_class_for(HostRole.PROXY, endpoint)

        if isinstance(exc, NameResolutionError):
            role = endpoint.role if endpoint is not None else HostRole.UNKNOWN
            if role is HostRole.PROXY or in_proxy_branch:
                return (
                    Disposition.PROXY_DNS_FAILURE,
                    self.host_class_for(HostRole.PROXY, endpoint),
                )
            return (
                Disposition.ORIGIN_DNS_FAILURE,
                self.host_class_for(HostRole.ORIGIN, endpoint),
            )

        if isinstance(exc, NewConnectionError):
            role = endpoint.role if endpoint is not None else HostRole.UNKNOWN
            if role is HostRole.PROXY or in_proxy_branch:
                return (
                    Disposition.PROXY_UNREACHABLE,
                    self.host_class_for(HostRole.PROXY, endpoint),
                )
            return (
                Disposition.ORIGIN_UNREACHABLE,
                self.host_class_for(HostRole.ORIGIN, endpoint),
            )

        if isinstance(exc, ConnectTimeoutError):
            role = endpoint.role if endpoint is not None else HostRole.UNKNOWN
            if role is HostRole.PROXY or in_proxy_branch:
                return (
                    Disposition.PROXY_TIMEOUT,
                    self.host_class_for(HostRole.PROXY, endpoint),
                )
            return (
                Disposition.ORIGIN_TIMEOUT,
                self.host_class_for(HostRole.ORIGIN, endpoint),
            )

        if isinstance(exc, ReadTimeoutError):
            return Disposition.READ_FAILURE, self.host_class_for(
                HostRole.ORIGIN, endpoint
            )

        if isinstance(exc, ProtocolError):
            return Disposition.CONNECTION_ABORTED, self.host_class_for(
                HostRole.ORIGIN, endpoint
            )

        if _is_ssl_error(exc):
            if in_proxy_branch:
                return Disposition.PROXY_TLS_FAILURE, self.host_class_for(
                    HostRole.PROXY, endpoint
                )
            return Disposition.ORIGIN_TLS_FAILURE, self.host_class_for(
                HostRole.ORIGIN, endpoint
            )

        if isinstance(exc, OSError):
            if _is_timeout_like(exc):
                if in_proxy_branch:
                    return Disposition.PROXY_TIMEOUT, self.host_class_for(
                        HostRole.PROXY, endpoint
                    )
                return Disposition.ORIGIN_TIMEOUT, self.host_class_for(
                    HostRole.ORIGIN, endpoint
                )
            if in_proxy_branch:
                return Disposition.PROXY_UNREACHABLE, self.host_class_for(
                    HostRole.PROXY, endpoint
                )
            return Disposition.ORIGIN_UNREACHABLE, self.host_class_for(
                HostRole.ORIGIN, endpoint
            )

        return Disposition.UNKNOWN, self.host_class_for(HostRole.UNKNOWN, endpoint)

    # -- graph traversal ------------------------------------------------------

    def add_edge(self, parent_id: str, child_id: str, relation: str) -> None:
        key = (parent_id, child_id, relation)
        if key in self._edge_keys:
            return
        self._edge_keys.add(key)
        self.edges.append(key)
        for record in self.records:
            if record.node.node_id == parent_id:
                if child_id not in record.child_ids:
                    record.child_ids.append(child_id)
                break

    def linked_exceptions(self, exc: BaseException) -> list[tuple[str, BaseException]]:
        links: list[tuple[str, BaseException]] = []
        reason = getattr(exc, "reason", None)
        if isinstance(reason, BaseException):
            links.append(("reason", reason))
        original = getattr(exc, "original_error", None)
        if isinstance(original, BaseException):
            links.append(("original_error", original))
        cause = exc.__cause__
        if isinstance(cause, BaseException):
            links.append(("cause", cause))
        context = exc.__context__
        if isinstance(context, BaseException) and context is not cause:
            links.append(("context", context))
        for arg in getattr(exc, "args", ()):
            if isinstance(arg, BaseException):
                links.append(("args", arg))
        seen: set[int] = set()
        unique: list[tuple[str, BaseException]] = []
        for relation, child in links:
            if id(child) in seen:
                continue
            seen.add(id(child))
            unique.append((relation, child))
        return unique

    def build_record(
        self,
        exc: BaseException,
        node_id: str,
        parent_id: str | None,
        relation: str,
        attempt_index: int | None,
        in_proxy_branch: bool,
    ) -> _NodeRecord:
        endpoint = self.endpoints_from_exception(exc)
        disposition, host_class = self.classify(exc, endpoint, in_proxy_branch)
        node = ProjectionNode(
            node_id=node_id,
            parent_id=parent_id,
            relation=relation,
            correlation_id=self.correlation_id,
            exception_type=type(exc).__name__,
            exception_module=type(exc).__module__,
            layer=_layer_for(exc),
            message=scrub_text(str(exc), self.secrets),
            disposition=disposition,
            host_class=host_class,
            endpoint=endpoint,
            attempt_index=attempt_index,
        )
        return _NodeRecord(node)

    def drain(
        self,
        stack: list[tuple[BaseException, str | None, str, bool, int | None]],
    ) -> None:
        while stack:
            exc, parent_id, relation, in_proxy_branch, attempt_index = stack.pop()
            existing_id = self.node_id_by_exc.get(id(exc))
            if existing_id is not None:
                if parent_id is not None:
                    self.add_edge(parent_id, existing_id, relation)
                continue
            node_id = f"n{len(self.records)}"
            self.node_id_by_exc[id(exc)] = node_id
            record = self.build_record(
                exc,
                node_id,
                parent_id,
                relation,
                attempt_index,
                in_proxy_branch,
            )
            self.records.append(record)
            if parent_id is not None:
                self.add_edge(parent_id, node_id, relation)
            child_in_proxy = in_proxy_branch or isinstance(exc, ProxyError)
            links = self.linked_exceptions(exc)
            for child_relation, child in reversed(links):
                stack.append((child, node_id, child_relation, child_in_proxy, None))

    def add_history_branches(self, root_id: str) -> None:
        if not self.history:
            return
        for index, history_entry in enumerate(self.history):
            error = getattr(history_entry, "error", None)
            method = getattr(history_entry, "method", None)
            url = getattr(history_entry, "url", None)
            node_id: str = root_id
            if isinstance(error, BaseException):
                existing = self.node_id_by_exc.get(id(error))
                if existing is None:
                    self.drain([(error, root_id, "history", False, index)])
                    node_id = self.node_id_by_exc[id(error)]
                else:
                    node_id = existing
                    self.add_edge(root_id, node_id, "history")
                record = next(
                    record for record in self.records if record.node.node_id == node_id
                )
                disposition = record.node.disposition
                host_class = record.node.host_class
                error_type = type(error).__name__
            else:
                disposition = Disposition.RETRY_EXHAUSTED
                host_class = None
                error_type = "None"
            self.attempts.append(
                AttemptProjection(
                    index=index,
                    correlation_id=self.correlation_id,
                    method=method if isinstance(method, str) else self.method,
                    url=(
                        scrub_text(url, self.secrets) if isinstance(url, str) else None
                    ),
                    error_type=error_type,
                    disposition=disposition,
                    host_class=host_class,
                    node_id=node_id,
                )
            )

    def primary_spine(self) -> ProjectionNode:
        current: BaseException = self.root
        visited: set[int] = set()
        terminal_id = self.node_id_by_exc.get(id(current))
        while id(current) not in visited:
            visited.add(id(current))
            nxt = self._primary_child(current)
            if nxt is None:
                break
            current = nxt
            terminal_id = self.node_id_by_exc.get(id(current), terminal_id)
        if terminal_id is None:
            return self.records[0].node
        record = next(
            record for record in self.records if record.node.node_id == terminal_id
        )
        return record.node

    @staticmethod
    def _primary_child(exc: BaseException) -> BaseException | None:
        reason = getattr(exc, "reason", None)
        if isinstance(reason, BaseException):
            return reason
        original = getattr(exc, "original_error", None)
        if isinstance(original, BaseException):
            return original
        if isinstance(exc.__cause__, BaseException):
            return exc.__cause__
        for arg in getattr(exc, "args", ()):
            if isinstance(arg, BaseException):
                return arg
        return None

    def build(self) -> DiagnosticProjection:
        if self.request_url is None:
            self.request_url = _root_url(self.root)
        if self.request_url is not None:
            self.request_endpoint = self.endpoint_from_url(
                self.request_url, source="request.url", role=HostRole.ORIGIN
            )
            self.request_url = scrub_text(self.request_url, self.secrets)
        self.endpoints_from_exception(self.root)
        self.harvest_frame_endpoints()

        self.drain([(self.root, None, "root", False, None)])
        root_node_id = self.node_id_by_exc[id(self.root)]
        self.add_history_branches(root_node_id)

        spine = self.primary_spine()
        primary_disposition = spine.disposition
        primary_host_class = spine.host_class
        if primary_disposition is Disposition.UNKNOWN:
            for record in reversed(self.records):
                if record.node.disposition not in {
                    Disposition.UNKNOWN,
                    Disposition.RETRY_EXHAUSTED,
                }:
                    primary_disposition = record.node.disposition
                    primary_host_class = record.node.host_class or primary_host_class
                    break
        if primary_host_class is None:
            primary_host_class = HostClassification(
                role=HostRole.UNKNOWN, scope=AddressScope.UNKNOWN
            )

        nodes = tuple(
            ProjectionNode(
                node_id=record.node.node_id,
                parent_id=record.node.parent_id,
                relation=record.node.relation,
                correlation_id=record.node.correlation_id,
                exception_type=record.node.exception_type,
                exception_module=record.node.exception_module,
                layer=record.node.layer,
                message=record.node.message,
                disposition=record.node.disposition,
                host_class=record.node.host_class,
                endpoint=record.node.endpoint,
                attempt_index=record.node.attempt_index,
                child_ids=tuple(record.child_ids),
            )
            for record in self.records
        )
        return DiagnosticProjection(
            correlation_id=self.correlation_id,
            policy=self.policy,
            root_type=type(self.root).__name__,
            root_module=type(self.root).__module__,
            method=self.method,
            request_url=self.request_url,
            request_endpoint=self.request_endpoint,
            primary_host_class=primary_host_class,
            primary_disposition=primary_disposition,
            nodes=nodes,
            attempts=tuple(self.attempts),
            endpoints=tuple(self.endpoints.values()),
            edges=tuple(self.edges),
        )


def _layer_for(exc: BaseException) -> str:
    if isinstance(exc, MaxRetryError):
        return "envelope"
    if isinstance(exc, ProxyError):
        return "proxy"
    if isinstance(exc, NameResolutionError):
        return "dns"
    if isinstance(exc, NewConnectionError):
        return "connection"
    if isinstance(exc, ConnectTimeoutError):
        return "timeout"
    if isinstance(exc, ReadTimeoutError):
        return "timeout"
    if isinstance(exc, ProtocolError):
        return "protocol"
    if _is_ssl_error(exc):
        return "tls"
    if isinstance(exc, OSError):
        return "socket"
    module = type(exc).__module__
    if module.startswith("http.client") or module.startswith("http"):
        return "http"
    return "exception"


def _proxy_disposition(inner: BaseException | None) -> Disposition:
    if inner is None:
        return Disposition.PROXY_UNREACHABLE
    if isinstance(inner, NameResolutionError):
        return Disposition.PROXY_DNS_FAILURE
    # NewConnectionError subclasses ConnectTimeoutError for retry legacy
    # reasons, but it represents a failed establishment (refused/reset) and
    # must not be labelled as a timeout unless its message says so.
    if isinstance(inner, NewConnectionError):
        if _message_indicates_timeout(inner):
            return Disposition.PROXY_TIMEOUT
        return Disposition.PROXY_UNREACHABLE
    if isinstance(inner, ConnectTimeoutError) or _is_timeout_like(inner):
        return Disposition.PROXY_TIMEOUT
    if _is_ssl_error(inner):
        return Disposition.PROXY_TLS_FAILURE
    message = str(inner).lower()
    if "tunnel connection failed" in message:
        if (
            "407" in message
            or "proxy auth" in message
            or "proxy authentication" in message
        ):
            return Disposition.PROXY_AUTH_REJECTED
        return Disposition.PROXY_TUNNEL_FAILURE
    if "407" in message or "proxy authentication required" in message:
        return Disposition.PROXY_AUTH_REJECTED
    return Disposition.PROXY_UNREACHABLE


def _message_indicates_timeout(exc: BaseException) -> bool:
    message = str(exc).lower()
    return "timed out" in message or "timeout" in message


def project_exception(
    exc: BaseException,
    *,
    policy: RedactionPolicy | None = None,
    correlation_id: str | None = None,
    history: Sequence[Any] | Any | None = None,
    method: str | None = None,
    request_url: str | None = None,
) -> DiagnosticProjection:
    """Project an exception (typically a urllib3 failure chain) to a view.

    The input exception is not modified or wrapped.  See the module
    documentation for the projection shape and the security policy.
    """
    if not isinstance(exc, BaseException):
        raise TypeError("project_exception expects a BaseException instance")
    effective_policy = policy if policy is not None else RedactionPolicy.strict()

    harvested_history, harvested_method, harvested_url = _harvest_traceback(exc)
    if history is not None and hasattr(history, "history"):
        history = history.history
    resolved_history = history if history is not None else harvested_history
    resolved_method = method or harvested_method
    resolved_url = request_url or _root_url(exc) or harvested_url
    if resolved_url is None and resolved_history:
        last_url = getattr(resolved_history[-1], "url", None)
        if isinstance(last_url, str):
            resolved_url = last_url
    resolved_correlation_id = _make_correlation_id(
        resolved_method, resolved_url, correlation_id
    )

    builder = _ProjectionBuilder(
        root=exc,
        policy=effective_policy,
        correlation_id=resolved_correlation_id,
        history=resolved_history,
        method=resolved_method,
        request_url=resolved_url,
    )
    return builder.build()


#: Concise alias for project_exception.
project = project_exception
diagnose = project_exception
build_projection = project_exception
diagnostic_projection = project_exception


class DiagnosticProjector:
    """Configurable projector bound to a RedactionPolicy."""

    def __init__(self, policy: RedactionPolicy | None = None) -> None:
        self.policy = policy if policy is not None else RedactionPolicy.strict()

    def project(
        self,
        exc: BaseException,
        *,
        correlation_id: str | None = None,
        history: Sequence[Any] | Any | None = None,
        method: str | None = None,
        request_url: str | None = None,
    ) -> DiagnosticProjection:
        return project_exception(
            exc,
            policy=self.policy,
            correlation_id=correlation_id,
            history=history,
            method=method,
            request_url=request_url,
        )


def attach_projection(
    exc: BaseException,
    policy: RedactionPolicy | None = None,
    **kwargs: Any,
) -> DiagnosticProjection:
    """Build a projection and cache it on exc for later retrieval."""
    projection = project_exception(exc, policy=policy, **kwargs)
    try:
        setattr(exc, _PROJECTION_ATTR, projection)
    except (AttributeError, TypeError):
        # Some exception-like objects may disallow attributes; the projection
        # is still returned to the caller.
        pass
    return projection


def get_projection(exc: BaseException) -> DiagnosticProjection | None:
    """Return a projection previously attached with attach_projection."""
    projection = getattr(exc, _PROJECTION_ATTR, None)
    return projection if isinstance(projection, DiagnosticProjection) else None
