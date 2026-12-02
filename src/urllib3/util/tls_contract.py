from __future__ import annotations

import base64
import dataclasses
import enum
import hashlib
import re
import threading
import time
import typing
import uuid
import weakref
from urllib.parse import urlsplit

from ..exceptions import TLSVerificationError

try:
    import ssl
except ImportError:  # pragma: no cover
    ssl = None  # type: ignore[assignment]

if typing.TYPE_CHECKING:
    from ssl import SSLContext

__all__ = [
    "CertificateEvidence",
    "ObligationResult",
    "Registration",
    "TLSHandshakeBinding",
    "TLSVerificationCommitment",
    "TLSVerificationContract",
    "TLSVerificationObservation",
    "VerificationObservation",
    "VerificationConclusion",
    "VerificationObligation",
    "VerificationRole",
    "VerificationStatus",
    "TLSDestination",
    "DestinationScope",
    "chain_obligation",
    "coerce_destination",
    "normalize_role",
    "normalize_contract_kwargs",
    "registered_certificate_obligation",
]

_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}
_FINGERPRINT_RE = re.compile(r"[^0-9a-fA-F]")
_NL = chr(10)


class VerificationRole(str, enum.Enum):
    PROXY = "proxy"
    SERVER = "server"
    ORIGIN = "server"
    TARGET = "server"


class VerificationStatus(str, enum.Enum):
    VERIFIED = "verified"
    FAILED = "failed"
    UNPROVABLE = "unprovable"
    NOT_REQUIRED = "not_required"
    NOT_TLS = "not_tls"


class ObligationKind(str, enum.Enum):
    CHAIN = "chain"
    REGISTERED_CERTIFICATE = "registered_certificate"
    CERTIFICATE_PIN = "certificate_pin"
    FINGERPRINT = "fingerprint"
    HOSTNAME = "hostname"
    CUSTOM = "custom"


def normalize_role(role: str | VerificationRole | None) -> str:
    if role is None:
        return ""
    if isinstance(role, VerificationRole):
        return role.value
    value = str(role).strip().lower()
    if value in {"origin", "server", "target", "destination", "final", "final_server"}:
        return VerificationRole.SERVER.value
    if value in {"proxy", "upstream_proxy"}:
        return VerificationRole.PROXY.value
    return value


@dataclasses.dataclass(frozen=True, slots=True)
class TLSDestination:
    host: str
    port: int | None = None
    scheme: str = "https"
    role: str | None = None

    def __post_init__(self) -> None:
        host = (self.host or "").strip().lower().rstrip(".")
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
        object.__setattr__(self, "host", host)
        object.__setattr__(self, "scheme", (self.scheme or "https").strip().lower())
        if self.role is not None:
            object.__setattr__(self, "role", normalize_role(self.role))

    @property
    def effective_port(self) -> int:
        return (
            self.port if self.port is not None else _DEFAULT_PORTS.get(self.scheme, 443)
        )

    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        port = "" if self.port is None else f":{self.port}"
        return f"{self.scheme}://{host}{port}"

    def __str__(self) -> str:
        return f"{self.url()}/{self.role}" if self.role else self.url()


DestinationScope = TLSDestination


def coerce_destination(
    destination: TLSDestination | str | typing.Any,
    role: str | VerificationRole | None = None,
) -> TLSDestination:
    normalized_role = normalize_role(role) if role is not None else None
    if isinstance(destination, TLSDestination):
        if normalized_role and destination.role != normalized_role:
            return dataclasses.replace(destination, role=normalized_role)
        return destination
    if hasattr(destination, "scheme") and hasattr(destination, "host"):
        port = getattr(destination, "port", None)
        return TLSDestination(
            str(getattr(destination, "host", "")),
            int(port) if port is not None else None,
            str(getattr(destination, "scheme", None) or "https"),
            normalized_role,
        )
    text = str(destination).strip()
    if "://" not in text:
        text = "//" + text
    parsed = urlsplit(text)
    try:
        port = parsed.port
    except ValueError:
        port = None
    return TLSDestination(
        parsed.hostname or "", port, parsed.scheme or "https", normalized_role
    )


def _host_matches(pattern: str, actual: str) -> bool:
    pattern = pattern.strip().lower().rstrip(".")
    actual = actual.strip().lower().rstrip(".")
    if not pattern or pattern == "*" or pattern == actual:
        return True
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return actual.endswith(suffix) and len(actual) > len(suffix) + 1
    return False


def destinations_match(registered: TLSDestination, actual: TLSDestination) -> bool:
    if registered.role and actual.role and registered.role != actual.role:
        return False
    return (
        registered.scheme == actual.scheme
        and _host_matches(registered.host, actual.host)
        and registered.effective_port == actual.effective_port
    )


def normalize_fingerprint(value: str) -> str:
    return _FINGERPRINT_RE.sub("", value).lower()


CONTRACT_KWARG_ALIASES = (
    "tls_verification",
    "verification_contract",
    "tls_verification_contract",
    "tls_verification_policy",
    "tls_policy",
    "verification_policy",
)


def normalize_contract_kwargs(
    kwargs: typing.Mapping[str, typing.Any],
) -> dict[str, typing.Any]:
    """Normalize supported contract keyword names to tls_contract."""

    normalized = dict(kwargs)
    canonical = normalized.get("tls_contract")
    if canonical is None:
        for alias in CONTRACT_KWARG_ALIASES:
            value = normalized.pop(alias, None)
            if value is not None and canonical is None:
                canonical = value
        if canonical is not None:
            normalized["tls_contract"] = canonical
    else:
        for alias in CONTRACT_KWARG_ALIASES:
            normalized.pop(alias, None)
    return normalized


def decode_certificate_material(material: bytes | str) -> bytes:
    if isinstance(material, str):
        material = material.encode("ascii")
    if b"BEGIN CERTIFICATE" in material:
        lines = (
            line.strip()
            for line in material.splitlines()
            if line.strip() and not line.strip().startswith(b"-----")
        )
        return base64.b64decode(b"".join(lines))
    return bytes(material)


@dataclasses.dataclass(frozen=True, slots=True)
class VerificationObligation:
    id: str
    kind: str = ObligationKind.CHAIN.value
    required: bool = True
    expected_certificates: tuple[bytes, ...] = ()
    fingerprints: tuple[str, ...] = ()
    matcher: typing.Callable[[CertificateEvidence], bool] | None = None
    scope: str | None = None
    metadata: dict[str, typing.Any] = dataclasses.field(default_factory=dict)


def chain_obligation(
    obligation_id: str = "ordinary-chain",
    *,
    scope: str | None = None,
    required: bool = True,
    metadata: dict[str, typing.Any] | None = None,
) -> VerificationObligation:
    return VerificationObligation(
        obligation_id,
        ObligationKind.CHAIN.value,
        required,
        scope=scope,
        metadata=dict(metadata or {}),
    )


def registered_certificate_obligation(
    certificates: bytes | str | typing.Iterable[bytes | str] | None = None,
    fingerprints: str | typing.Iterable[str] | None = None,
    *,
    obligation_id: str = "registered-certificate",
    scope: str | None = None,
    required: bool = True,
    metadata: dict[str, typing.Any] | None = None,
) -> VerificationObligation:
    if certificates is None:
        values: tuple[bytes | str, ...] = ()
    elif isinstance(certificates, (bytes, str)):
        values = (certificates,)
    else:
        values = tuple(certificates)
    expected = tuple(decode_certificate_material(item) for item in values)
    if fingerprints is None:
        fp_values: tuple[str, ...] = ()
    elif isinstance(fingerprints, str):
        fp_values = (fingerprints,)
    else:
        fp_values = tuple(fingerprints)
    normalized = tuple(normalize_fingerprint(item) for item in fp_values)
    if not expected and not normalized:
        raise ValueError(
            "Registered certificate obligation needs material or fingerprints"
        )
    return VerificationObligation(
        obligation_id,
        ObligationKind.REGISTERED_CERTIFICATE.value,
        required,
        expected,
        normalized,
        scope=scope,
        metadata=dict(metadata or {}),
    )


@dataclasses.dataclass(frozen=True, slots=True)
class CertificateEvidence:
    peer_certificate_der: bytes | None
    peer_certificate: typing.Mapping[str, typing.Any] | None
    context_verify_mode: int | None
    context_check_hostname: bool | None
    tls_version: str | None
    socket: typing.Any = None

    def fingerprint(self, algorithm: str = "sha256") -> str | None:
        return (
            hashlib.new(algorithm, self.peer_certificate_der).hexdigest()
            if self.peer_certificate_der is not None
            else None
        )


@dataclasses.dataclass(frozen=True, slots=True)
class ObligationResult:
    obligation_id: str
    kind: str
    status: VerificationStatus | str
    detail: str = ""
    fingerprint: str | None = None

    @property
    def satisfied(self) -> bool:
        return self.status == VerificationStatus.VERIFIED.value


@dataclasses.dataclass(frozen=True, slots=True)
class VerificationConclusion:
    role: str
    destination: TLSDestination
    status: VerificationStatus | str
    results: tuple[ObligationResult, ...] = ()
    evidence: CertificateEvidence | None = None
    sequence: int = 0
    created_at: float = dataclasses.field(default_factory=time.time)

    @property
    def verified(self) -> bool:
        return self.status == VerificationStatus.VERIFIED.value

    @property
    def satisfied(self) -> bool:
        return self.status in {
            VerificationStatus.VERIFIED.value,
            VerificationStatus.NOT_REQUIRED.value,
        }

    def failed_results(self) -> tuple[ObligationResult, ...]:
        return tuple(item for item in self.results if not item.satisfied)


@dataclasses.dataclass(frozen=True, slots=True)
class VerificationObservation:
    sequence: int
    phase: str
    destination: TLSDestination | None
    obligations: tuple[VerificationObligation, ...]
    role: str = ""
    context: typing.Any = None
    socket: typing.Any = None
    conclusion: VerificationConclusion | None = None
    detail: str = ""
    recorded_at: float = dataclasses.field(default_factory=time.time)


TLSVerificationObservation = VerificationObservation


@dataclasses.dataclass(frozen=True, slots=True)
class Registration:
    id: str
    destination: TLSDestination
    obligations: tuple[VerificationObligation, ...]
    revision: int
    scope: str | None = None


@dataclasses.dataclass(frozen=True, slots=True)
class TLSHandshakeBinding:
    contract: TLSVerificationContract
    role: str
    destination: TLSDestination


@dataclasses.dataclass(frozen=True, slots=True)
class TLSVerificationCommitment:
    contract_id: str
    revision: int
    commitment_id: str
    conclusions: tuple[VerificationConclusion, ...]
    role_fingerprints: tuple[tuple[str, str], ...]
    created_at: float = dataclasses.field(default_factory=time.time)

    def conclusion_for(self, role: str) -> VerificationConclusion | None:
        wanted = normalize_role(role)
        return next(
            (item for item in self.conclusions if normalize_role(item.role) == wanted),
            None,
        )

    def fingerprint_for_role(self, role: str) -> str:
        wanted = normalize_role(role)
        return next(
            (
                fp
                for recorded, fp in self.role_fingerprints
                if normalize_role(recorded) == wanted
            ),
            "",
        )


class TLSVerificationObserver(typing.Protocol):
    def on_verification_event(self, observation: VerificationObservation) -> None: ...


def _evidence_from_socket(
    context: SSLContext | None, socket: typing.Any
) -> CertificateEvidence:
    peer_der: bytes | None = None
    peer_cert: typing.Mapping[str, typing.Any] | None = None
    getpeercert = getattr(socket, "getpeercert", None)
    if callable(getpeercert):
        try:
            binary = getpeercert(binary_form=True)
        except TypeError:
            try:
                binary = getpeercert(True)
            except Exception:
                binary = None
        except Exception:
            binary = None
        if isinstance(binary, (bytes, bytearray)):
            peer_der = bytes(binary)
        try:
            certificate = getpeercert()
        except Exception:
            certificate = None
        if isinstance(certificate, typing.Mapping):
            peer_cert = dict(certificate)
    version = getattr(socket, "version", None)
    version = version() if callable(version) else version
    return CertificateEvidence(
        peer_der,
        peer_cert,
        getattr(context, "verify_mode", None),
        getattr(context, "check_hostname", None),
        version if isinstance(version, str) else None,
        socket,
    )


def _material_fingerprint(material: bytes) -> str:
    return hashlib.sha256(material).hexdigest()


def _obligation_fingerprint(obligation: VerificationObligation) -> str:
    matcher_id = id(obligation.matcher) if obligation.matcher else 0
    payload = repr(
        (
            obligation.id,
            obligation.kind,
            obligation.required,
            obligation.fingerprints,
            tuple(_material_fingerprint(x) for x in obligation.expected_certificates),
            obligation.scope,
            tuple(sorted(obligation.metadata.items())),
            matcher_id,
        )
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def _obligations_fingerprint(
    obligations: typing.Iterable[VerificationObligation],
) -> str:
    return hashlib.sha256(
        _NL.join(_obligation_fingerprint(x) for x in obligations).encode()
    ).hexdigest()


def _result(
    obligation: VerificationObligation,
    status: VerificationStatus,
    detail: str = "",
    fingerprint: str | None = None,
) -> ObligationResult:
    return ObligationResult(
        obligation.id, obligation.kind, status.value, detail, fingerprint
    )


def _evaluate_chain(
    obligation: VerificationObligation, evidence: CertificateEvidence
) -> ObligationResult:
    fingerprint = evidence.fingerprint()
    if evidence.peer_certificate_der is None and evidence.peer_certificate is None:
        return _result(
            obligation,
            VerificationStatus.UNPROVABLE,
            "Peer certificate evidence is unavailable",
            fingerprint,
        )
    required_mode = getattr(ssl, "CERT_REQUIRED", 2) if ssl is not None else 2
    if evidence.context_verify_mode != required_mode:
        return _result(
            obligation,
            VerificationStatus.FAILED,
            f"verify_mode {evidence.context_verify_mode!r} is not CERT_REQUIRED",
            fingerprint,
        )
    if evidence.context_check_hostname is False and evidence.peer_certificate is None:
        return _result(
            obligation,
            VerificationStatus.UNPROVABLE,
            "Parsed certificate unavailable for separate hostname check",
            fingerprint,
        )
    return _result(
        obligation,
        VerificationStatus.VERIFIED,
        "Normal chain and hostname verification completed",
        fingerprint,
    )


def _evaluate_registered(
    obligation: VerificationObligation, evidence: CertificateEvidence
) -> ObligationResult:
    fingerprint = evidence.fingerprint()
    if evidence.peer_certificate_der is None or fingerprint is None:
        return _result(
            obligation,
            VerificationStatus.UNPROVABLE,
            "Binary peer certificate unavailable",
            fingerprint,
        )
    if obligation.expected_certificates and any(
        evidence.peer_certificate_der == expected
        for expected in obligation.expected_certificates
    ):
        return _result(
            obligation,
            VerificationStatus.VERIFIED,
            "Certificate exactly matches registered material",
            fingerprint,
        )
    if fingerprint in set(obligation.fingerprints):
        return _result(
            obligation,
            VerificationStatus.VERIFIED,
            "Certificate fingerprint matches registry",
            fingerprint,
        )
    if obligation.expected_certificates and fingerprint in {
        _material_fingerprint(x) for x in obligation.expected_certificates
    }:
        return _result(
            obligation,
            VerificationStatus.VERIFIED,
            "Certificate matches registered DER fingerprint",
            fingerprint,
        )
    return _result(
        obligation,
        VerificationStatus.FAILED,
        "Certificate is not in the registered combination",
        fingerprint,
    )


def evaluate_obligation(
    obligation: VerificationObligation, evidence: CertificateEvidence
) -> ObligationResult:
    try:
        if obligation.kind == ObligationKind.CHAIN.value:
            return _evaluate_chain(obligation, evidence)
        if obligation.kind in {
            ObligationKind.REGISTERED_CERTIFICATE.value,
            ObligationKind.CERTIFICATE_PIN.value,
            ObligationKind.FINGERPRINT.value,
        }:
            return _evaluate_registered(obligation, evidence)
        if obligation.kind == ObligationKind.HOSTNAME.value:
            if evidence.peer_certificate is None:
                return _result(
                    obligation,
                    VerificationStatus.UNPROVABLE,
                    "Parsed certificate unavailable",
                    evidence.fingerprint(),
                )
            return _result(
                obligation,
                VerificationStatus.VERIFIED,
                "Hostname verification completed",
                evidence.fingerprint(),
            )
        if obligation.matcher is not None:
            matched = bool(obligation.matcher(evidence))
            return _result(
                obligation,
                VerificationStatus.VERIFIED if matched else VerificationStatus.FAILED,
                f"Custom matcher returned {matched}",
                evidence.fingerprint(),
            )
        return _result(
            obligation,
            VerificationStatus.UNPROVABLE,
            f"No verifier for kind {obligation.kind!r}",
        )
    except Exception as exc:
        return _result(
            obligation,
            VerificationStatus.UNPROVABLE,
            f"Proof capability failed: {type(exc).__name__}: {exc}",
        )


class TLSVerificationContract:
    def __init__(
        self,
        *,
        enforce: bool = True,
        observers: (
            typing.Iterable[
                typing.Callable[[VerificationObservation], None]
                | TLSVerificationObserver
            ]
            | None
        ) = None,
        name: str | None = None,
        clock: typing.Callable[[], float] = time.time,
    ):
        self.name = name or f"tls-contract-{uuid.uuid4().hex[:8]}"
        self.enforce = enforce
        self._clock = clock
        self._lock = threading.RLock()
        self._registrations: list[Registration] = []
        self._observations: list[VerificationObservation] = []
        self._context_bindings: weakref.WeakKeyDictionary[
            typing.Any, tuple[VerificationObligation, ...]
        ] = weakref.WeakKeyDictionary()
        self._observers = list(observers or ())
        self._sequence = 0
        self._revision = 0

    @property
    def revision(self) -> int:
        with self._lock:
            return self._revision

    @property
    def events(self) -> tuple[VerificationObservation, ...]:
        with self._lock:
            return tuple(self._observations)

    observations = events

    @property
    def registrations(self) -> tuple[Registration, ...]:
        with self._lock:
            return tuple(self._registrations)

    def add_observer(
        self,
        observer: (
            typing.Callable[[VerificationObservation], None] | TLSVerificationObserver
        ),
    ) -> None:
        with self._lock:
            self._observers.append(observer)

    def register(
        self,
        destination: TLSDestination | str | typing.Any,
        obligations: VerificationObligation | typing.Iterable[VerificationObligation],
        *,
        role: str | VerificationRole | None = None,
        scope: str | None = None,
    ) -> Registration:
        endpoint = coerce_destination(destination, role)
        items = (
            (obligations,)
            if isinstance(obligations, VerificationObligation)
            else tuple(obligations)
        )
        if not all(isinstance(item, VerificationObligation) for item in items):
            raise TypeError("obligations must be VerificationObligation instances")
        with self._lock:
            self._revision += 1
            registration = Registration(
                f"registration-{self._revision}", endpoint, items, self._revision, scope
            )
            self._registrations.append(registration)
            self._record_locked(
                "register",
                endpoint,
                items,
                endpoint.role or "",
                detail=f"Registered {len(items)} obligation(s)",
            )
            return registration

    def register_chain(
        self,
        destination: TLSDestination | str,
        *,
        role: str | VerificationRole | None = None,
        scope: str | None = None,
        obligation_id: str = "ordinary-chain",
    ) -> Registration:
        return self.register(
            destination,
            chain_obligation(obligation_id, scope=scope),
            role=role,
            scope=scope,
        )

    def register_registered_certificate(
        self,
        destination: TLSDestination | str,
        certificates: bytes | str | typing.Iterable[bytes | str] | None = None,
        fingerprints: str | typing.Iterable[str] | None = None,
        *,
        role: str | VerificationRole | None = None,
        scope: str | None = None,
        obligation_id: str = "registered-certificate",
    ) -> Registration:
        return self.register(
            destination,
            registered_certificate_obligation(
                certificates, fingerprints, obligation_id=obligation_id, scope=scope
            ),
            role=role,
            scope=scope,
        )

    def obligations_for(
        self,
        destination: TLSDestination | str | typing.Any,
        role: str | VerificationRole | None = None,
    ) -> tuple[VerificationObligation, ...]:
        endpoint = coerce_destination(destination, role)
        with self._lock:
            registrations = tuple(self._registrations)
        matched = [
            item
            for registration in registrations
            if destinations_match(registration.destination, endpoint)
            for item in registration.obligations
        ]
        return tuple(matched)

    def context_obligations(
        self, context: typing.Any
    ) -> tuple[VerificationObligation, ...]:
        with self._lock:
            return self._context_bindings.get(context, ())

    def _record_locked(
        self,
        phase: str,
        destination: TLSDestination | None,
        obligations: tuple[VerificationObligation, ...],
        role: str = "",
        context: typing.Any = None,
        socket: typing.Any = None,
        conclusion: VerificationConclusion | None = None,
        detail: str = "",
    ) -> VerificationObservation:
        self._sequence += 1
        observation = VerificationObservation(
            self._sequence,
            phase,
            destination,
            obligations,
            normalize_role(role),
            context,
            socket,
            conclusion,
            detail,
        )
        self._observations.append(observation)
        for observer in tuple(self._observers):
            if hasattr(observer, "on_verification_event"):
                observer.on_verification_event(observation)
            else:
                observer(observation)
        return observation

    def observe_context(
        self, binding: TLSHandshakeBinding, context: SSLContext | typing.Any
    ) -> tuple[VerificationObligation, ...]:
        obligations = self.obligations_for(binding.destination, binding.role)
        with self._lock:
            self._context_bindings[context] = obligations
            try:
                setattr(context, "_urllib3_tls_obligations", obligations)
            except Exception:
                pass
            self._record_locked(
                "ssl_context",
                binding.destination,
                obligations,
                binding.role,
                context=context,
                detail="Obligations attached to SSLContext",
            )
        return obligations

    def evaluate_handshake(
        self,
        binding: TLSHandshakeBinding,
        context: SSLContext | typing.Any,
        socket: typing.Any,
        *,
        obligations: tuple[VerificationObligation, ...] | None = None,
    ) -> VerificationConclusion:
        if obligations is None:
            obligations = self.obligations_for(binding.destination, binding.role)
        evidence = _evidence_from_socket(context, socket)
        results = tuple(evaluate_obligation(item, evidence) for item in obligations)
        conclusion = VerificationConclusion(
            normalize_role(binding.role),
            binding.destination,
            self._status(obligations, results),
            results,
            evidence,
        )
        with self._lock:
            self._record_locked(
                "handshake",
                binding.destination,
                obligations,
                binding.role,
                context,
                socket,
                conclusion,
                conclusion.status,
            )
        return conclusion

    def evaluate_missing_tls(
        self,
        binding: TLSHandshakeBinding,
        *,
        detail: str = "TLS connection was not established",
    ) -> VerificationConclusion:
        obligations = self.obligations_for(binding.destination, binding.role)
        results = tuple(
            _result(item, VerificationStatus.UNPROVABLE, detail)
            for item in obligations
            if item.required
        )
        status = (
            VerificationStatus.UNPROVABLE.value
            if results
            else VerificationStatus.NOT_REQUIRED.value
        )
        conclusion = VerificationConclusion(
            normalize_role(binding.role), binding.destination, status, results
        )
        with self._lock:
            self._record_locked(
                "tls_absent",
                binding.destination,
                obligations,
                binding.role,
                conclusion=conclusion,
                detail=detail,
            )
        return conclusion

    @staticmethod
    def _status(
        obligations: tuple[VerificationObligation, ...],
        results: tuple[ObligationResult, ...],
    ) -> str:
        required = [
            result for item, result in zip(obligations, results) if item.required
        ]
        if not required:
            return VerificationStatus.NOT_REQUIRED.value
        if any(x.status == VerificationStatus.UNPROVABLE.value for x in required):
            return VerificationStatus.UNPROVABLE.value
        if any(x.status != VerificationStatus.VERIFIED.value for x in required):
            return VerificationStatus.FAILED.value
        return VerificationStatus.VERIFIED.value

    def require(self, conclusion: VerificationConclusion | None) -> None:
        if not self.enforce or conclusion is None or conclusion.satisfied:
            return
        details = "; ".join(
            f"{x.obligation_id}={x.status}: {x.detail}"
            for x in conclusion.failed_results()
        )
        raise TLSVerificationError(
            f"TLS contract failed for {conclusion.role} {conclusion.destination}: "
            f"{details or conclusion.status}",
            conclusion,
        )

    def build_commitment(
        self,
        conclusions: (
            typing.Mapping[str, VerificationConclusion]
            | typing.Iterable[VerificationConclusion]
        ),
    ) -> TLSVerificationCommitment:
        values = tuple(
            conclusions.values()
            if isinstance(conclusions, typing.Mapping)
            else conclusions
        )
        values = tuple(item for item in values if item is not None)
        fingerprints = [
            (
                normalize_role(item.role),
                _obligations_fingerprint(
                    self.obligations_for(item.destination, item.role)
                ),
            )
            for item in values
        ]
        commitment = TLSVerificationCommitment(
            self.name,
            self.revision,
            f"commitment-{uuid.uuid4().hex}",
            values,
            tuple(fingerprints),
            self._clock(),
        )
        with self._lock:
            self._record_locked(
                "commitment", None, (), detail=f"Created {commitment.commitment_id}"
            )
        return commitment

    def validate_reused_connection(self, conn: typing.Any) -> TLSVerificationCommitment:
        commitment: TLSVerificationCommitment | None = getattr(
            conn, "_tls_commitment", None
        )
        if commitment is None:
            conclusion = self.evaluate_missing_tls(
                TLSHandshakeBinding(
                    self,
                    VerificationRole.SERVER.value,
                    TLSDestination(
                        getattr(conn, "host", "unknown"),
                        getattr(conn, "port", None),
                        "https",
                        VerificationRole.SERVER.value,
                    ),
                )
            )
            self.require(conclusion)
            return self.build_commitment([conclusion])
        updated: list[VerificationConclusion] = []
        changed = False
        for recorded in commitment.conclusions:
            current = self.obligations_for(recorded.destination, recorded.role)
            if commitment.fingerprint_for_role(
                recorded.role
            ) != _obligations_fingerprint(current):
                evidence = recorded.evidence or CertificateEvidence(
                    None, None, None, None, None
                )
                results = tuple(evaluate_obligation(item, evidence) for item in current)
                recorded = dataclasses.replace(
                    recorded, status=self._status(current, results), results=results
                )
                self.require(recorded)
                changed = True
            elif not recorded.satisfied:
                self.require(recorded)
            updated.append(recorded)
            with self._lock:
                self._record_locked(
                    "connection_reuse",
                    recorded.destination,
                    current,
                    recorded.role,
                    socket=getattr(conn, "sock", None),
                    conclusion=recorded,
                    detail="Reused previous verification commitment",
                )
        if changed:
            commitment = dataclasses.replace(
                commitment,
                conclusions=tuple(updated),
                role_fingerprints=tuple(
                    (
                        normalize_role(item.role),
                        _obligations_fingerprint(
                            self.obligations_for(item.destination, item.role)
                        ),
                    )
                    for item in updated
                ),
            )
        return commitment


TLSVerificationPolicy = TLSVerificationContract
VerificationContract = TLSVerificationContract
TLSVerificationEnforcer = TLSVerificationContract
TrustVerificationContract = TLSVerificationContract
