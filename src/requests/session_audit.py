"""Offline Session merge audit for certificate-option provenance.

This module audits how the verify and cert options travel from a
requests.Session request call through Session.merge_environment_settings and
Session.send into a connection adapter.

It answers the secure-migration question:

* whether certificate configuration comes from the environment
  (REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE);
* whether the callee explicitly revoked verification (verify=False);
* whether the value was inherited from Session.verify / Session.cert;
* or whether the call is a legacy adapter-level invocation whose source
  cannot be reconstructed.

The audit is fully offline: RecordingAdapter is a fake adapter that records
the exact adapter arguments and returns canned responses, so no network or
TLS stack is involved.

Every report produced by SessionMergeAudit.report is redacted. Certificate
paths, client certificate/key paths, proxy credentials and URL user-info are
never serialized; booleans (notably False versus the inherited True) are
preserved so audit entries can be matched one-to-one against the two argument
lists recorded by the shared fake adapter.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

from .adapters import BaseAdapter
from .models import PreparedRequest, Response
from .structures import CaseInsensitiveDict

if TYPE_CHECKING:
    from .sessions import Session

__all__ = [
    "SCHEMA_VERSION",
    "EXPLICIT_REVOCATION",
    "EXPLICIT_VALUE",
    "INHERITED_SESSION",
    "INHERITED_ENVIRONMENT",
    "LEGACY_UNRESOLVED",
    "PROVENANCE_LABELS_ZH",
    "ENV_BUNDLE_VARIABLES",
    "MISSING",
    "fingerprint_value",
    "redact_verify",
    "redact_cert",
    "redact_proxies",
    "redact_plain",
    "redact_option",
    "safe_audit_url",
    "classify_verify_merge",
    "AdapterInvocation",
    "RecordingAdapter",
    "SessionMergeAudit",
    "FakeAdapter",
    "SessionAuditor",
    "audited_session",
]

SCHEMA_VERSION = "1.0"

#: The caller passed verify=False (or a direct send equivalent), revoking
#: TLS certificate verification for that call.
EXPLICIT_REVOCATION = "explicit_revocation"

#: The caller explicitly supplied a positive verify/cert value that survived
#: the merge (True or a CA bundle path).
EXPLICIT_VALUE = "explicit_value"

#: The option was omitted (or explicitly set to None) and resolved from the
#: Session defaults (session.verify / session.cert).
INHERITED_SESSION = "inherited_session"

#: The resolved CA bundle came from REQUESTS_CA_BUNDLE or CURL_CA_BUNDLE.
INHERITED_ENVIRONMENT = "inherited_environment"

#: The adapter saw a call with no matching preparation/merge trace, so the
#: origin of the option cannot be determined (legacy direct adapter use etc.).
LEGACY_UNRESOLVED = "legacy_unresolved"

PROVENANCE_LABELS_ZH: dict[str, str] = {
    EXPLICIT_REVOCATION: "调用方显式撤销证书校验（verify=False）",
    EXPLICIT_VALUE: "调用方显式指定证书选项",
    INHERITED_SESSION: "继承 Session 默认证书配置",
    INHERITED_ENVIRONMENT: "继承环境变量证书配置",
    LEGACY_UNRESOLVED: "遗留调用，选项来源无法判断",
}

#: Environment variables consulted by Session.merge_environment_settings,
#: in precedence order (the or-chain used by requests).
ENV_BUNDLE_VARIABLES: tuple[str, ...] = ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")

#: Sentinel for an argument that was not supplied at all.
MISSING: Any = object()


def fingerprint_value(raw: str) -> str:
    """Return a short stable fingerprint for a redacted secret-like string.

    The fingerprint lets a redacted audit entry be joined back to the raw
    argument recorded by the test double without exposing the path itself.
    """
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()
    return f"sha256:{digest[:16]}"


def redact_verify(value: Any) -> dict[str, Any]:
    """Describe a verify value without leaking certificate paths.

    Booleans are kept verbatim: False is the explicit-revocation signal the
    audit exists to report, and True is the inherited secure default. String
    CA bundle paths are replaced by a fingerprint so reports can still be
    joined to adapter arguments.
    """
    if value is MISSING:
        return {"option": "verify", "provided": False, "kind": "unspecified"}
    if value is None:
        return {"option": "verify", "provided": True, "kind": "null", "value": None}
    if isinstance(value, bool):
        return {"option": "verify", "provided": True, "kind": "boolean", "value": value}
    if isinstance(value, str):
        return {
            "option": "verify",
            "provided": True,
            "kind": "ca_bundle_path",
            "redacted": True,
            "fingerprint": fingerprint_value(value),
        }
    return {
        "option": "verify",
        "provided": True,
        "kind": type(value).__name__,
        "redacted": True,
        "fingerprint": fingerprint_value(repr(value)),
    }


def redact_cert(value: Any) -> dict[str, Any]:
    """Describe a cert client-certificate value without paths/keys."""
    if value is MISSING:
        return {"option": "cert", "provided": False, "kind": "unspecified"}
    if value is None:
        return {"option": "cert", "provided": True, "kind": "absent", "value": None}
    if isinstance(value, str):
        return {
            "option": "cert",
            "provided": True,
            "kind": "client_cert_path",
            "redacted": True,
            "fingerprint": fingerprint_value(value),
        }
    if isinstance(value, (tuple, list)) and len(value) == 2:
        cert_path, key_path = value[0], value[1]
        return {
            "option": "cert",
            "provided": True,
            "kind": "client_cert_pair",
            "redacted": True,
            "components": ["cert", "key"],
            "cert_component_present": cert_path is not None,
            "key_component_present": key_path is not None,
            "fingerprint": fingerprint_value(f"{cert_path}|{key_path}"),
        }
    return {"option": "cert", "provided": True, "kind": type(value).__name__, "redacted": True}


def redact_proxies(value: Any) -> dict[str, Any]:
    """Describe proxy mapping without serializing proxy URLs (may embed creds)."""
    if value is MISSING or value is None:
        return {"option": "proxies", "provided": False, "kind": "absent"}
    if isinstance(value, Mapping):
        return {
            "option": "proxies",
            "provided": True,
            "kind": "mapping",
            "redacted": True,
            "scheme_keys": sorted(str(key) for key in value.keys()),
        }
    if isinstance(value, (tuple, list)):
        return {"option": "proxies", "provided": True, "kind": "sequence", "redacted": True, "length": len(value)}
    return {"option": "proxies", "provided": True, "kind": type(value).__name__, "redacted": True}


def redact_plain(value: Any, name: str) -> dict[str, Any]:
    """Redact a non-certificate adapter keyword (stream/timeout/...)."""
    if value is MISSING:
        return {"option": name, "provided": False, "kind": "unspecified"}
    if value is None or isinstance(value, (bool, int, float)):
        return {"option": name, "kind": "scalar", "value": value}
    if isinstance(value, (tuple, list)):
        return {"option": name, "kind": "sequence", "value": list(value)}
    if isinstance(value, str):
        return {"option": name, "kind": "string", "redacted": True}
    return {"option": name, "kind": type(value).__name__, "redacted": True}


def redact_option(name: str, value: Any) -> dict[str, Any]:
    """Dispatch redaction for an adapter keyword by name."""
    if name == "verify":
        return redact_verify(value)
    if name == "cert":
        return redact_cert(value)
    if name == "proxies":
        return redact_proxies(value)
    return redact_plain(value, name)


def safe_audit_url(url: Any) -> str:
    """Return a report-safe URL: no user-info (credentials), query/fragment."""
    if url is None:
        return ""
    text = url.decode("utf-8") if isinstance(url, bytes) else str(url)
    try:
        parts = urlsplit(text)
    except ValueError:
        return "<unparseable-url>"
    host = parts.hostname or ""
    if parts.port is not None:
        host = f"{host}:{parts.port}"
    return urlunsplit((parts.scheme, host, parts.path or "", "", ""))


def classify_verify_merge(
    *,
    entrypoint: str,
    request_present: bool,
    request_verify: Any,
    session_verify: Any,
    trust_env: bool,
    env_variable: str | None,
    env_bundle: Any,
    merged_verify: Any,
    adapter_verify: Any,
) -> dict[str, Any]:
    """Classify the provenance of the final verify value.

    The decision mirrors the real merge order in
    Session.merge_environment_settings and Session.request:

    1. verify=False at the call boundary is an explicit revocation and
       skips the environment bundle lookup entirely.
    2. With trust_env and a request value of True/None, a non-empty
       REQUESTS_CA_BUNDLE/CURL_CA_BUNDLE overrides it.
    3. An explicit surviving caller value (True or a path) is caller config.
    4. An omitted (or explicit None) value falls back to Session.verify via
       requests.sessions.merge_setting.
    """
    env_eligible = trust_env and (request_verify is True or request_verify is None)
    env_used = bool(
        env_eligible
        and env_variable
        and env_bundle
        and type(merged_verify) is type(env_bundle)
        and merged_verify == env_bundle
    )

    if env_used:
        return {
            "provenance": INHERITED_ENVIRONMENT,
            "reason": f"environment_bundle:{env_variable}",
            "source": f"env:{env_variable}",
            "verification_enabled": True,
            "notes": ["CA 包路径由环境变量提供；报告仅记录变量名，不记录路径"],
        }

    if entrypoint == "Session.request" and request_present and request_verify is False:
        return {
            "provenance": EXPLICIT_REVOCATION,
            "reason": "caller_passed_verify_false",
            "source": "caller:verify",
            "verification_enabled": False,
            "notes": ["调用方显式传入 verify=False，TLS 证书校验被撤销"],
        }

    if entrypoint == "Session.send" and request_present and request_verify is False:
        return {
            "provenance": EXPLICIT_REVOCATION,
            "reason": "direct_send_passed_verify_false",
            "source": "caller:session.send(verify=...)",
            "verification_enabled": False,
            "notes": ["直接 Session.send 调用显式传入 verify=False，证书校验被撤销"],
        }

    if entrypoint == "Session.request" and request_present and request_verify is not None:
        if request_verify is True:
            return {
                "provenance": EXPLICIT_VALUE,
                "reason": "caller_passed_verify_true",
                "source": "caller:verify",
                "verification_enabled": True,
                "notes": ["调用方显式启用证书校验（verify=True）"],
            }
        if isinstance(request_verify, str):
            return {
                "provenance": EXPLICIT_VALUE,
                "reason": "caller_passed_ca_bundle_path",
                "source": "caller:verify",
                "verification_enabled": True,
                "notes": ["调用方显式指定 CA 包路径（报告已脱敏）"],
            }
        return {
            "provenance": EXPLICIT_VALUE,
            "reason": "caller_passed_verify_value",
            "source": "caller:verify",
            "verification_enabled": None,
            "notes": ["调用方显式传入非布尔 verify 值（报告已脱敏）"],
        }

    # Omitted or explicitly None: merge_setting(request_setting=None,
    # session_setting=session.verify) returns the session setting.
    if session_verify is False:
        return {
            "provenance": INHERITED_SESSION,
            "reason": "session_verify_false",
            "source": "session.verify",
            "verification_enabled": False,
            "notes": ["Session.verify=False：会话级继承导致证书校验被撤销"],
        }
    if session_verify is True:
        return {
            "provenance": INHERITED_SESSION,
            "reason": "session_verify_default_true",
            "source": "session.verify",
            "verification_enabled": True,
            "notes": ["未提供 verify，继承 Session 默认值 True（certifi 默认 CA）"],
        }
    if isinstance(session_verify, str):
        return {
            "provenance": INHERITED_SESSION,
            "reason": "session_verify_ca_bundle",
            "source": "session.verify",
            "verification_enabled": True,
            "notes": ["未提供 verify，继承 Session.verify 的 CA 包配置（路径已脱敏）"],
        }
    if session_verify is None:
        return {
            "provenance": INHERITED_SESSION,
            "reason": "session_verify_none",
            "source": "session.verify",
            "verification_enabled": None,
            "notes": ["Session.verify 为 None，最终行为由适配器/urllib3 默认决定"],
        }
    return {
        "provenance": INHERITED_SESSION,
        "reason": "session_verify_custom",
        "source": "session.verify",
        "verification_enabled": None,
        "notes": ["继承 Session.verify 的自定义值（报告已脱敏）"],
    }


@dataclass
class AdapterInvocation:
    """One exact adapter.send call captured by RecordingAdapter.

    kwargs holds the raw actual arguments (the test double's own log);
    redacted_view is the secret-free projection used in reports.
    """

    seq: int
    request: PreparedRequest
    kwargs: dict[str, Any] = field(default_factory=dict)
    method: str = ""
    url: str = ""

    def __post_init__(self) -> None:
        if not self.method:
            self.method = getattr(self.request, "method", "") or ""
        if not self.url:
            self.url = safe_audit_url(getattr(self.request, "url", ""))

    @property
    def safe_kwargs(self) -> dict[str, Any]:
        return {name: redact_option(name, value) for name, value in self.kwargs.items()}

    def redacted_view(self) -> dict[str, Any]:
        return {
            "adapter_seq": self.seq,
            "method": self.method,
            "url": self.url,
            "kwargs": self.safe_kwargs,
        }


class _OfflineRawResponse:
    """Minimal raw stand-in.

    requests.cookies.extract_cookies_to_jar returns early unless the raw
    response exposes a truthy _original_response, so no urllib3 response or
    socket is needed.
    """


class RecordingAdapter(BaseAdapter):
    """A network-free adapter that records every send invocation.

    Mount one instance on a requests.Session and send any number of requests
    through it; every call (including verify=False and the omitted-verify
    case) is appended to calls with its exact positional request and keyword
    arguments.
    """

    def __init__(
        self,
        *,
        status_code: int = 200,
        reason: str = "OK",
        content: bytes = b"session-audit-response",
        headers: Mapping[str, str] | None = None,
        handler: Callable[
            [PreparedRequest, dict[str, Any], AdapterInvocation], Response
        ]
        | None = None,
    ) -> None:
        super().__init__()
        self.status_code = status_code
        self.reason = reason
        self.content = content
        self.headers: CaseInsensitiveDict[str] = CaseInsensitiveDict(dict(headers or {}))
        self._handler = handler
        self.calls: list[AdapterInvocation] = []
        #: Optional listener invoked after each recording (used by the audit).
        self.on_call: Callable[[AdapterInvocation], None] | None = None

    def send(self, request: PreparedRequest, **kwargs: Any) -> Response:
        invocation = AdapterInvocation(seq=len(self.calls) + 1, request=request, kwargs=dict(kwargs))
        self.calls.append(invocation)
        if self.on_call is not None:
            self.on_call(invocation)
        if self._handler is not None:
            response = self._handler(request, dict(kwargs), invocation)
        else:
            response = self._build_response(request)
        response.connection = self  # type: ignore[attr-defined]
        return response

    def _build_response(self, request: PreparedRequest) -> Response:
        response = Response()
        response.status_code = self.status_code
        response.reason = self.reason
        response.headers = CaseInsensitiveDict(self.headers)
        if isinstance(self.content, bytes):
            response._content = self.content
        else:
            response._content = str(self.content).encode("utf-8")
        response.url = request.url
        response.request = request
        response.raw = _OfflineRawResponse()
        return response

    def close(self) -> None:
        return None

    @property
    def call_count(self) -> int:
        return len(self.calls)

    def kwargs_list(self) -> list[dict[str, Any]]:
        """Return the raw keyword-argument dict of every recorded call."""
        return [dict(call.kwargs) for call in self.calls]

    def last_call(self) -> AdapterInvocation | None:
        return self.calls[-1] if self.calls else None


class SessionMergeAudit:
    """Instrument a requests.Session and build merge-audit reports.

    Usage: create a Session, construct SessionMergeAudit(session) and call
    attach(); then issue requests through the session and read report(). The
    same RecordingAdapter instance (audit.adapter) receives every call; report
    entries are correlated to its numbered invocations.
    """

    def __init__(
        self,
        session: Session | None = None,
        *,
        adapter: RecordingAdapter | None = None,
        prefixes: tuple[str, ...] = ("https://", "http://"),
    ) -> None:
        self.session = session
        self.adapter: RecordingAdapter = adapter if adapter is not None else RecordingAdapter()
        self.prefixes = tuple(prefixes)
        self._traces: list[dict[str, Any]] = []
        self._stack: list[dict[str, Any]] = []
        self._wrappers: list[tuple[Session, str, Any, bool]] = []
        self._mounts: list[tuple[Session, str, Any]] = []
        self._previous_on_call: Callable[[AdapterInvocation], None] | None = None
        self._attached = False

    def attach(self, session: Session | None = None) -> SessionMergeAudit:
        """Mount the fake adapter and install the merge-chain wrappers."""
        if session is not None:
            self.session = session
        target = self.session
        if target is None:
            raise ValueError(
                "SessionMergeAudit needs a Session: pass one to the constructor or attach(session)"
            )
        if self._attached:
            return self

        for prefix in self.prefixes:
            previous = target.adapters.get(prefix)
            self._mounts.append((target, prefix, previous))
            target.mount(prefix, self.adapter)

        self._install_wrapper(target, "request", self._request_wrapper)
        self._install_wrapper(target, "prepare_request", self._prepare_wrapper)
        self._install_wrapper(target, "merge_environment_settings", self._merge_wrapper)
        self._install_wrapper(target, "send", self._send_wrapper)

        self._previous_on_call = self.adapter.on_call
        self.adapter.on_call = self._on_adapter_call
        self._attached = True
        return self

    def detach(self) -> None:
        """Remove wrappers and restore the session's previous adapters."""
        if not self._attached:
            return
        self.adapter.on_call = self._previous_on_call
        for target, name, _previous, had_instance_attr in reversed(self._wrappers):
            if had_instance_attr:
                target.__dict__[name] = _previous
            else:
                target.__dict__.pop(name, None)
        self._wrappers.clear()
        for target, prefix, previous in reversed(self._mounts):
            if previous is not None:
                target.mount(prefix, previous)
            else:
                target.adapters.pop(prefix, None)
        self._mounts.clear()
        self._attached = False

    def __enter__(self) -> SessionMergeAudit:
        return self.attach()

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> bool:
        self.detach()
        return False

    # -- instrumentation -------------------------------------------------

    def _install_wrapper(
        self,
        target: Session,
        name: str,
        factory: Callable[[Any], Callable[..., Any]],
    ) -> None:
        original = getattr(target, name)
        had_instance_attr = name in target.__dict__
        previous = target.__dict__.get(name)
        setattr(target, name, factory(original))
        self._wrappers.append((target, name, previous, had_instance_attr))

    def _on_adapter_call(self, invocation: AdapterInvocation) -> None:
        if self._stack:
            self._stack[-1].setdefault("adapter_seqs", []).append(invocation.seq)

    def _new_trace(
        self,
        *,
        entrypoint: str,
        method: str = "",
        url: str = "",
        caller: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        trace = {
            "trace_id": f"trace-{len(self._traces) + 1:03d}",
            "entrypoint": entrypoint,
            "method": method,
            "url": url,
            "caller": caller,
            "stages": [],
            "adapter_seqs": [],
            "_send_entries": [],
            "_raw": {},
            "status": "ok",
            "error_type": None,
            "entry": None,
        }
        self._traces.append(trace)
        return trace

    def _request_wrapper(self, original: Callable[..., Any]) -> Callable[..., Any]:
        audit = self
        signature = inspect.signature(original)

        def request_wrapper(method: str, url: Any, *args: Any, **kwargs: Any) -> Any:
            verify_present = "verify" in kwargs
            verify_raw: Any = kwargs.get("verify", MISSING)
            cert_present = "cert" in kwargs
            cert_raw: Any = kwargs.get("cert", MISSING)
            try:
                bound = signature.bind(method, url, *args, **kwargs)
            except TypeError:
                bound = None
            if bound is not None:
                if "verify" in bound.arguments:
                    verify_present = True
                    verify_raw = bound.arguments["verify"]
                if "cert" in bound.arguments:
                    cert_present = True
                    cert_raw = bound.arguments["cert"]

            trace = audit._new_trace(
                entrypoint="Session.request",
                method=str(method).upper(),
                url=safe_audit_url(url),
                caller={
                    "verify_present": verify_present,
                    "verify_raw": verify_raw,
                    "cert_present": cert_present,
                    "cert_raw": cert_raw,
                },
            )
            audit._stack.append(trace)
            try:
                return original(method, url, *args, **kwargs)
            except BaseException as exc:  # audit records and re-raises
                trace["status"] = "error"
                trace["error_type"] = type(exc).__name__
                raise
            finally:
                audit._stack.pop()
                audit._finalize_trace(trace)

        return request_wrapper

    def _prepare_wrapper(self, original: Callable[..., Any]) -> Callable[..., Any]:
        audit = self

        def prepare_wrapper(request: PreparedRequest) -> PreparedRequest:
            prepared = original(request)
            trace = audit._stack[-1] if audit._stack else None
            if trace is not None:
                trace["stages"].append(
                    {
                        "stage": "prepare_request",
                        "request_method": getattr(request, "method", None),
                        "request_url": safe_audit_url(getattr(request, "url", "")),
                        "prepared_method": prepared.method,
                        "prepared_url": safe_audit_url(prepared.url),
                    }
                )
            return prepared

        return prepare_wrapper

    def _merge_wrapper(self, original: Callable[..., Any]) -> Callable[..., Any]:
        audit = self

        def merge_wrapper(
            url: str,
            proxies: dict[str, str] | None,
            stream: bool | None,
            verify: Any,
            cert: Any,
        ) -> dict[str, Any]:
            settings = original(url, proxies, stream, verify, cert)
            trace = audit._stack[-1] if audit._stack else None
            if trace is not None:
                session = audit.session
                trust_env = bool(getattr(session, "trust_env", True)) if session is not None else True
                env_variable, env_bundle = audit._environment_bundle(verify, trust_env)
                trace["stages"].append(
                    {
                        "stage": "merge_environment_settings",
                        "input_verify": redact_verify(verify),
                        "input_cert": redact_cert(cert),
                        "input_stream": redact_plain(stream, "stream"),
                        "input_proxies": redact_proxies(proxies),
                        "environment": {
                            "trust_env": trust_env,
                            "variables": {
                                variable: {
                                    "set": variable in os.environ,
                                    "nonempty": bool(os.environ.get(variable)),
                                }
                                for variable in ENV_BUNDLE_VARIABLES
                            },
                            "effective_variable": env_variable,
                            "bundle_descriptor": (
                                redact_verify(env_bundle) if env_bundle is not None else None
                            ),
                        },
                        "output_verify": redact_verify(settings.get("verify")),
                        "output_cert": redact_cert(settings.get("cert")),
                        "output_stream": redact_plain(settings.get("stream"), "stream"),
                        "output_proxies": redact_proxies(settings.get("proxies")),
                    }
                )
                raw = trace["_raw"]
                raw["merge_input_verify"] = verify
                raw["merge_output_verify"] = settings.get("verify")
                raw["merge_output_cert"] = settings.get("cert")
                raw["env_variable"] = env_variable
                raw["env_bundle"] = env_bundle
            return settings

        return merge_wrapper

    def _send_wrapper(self, original: Callable[..., Any]) -> Callable[..., Any]:
        audit = self

        def send_wrapper(request: PreparedRequest, **kwargs: Any) -> Response:
            trace = audit._stack[-1] if audit._stack else None
            created = trace is None
            if created:
                trace = audit._new_trace(
                    entrypoint="Session.send",
                    method=getattr(request, "method", ""),
                    url=safe_audit_url(getattr(request, "url", "")),
                )
                audit._stack.append(trace)
            trace["stages"].append(
                {
                    "stage": "Session.send",
                    "method": getattr(request, "method", ""),
                    "url": safe_audit_url(getattr(request, "url", "")),
                    "kwargs": {
                        name: redact_option(name, value) for name, value in kwargs.items()
                    },
                }
            )
            trace["_send_entries"].append(dict(kwargs))
            try:
                return original(request, **kwargs)
            finally:
                if created:
                    audit._stack.pop()
                    audit._finalize_trace(trace)

        return send_wrapper

    @staticmethod
    def _environment_bundle(request_verify: Any, trust_env: bool) -> tuple[str | None, Any]:
        """Mirror the env lookup in Session.merge_environment_settings."""
        if not trust_env or not (request_verify is True or request_verify is None):
            return None, None
        for variable in ENV_BUNDLE_VARIABLES:
            value = os.environ.get(variable)
            if value:
                return variable, value
        return None, None

    @staticmethod
    def _same_option(left: Any, right: Any) -> bool:
        if left is MISSING or right is MISSING:
            return False
        if type(left) is not type(right):
            return False
        try:
            return bool(left == right)
        except Exception:  # comparison is best-effort
            return False

    def _finalize_trace(self, trace: dict[str, Any]) -> None:
        invocations = [
            self.adapter.calls[seq - 1]
            for seq in trace["adapter_seqs"]
            if 1 <= seq <= len(self.adapter.calls)
        ]
        primary = invocations[0] if invocations else None
        session = self.session
        session_verify: Any = getattr(session, "verify", MISSING) if session is not None else MISSING
        session_cert: Any = getattr(session, "cert", MISSING) if session is not None else MISSING
        trust_env = bool(getattr(session, "trust_env", True)) if session is not None else True

        caller = trace.get("caller")
        if caller is None:
            entry_kwargs = trace["_send_entries"][0] if trace["_send_entries"] else {}
            caller = {
                "verify_present": "verify" in entry_kwargs,
                "verify_raw": entry_kwargs.get("verify", MISSING),
                "cert_present": "cert" in entry_kwargs,
                "cert_raw": entry_kwargs.get("cert", MISSING),
            }
            trace["caller"] = caller

        request_present = bool(caller["verify_present"])
        request_verify = caller["verify_raw"] if request_present else None

        raw = trace["_raw"]
        has_merge = "merge_output_verify" in raw
        merged_verify = raw.get("merge_output_verify", MISSING)
        merged_cert = raw.get("merge_output_cert", MISSING)
        env_variable = raw.get("env_variable")
        env_bundle = raw.get("env_bundle")
        adapter_verify = primary.kwargs.get("verify", MISSING) if primary is not None else MISSING
        adapter_cert = primary.kwargs.get("cert", MISSING) if primary is not None else MISSING

        verdict = classify_verify_merge(
            entrypoint=trace["entrypoint"],
            request_present=request_present,
            request_verify=request_verify,
            session_verify=session_verify,
            trust_env=trust_env,
            env_variable=env_variable,
            env_bundle=env_bundle,
            merged_verify=merged_verify,
            adapter_verify=adapter_verify,
        )

        warnings: list[str] = []
        if has_merge and primary is not None:
            if not self._same_option(merged_verify, adapter_verify):
                warnings.append("verify_merge_adapter_mismatch")
            if not self._same_option(merged_cert, adapter_cert):
                warnings.append("cert_merge_adapter_mismatch")
        if trace["status"] == "error":
            warnings.append(f"request_raised:{trace['error_type']}")

        effective_verify = adapter_verify if adapter_verify is not MISSING else merged_verify
        effective_cert = adapter_cert if adapter_cert is not MISSING else session_cert

        trace["entry"] = {
            "trace_id": trace["trace_id"],
            "kind": "session_request" if trace["entrypoint"] == "Session.request" else "session_send",
            "entrypoint": trace["entrypoint"],
            "method": trace["method"] or (primary.method if primary is not None else ""),
            "url": trace["url"] or (primary.url if primary is not None else ""),
            "status": trace["status"],
            "caller": {
                "verify_present": request_present,
                "verify": (
                    redact_verify(caller["verify_raw"])
                    if request_present
                    else {"option": "verify", "provided": False, "kind": "omitted"}
                ),
                "cert_present": bool(caller["cert_present"]),
                "cert": (
                    redact_cert(caller["cert_raw"])
                    if caller["cert_present"]
                    else {"option": "cert", "provided": False, "kind": "omitted"}
                ),
            },
            "session_defaults": {
                "verify": redact_verify(session_verify),
                "cert": redact_cert(session_cert),
                "trust_env": trust_env,
            },
            "prepare": [
                stage for stage in trace["stages"] if stage["stage"] == "prepare_request"
            ],
            "merge_stages": [
                stage for stage in trace["stages"] if stage["stage"] == "merge_environment_settings"
            ],
            "send_boundary": [
                stage for stage in trace["stages"] if stage["stage"] == "Session.send"
            ],
            "adapter_seq": primary.seq if primary is not None else None,
            "all_adapter_seqs": list(trace["adapter_seqs"]),
            "adapter_calls": [invocation.redacted_view() for invocation in invocations],
            "resolution": {
                "verify": {
                    "provenance": verdict["provenance"],
                    "reason": verdict["reason"],
                    "source": verdict["source"],
                    "verification_enabled": verdict["verification_enabled"],
                    "effective": redact_verify(effective_verify),
                },
                "cert": {
                    "source": "caller:cert" if caller["cert_present"] else "session.cert",
                    "effective": redact_cert(effective_cert),
                },
            },
            "provenance": verdict["provenance"],
            "provenance_label_zh": PROVENANCE_LABELS_ZH[verdict["provenance"]],
            "notes": verdict["notes"],
            "reconciliation": {
                "verify_merge_matches_adapter": (
                    self._same_option(merged_verify, adapter_verify) if has_merge and primary else None
                ),
                "cert_merge_matches_adapter": (
                    self._same_option(merged_cert, adapter_cert) if has_merge and primary else None
                ),
            },
            "warnings": warnings,
        }

    def _legacy_entry(self, invocation: AdapterInvocation) -> dict[str, Any]:
        verify_value = invocation.kwargs.get("verify", MISSING)
        if verify_value is False:
            enabled: bool | None = False
        elif verify_value is True or isinstance(verify_value, str):
            enabled = True
        else:
            enabled = None
        return {
            "trace_id": f"legacy-adapter-{invocation.seq:03d}",
            "kind": "legacy_adapter",
            "entrypoint": "adapter.send",
            "method": invocation.method,
            "url": invocation.url,
            "status": "ok",
            "caller": {
                "verify_present": None,
                "verify": {"option": "verify", "provided": None, "kind": "unknown"},
                "cert_present": None,
                "cert": {"option": "cert", "provided": None, "kind": "unknown"},
            },
            "session_defaults": None,
            "prepare": [],
            "merge_stages": [],
            "send_boundary": [],
            "adapter_seq": invocation.seq,
            "all_adapter_seqs": [invocation.seq],
            "adapter_calls": [invocation.redacted_view()],
            "resolution": {
                "verify": {
                    "provenance": LEGACY_UNRESOLVED,
                    "reason": "adapter_call_without_preparation_trace",
                    "source": "unknown",
                    "verification_enabled": enabled,
                    "effective": redact_verify(verify_value),
                },
                "cert": {
                    "source": "unknown",
                    "effective": redact_cert(invocation.kwargs.get("cert", MISSING)),
                },
            },
            "provenance": LEGACY_UNRESOLVED,
            "provenance_label_zh": PROVENANCE_LABELS_ZH[LEGACY_UNRESOLVED],
            "notes": [
                "假适配器直接收到调用，但没有对应的准备/合并轨迹，无法判断证书配置来自显式传参、Session 继承还是环境"
            ],
            "reconciliation": {
                "verify_merge_matches_adapter": None,
                "cert_merge_matches_adapter": None,
            },
            "warnings": ["unattributed_adapter_call"],
        }

    def report(self) -> dict[str, Any]:
        """Build the JSON-serializable, redacted merge-audit report."""
        attributed_seqs = {
            seq for trace in self._traces for seq in trace.get("adapter_seqs", [])
        }
        traced_entries = [trace["entry"] for trace in self._traces if trace.get("entry") is not None]
        legacy_entries = [
            self._legacy_entry(invocation)
            for invocation in self.adapter.calls
            if invocation.seq not in attributed_seqs
        ]
        entries = traced_entries + legacy_entries
        entries.sort(
            key=lambda entry: (
                entry["adapter_seq"] is None,
                entry["adapter_seq"] if entry["adapter_seq"] is not None else 0,
                entry["trace_id"],
            )
        )
        for order, entry in enumerate(entries, start=1):
            entry["order"] = order

        by_provenance: dict[str, int] = {}
        disabled_trace_ids: list[str] = []
        environment_trace_ids: list[str] = []
        findings: list[dict[str, Any]] = []

        for entry in entries:
            provenance = entry["provenance"]
            by_provenance[provenance] = by_provenance.get(provenance, 0) + 1
            verify_resolution = entry["resolution"]["verify"]
            if verify_resolution["verification_enabled"] is False:
                disabled_trace_ids.append(entry["trace_id"])
            if provenance == INHERITED_ENVIRONMENT:
                environment_trace_ids.append(entry["trace_id"])
                variable = verify_resolution["reason"].split(":", 1)[-1]
                findings.append(
                    {
                        "code": "environment_ca_bundle",
                        "severity": "info",
                        "trace_id": entry["trace_id"],
                        "message_zh": (
                            f"证书配置来自环境变量 {variable}；报告仅记录变量名与脱敏指纹，不包含证书路径"
                        ),
                    }
                )
            elif provenance == EXPLICIT_REVOCATION:
                findings.append(
                    {
                        "code": "explicit_verification_revoked",
                        "severity": "high",
                        "trace_id": entry["trace_id"],
                        "message_zh": "调用方显式传入 verify=False，TLS 证书校验被撤销，存在中间人风险",
                    }
                )
            elif provenance == INHERITED_SESSION and verify_resolution["verification_enabled"] is False:
                findings.append(
                    {
                        "code": "session_level_verification_revoked",
                        "severity": "high",
                        "trace_id": entry["trace_id"],
                        "message_zh": "Session.verify=False 被继承，会话内请求的证书校验整体被撤销",
                    }
                )
            elif provenance == LEGACY_UNRESOLVED:
                findings.append(
                    {
                        "code": "legacy_call_source_unknown",
                        "severity": "warning",
                        "trace_id": entry["trace_id"],
                        "message_zh": "存在无准备轨迹的适配器调用，无法判断证书配置来源，建议迁移到 Session.request 路径",
                    }
                )
            if entry["warnings"]:
                findings.append(
                    {
                        "code": "audit_reconciliation_warning",
                        "severity": "warning",
                        "trace_id": entry["trace_id"],
                        "message_zh": "；".join(entry["warnings"]),
                    }
                )

        return {
            "schema": "requests.session_audit",
            "schema_version": SCHEMA_VERSION,
            "redaction": {
                "certificate_paths": "redacted_with_stable_fingerprint",
                "client_certificate_material": "redacted",
                "proxy_credentials": "values_redacted_scheme_keys_only",
                "url_userinfo": "stripped",
                "fingerprint_algorithm": "sha256:first16hex",
            },
            "adapter": {
                "class": type(self.adapter).__name__,
                "call_count": len(self.adapter.calls),
            },
            "summary": {
                "entry_count": len(entries),
                "traced_entry_count": len(traced_entries),
                "adapter_call_count": len(self.adapter.calls),
                "legacy_unresolved_count": len(legacy_entries),
                "by_provenance": by_provenance,
                "verification_disabled_trace_ids": disabled_trace_ids,
                "environment_sourced_trace_ids": environment_trace_ids,
            },
            "findings": findings,
            "entries": entries,
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        """Serialize the redacted report to JSON (no NaN/Infinity)."""
        return json.dumps(self.report(), ensure_ascii=False, indent=indent, allow_nan=False)

    def pairings(self) -> list[tuple[dict[str, Any], AdapterInvocation]]:
        """Pair each report entry with the raw adapter invocation it refers to.

        This is the bridge that lets an offline test assert the audit output
        against the exact recorded adapter arguments (the two argument lists).
        """
        invocations_by_seq = {invocation.seq: invocation for invocation in self.adapter.calls}
        pairings: list[tuple[dict[str, Any], AdapterInvocation]] = []
        for entry in self.report()["entries"]:
            seq = entry["adapter_seq"]
            if seq is not None and seq in invocations_by_seq:
                pairings.append((entry, invocations_by_seq[seq]))
        return pairings


@contextmanager
def audited_session(
    adapter: RecordingAdapter | None = None,
    prefixes: tuple[str, ...] = ("https://", "http://"),
) -> Iterator[tuple[Session, SessionMergeAudit, RecordingAdapter]]:
    """Create a requests.Session with a shared recording adapter.

    Yields (session, audit, adapter) and restores/closes everything on exit.
    All traffic is served by the fake adapter; no network access.
    """
    from .sessions import Session

    session = Session()
    audit = SessionMergeAudit(session, adapter=adapter, prefixes=prefixes)
    audit.attach()
    try:
        yield session, audit, audit.adapter
    finally:
        audit.detach()
        session.close()


# Vocabulary aliases for offline test harnesses.
FakeAdapter = RecordingAdapter
SessionAuditor = SessionMergeAudit
