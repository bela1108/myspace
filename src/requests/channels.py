"""
requests.channels
~~~~~~~~~~~~~~~~~

Optional outbound-channel identity commitments.

A procurement system typically operates two outbound channels:

* partner sites, which may authenticate with a bound service identity and
  therefore receive the restricted certificate handle;
* the public channel, which only sends anonymous ordinary queries and must
  never observe restricted credential material.

An IdentityCommitment is created in Session.send in the gap between adapter
selection (Session.get_adapter) and the call to adapter.send.  At that point
the commitment verifies the selected proxy, snapshots the environment
state, confirms the target against the channel's bound sources, and keeps a
copy of the prepared request used for the subsequent transmission
(including retries and redirect hops).

Channel configuration is versioned through ChannelRegistry.  Hot replacing
the active ChannelConfig advances the generation, but every commitment pins
the generation, the channel and the resolved certificate handle it was
created with.  Requests already in flight, together with their retries,
therefore keep the permission they were granted rather than borrowing
material from a newer configuration.  Credential material is only resolved
after the target has been confirmed.

The subsystem is opt-in: a Session without a registry and without a channel
designation keeps the historical behaviour.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from .exceptions import (
    ChannelConfigError,
    ChannelTargetError,
    IdentityCommitmentError,
)
from .exceptions import (
    ConnectionError as RequestsConnectionError,
)
from .exceptions import (
    Timeout as RequestsTimeout,
)
from .utils import get_environ_proxies, select_proxy

if TYPE_CHECKING:
    from .adapters import BaseAdapter
    from .models import PreparedRequest, Response
    from .sessions import Session

#: Anonymous public channel kind: ordinary queries, no service identity.
PUBLIC_CHANNEL = "public"

#: Partner channel kind: a confirmed partner source uses a service identity.
PARTNER_CHANNEL = "partner"

_PROXY_ENV_VARIABLES = (
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
)

_CA_BUNDLE_VARIABLES = ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")


@dataclass(frozen=True)
class CertHandle:
    """An opaque handle to restricted certificate material.

    A handle is the capability that an approved partner round presents to
    a transport adapter as the cert argument.  It carries metadata about
    the bound source while keeping the underlying material out of repr
    output and diagnostic dictionaries.

    :param name: Stable identifier of the certificate handle.
    :param source: Origin or channel source the handle is bound to.
    :param reference: Optional concrete requests cert value (a PEM path or
        a (cert, key) pair).  When omitted the handle itself is the value
        forwarded to the adapter, which is useful for recording adapters and
        capability tests.
    """

    name: str
    source: str | None = None
    reference: Any = None

    def cert_argument(self) -> Any:
        """Return the value that should be passed as the adapter cert."""
        return self.reference if self.reference is not None else self

    def __repr__(self) -> str:
        return f"CertHandle(name={self.name!r}, source={self.source!r})"


@dataclass(frozen=True)
class ServiceIdentity:
    """A service identity bound to a partner channel source.

    :param name: Identifier of the service identity.
    :param cert: The exact value pinned into adapter cert arguments for
        approved rounds (typically a CertHandle or a requests cert
        path/tuple).
    :param auth: Optional requests authentication value for the identity.
    :param source: The source origin this identity is allowed to talk to.
    """

    name: str
    cert: Any = None
    auth: Any = None
    source: str | None = None


@dataclass(frozen=True)
class ProxyPolicy:
    """Proxy selection contract enforced by a channel commitment.

    :param proxy_url: When set, the proxy selected for the target must equal
        this URL; the commitment also pins it into the adapter arguments.
    :param allow_environment: When False, proxy mappings contributed by the
        process environment are rejected.
    """

    proxy_url: str | None = None
    allow_environment: bool = True

    def expected_proxy(self) -> str | None:
        """Return the normalized bound proxy URL."""
        return self.proxy_url.rstrip("/") if self.proxy_url else None

    def selected_for(self, url: str, proxies: Mapping[str, str] | None) -> str | None:
        """Select the effective proxy for url using requests' rules."""
        return select_proxy(url, dict(proxies or {}))

    def verify(
        self,
        url: str,
        proxies: Mapping[str, str],
        environment: EnvironmentState,
    ) -> str | None:
        """Verify the resolved proxy selection against this policy."""
        selected = self.selected_for(url, proxies)
        expected = self.expected_proxy()
        if expected is not None:
            actual = (selected or "").rstrip("/") or None
            if actual != expected:
                raise IdentityCommitmentError(
                    f"Channel proxy selection {selected!r} for {url!r} does "
                    f"not match the bound proxy {self.proxy_url!r}."
                )
        if not self.allow_environment and environment.env_proxies:
            raise IdentityCommitmentError(
                "Channel policy forbids environment-derived proxies, but the "
                f"environment supplied {dict(environment.env_proxies)!r}."
            )
        return selected

    def apply(self, url: str, proxies: Mapping[str, str] | None) -> dict[str, str]:
        """Pin the policy proxy into the adapter proxy mapping."""
        result = dict(proxies or {})
        if self.proxy_url is not None:
            scheme = (urlparse(url).scheme or "http").lower()
            result[scheme] = self.proxy_url
            result.setdefault("all", self.proxy_url)
        return result


@dataclass(frozen=True)
class EnvironmentState:
    """Immutable snapshot of the environment relevant to a commitment."""

    trust_env: bool
    env_proxies: Mapping[str, str]
    ca_bundle: str | None
    proxy_env_keys: tuple[str, ...]

    @classmethod
    def capture(cls, url: str, *, trust_env: bool) -> EnvironmentState:
        """Capture proxy and CA-bundle environment state for url."""
        env_proxies = dict(get_environ_proxies(url) if trust_env else {})
        ca_bundle = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get(
            "CURL_CA_BUNDLE"
        )
        proxy_env_keys = tuple(
            name for name in _PROXY_ENV_VARIABLES if os.environ.get(name)
        )
        return cls(
            trust_env=trust_env,
            env_proxies=env_proxies,
            ca_bundle=ca_bundle,
            proxy_env_keys=proxy_env_keys,
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly diagnostic representation."""
        return {
            "trust_env": self.trust_env,
            "env_proxies": dict(self.env_proxies),
            "ca_bundle": self.ca_bundle,
            "proxy_env_keys": list(self.proxy_env_keys),
        }


def url_origin_parts(url: str) -> tuple[str, str, int | None]:
    """Return (scheme, lowercased host, port) for a URL."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    try:
        host = (parsed.hostname or "").lower()
    except ValueError:
        host = ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    return scheme, host, port


def source_matches(pattern: str, url: str) -> bool:
    """Match a bound source pattern against a request URL.

    Patterns may be https://partner.example.com, partner.example.com:8443,
    a bare host, or a wildcard such as *.example.com.  Scheme and port are
    enforced when present.
    """
    pattern = pattern.strip().lower()
    scheme, host, port = url_origin_parts(url)
    if not host:
        return False

    pattern_scheme: str | None = None
    pattern_port: int | None = None
    target = pattern
    if "://" in pattern:
        pattern_scheme, target = pattern.split("://", 1)
        pattern_scheme = pattern_scheme.strip().lower()
        if pattern_scheme and pattern_scheme != scheme:
            return False

    target = target.split("/", 1)[0]
    if target.count(":") == 1:
        host_part, port_part = target.rsplit(":", 1)
        if port_part.isdigit():
            pattern_port = int(port_part)
            target = host_part

    if pattern_port is not None and port != pattern_port:
        return False

    target = target.strip(".").lower()
    if not target:
        return False
    if target.startswith("*."):
        suffix = target[1:]
        return host == target[2:] or host.endswith(suffix)
    return host == target or host.endswith("." + target)


@dataclass(frozen=True)
class Channel:
    """One outbound channel with its target sources and identity policy.

    Use Channel.public for the anonymous public query channel and
    Channel.partner for a service-identity partner channel.
    """

    name: str
    kind: str = PUBLIC_CHANNEL
    sources: tuple[str, ...] = ()
    identity: ServiceIdentity | None = None
    proxy: ProxyPolicy | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ChannelConfigError("A channel name must be a non-empty string.")
        if self.kind not in (PUBLIC_CHANNEL, PARTNER_CHANNEL):
            raise ChannelConfigError(
                f"Unknown channel kind {self.kind!r} for channel {self.name!r}."
            )
        sources = tuple(
            source.strip() for source in self.sources if source and source.strip()
        )
        object.__setattr__(self, "sources", sources)
        if not sources:
            raise ChannelConfigError(
                f"Channel {self.name!r} must bind at least one target source."
            )
        if self.kind == PUBLIC_CHANNEL and self.identity is not None:
            raise ChannelConfigError(
                f"Public channel {self.name!r} is anonymous and cannot carry a "
                "service identity."
            )
        if self.kind == PARTNER_CHANNEL:
            if self.identity is None:
                raise ChannelConfigError(
                    f"Partner channel {self.name!r} requires a ServiceIdentity."
                )
            if self.identity.cert is None and self.identity.auth is None:
                raise ChannelConfigError(
                    f"Partner channel {self.name!r} identity "
                    f"{self.identity.name!r} must provide certificate material "
                    "or authentication."
                )

    @property
    def is_public(self) -> bool:
        """Whether this is the anonymous public channel."""
        return self.kind == PUBLIC_CHANNEL

    @property
    def is_partner(self) -> bool:
        """Whether this is a service-identity partner channel."""
        return self.kind == PARTNER_CHANNEL

    def confirms(self, url: str | None) -> bool:
        """Return whether url is inside this channel's bound sources."""
        if not url:
            return False
        return any(source_matches(source, url) for source in self.sources)

    @classmethod
    def public(
        cls,
        name: str = "public",
        sources: Sequence[str] = (),
        *,
        proxy: ProxyPolicy | None = None,
    ) -> Channel:
        """Build an anonymous public channel."""
        return cls(
            name=name,
            kind=PUBLIC_CHANNEL,
            sources=tuple(sources),
            identity=None,
            proxy=proxy,
        )

    @classmethod
    def partner(
        cls,
        name: str,
        sources: Sequence[str],
        identity: ServiceIdentity,
        *,
        proxy: ProxyPolicy | None = None,
    ) -> Channel:
        """Build a partner channel backed by a bound service identity."""
        return cls(
            name=name,
            kind=PARTNER_CHANNEL,
            sources=tuple(sources),
            identity=identity,
            proxy=proxy,
        )


@dataclass(frozen=True)
class ChannelConfig:
    """An immutable generation snapshot of all configured channels."""

    generation: int
    channels: tuple[Channel, ...] = ()

    def channel(self, name: str) -> Channel:
        """Return the channel named name or raise configuration error."""
        for channel in self.channels:
            if channel.name == name:
                return channel
        known = ", ".join(channel.name for channel in self.channels) or "<none>"
        raise ChannelConfigError(
            f"Unknown outbound channel {name!r}; configured channels: {known}."
        )

    def names(self) -> tuple[str, ...]:
        """Return the configured channel names."""
        return tuple(channel.name for channel in self.channels)

    def __iter__(self) -> Any:
        return iter(self.channels)

    def __len__(self) -> int:
        return len(self.channels)


class ChannelRegistry:
    """Thread-safe, hot-replaceable registry of versioned channel configs.

    Replacing the configuration installs a new ChannelConfig with an
    incremented generation.  Existing commitments keep referencing the
    immutable snapshot they were created from, so in-flight rounds and their
    retries are unaffected by later replacements.
    """

    def __init__(
        self,
        channels: Sequence[Channel] | ChannelConfig | None = None,
        *,
        generation: int = 1,
    ) -> None:
        self._lock = threading.RLock()
        if isinstance(channels, ChannelConfig):
            self._config = channels
        elif channels is None:
            self._config = ChannelConfig(generation, ())
        else:
            self._config = ChannelConfig(generation, tuple(channels))

    @property
    def generation(self) -> int:
        """Generation of the active configuration."""
        with self._lock:
            return self._config.generation

    @property
    def config(self) -> ChannelConfig:
        """Return the active immutable configuration snapshot."""
        with self._lock:
            return self._config

    def snapshot(self) -> ChannelConfig:
        """Return the active configuration snapshot for pinning."""
        return self.config

    def channel(self, name: str) -> Channel:
        """Return a channel from the active configuration."""
        return self.config.channel(name)

    def replace(self, channels: Sequence[Channel] | ChannelConfig) -> ChannelConfig:
        """Atomically hot-replace the configuration.

        A sequence of channels is published as the next generation.  A
        ChannelConfig is installed as-is (allowing explicit generations).
        """
        with self._lock:
            if isinstance(channels, ChannelConfig):
                new_config = channels
            else:
                new_config = ChannelConfig(self._config.generation + 1, tuple(channels))
            self._config = new_config
            return new_config

    def add(self, channel: Channel) -> ChannelConfig:
        """Add or replace one channel and publish a new generation."""
        with self._lock:
            updated = tuple(
                existing
                for existing in self._config.channels
                if existing.name != channel.name
            ) + (channel,)
            return self.replace(updated)


def _describe_cert(cert: Any) -> str | None:
    """Produce a leak-free diagnostic description of a pinned cert."""
    if cert is None:
        return None
    if isinstance(cert, CertHandle):
        return f"CertHandle({cert.name!r})"
    if isinstance(cert, str):
        return "<certificate-path>"
    if isinstance(cert, tuple):
        return "<certificate-pair>"
    return type(cert).__name__


@dataclass
class IdentityCommitment:
    """The pinned promise for one transmission round on a channel.

    A commitment is established after adapter selection and before the
    adapter is invoked.  It pins the configuration generation, the
    confirmed target, the verified proxy selection, an environment snapshot,
    a copy of the prepared request and the resolved certificate handle.
    """

    channel_name: str
    kind: str
    generation: int
    target_url: str
    channel: Channel
    environment: EnvironmentState
    proxies: dict[str, str]
    proxy_selection: str | None
    cert: Any
    identity_name: str | None
    request_copy: PreparedRequest
    committed_at: float
    adapter: BaseAdapter | None = None
    approved: bool = True

    @classmethod
    def establish(
        cls,
        *,
        registry: ChannelRegistry,
        channel_name: str,
        url: str,
        source_request: PreparedRequest,
        send_kwargs: Mapping[str, Any],
        adapter: BaseAdapter | None = None,
        trust_env: bool = True,
        clock: Callable[[], float] = time.time,
    ) -> IdentityCommitment:
        """Create a commitment for the selected channel and target.

        Target confirmation happens before the channel identity material is
        read, so an unconfirmed target never causes credential borrowing.
        """
        config = registry.snapshot()
        channel = config.channel(channel_name)

        if not channel.confirms(url):
            raise ChannelTargetError(
                f"Channel {channel.name!r} does not confirm target {url!r}; "
                "bound sources: "
                f"{', '.join(channel.sources)}. No identity material was "
                "borrowed."
            )

        environment = EnvironmentState.capture(url, trust_env=trust_env)
        proxies = dict(send_kwargs.get("proxies") or {})
        if channel.proxy is not None:
            proxy_selection = channel.proxy.verify(url, proxies, environment)
        else:
            proxy_selection = select_proxy(url, proxies)

        identity = channel.identity
        cert = identity.cert if identity is not None else None

        # The copy represents the request shape that subsequent retries and
        # redirect hops transmit; the live request carries the commitment.
        request_copy = source_request.copy()

        return cls(
            channel_name=channel.name,
            kind=channel.kind,
            generation=config.generation,
            target_url=url,
            channel=channel,
            environment=environment,
            proxies=proxies,
            proxy_selection=proxy_selection,
            cert=cert,
            identity_name=identity.name if identity is not None else None,
            request_copy=request_copy,
            committed_at=clock(),
            adapter=adapter,
        )

    def confirms(self, url: str | None) -> bool:
        """Whether the pinned channel still confirms url."""
        return self.channel.confirms(url)

    def verify_hop(
        self,
        url: str,
        send_kwargs: Mapping[str, Any],
        trust_env: bool,
    ) -> None:
        """Re-verify a retry/redirect copy against the pinned commitment."""
        if not self.channel.confirms(url):
            raise ChannelTargetError(
                f"Pinned channel {self.channel_name!r} (configuration "
                f"generation {self.generation}) cannot transmit to {url!r}: "
                "the target is outside the channel's bound sources."
            )
        if self.channel.proxy is not None:
            proxies = dict(send_kwargs.get("proxies") or {})
            self.channel.proxy.verify(url, proxies, self.environment)

    def apply(self, send_kwargs: dict[str, Any]) -> None:
        """Pin the committed permission onto the adapter call arguments."""
        # Anonymous channels are forced to cert=None even when the session
        # default or an earlier configuration carried restricted material.
        send_kwargs["cert"] = self.cert
        if self.channel.proxy is not None and self.channel.proxy.proxy_url is not None:
            send_kwargs["proxies"] = self.channel.proxy.apply(
                self.target_url, send_kwargs.get("proxies")
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a diagnostic, credential-safe representation."""
        return {
            "channel": self.channel_name,
            "kind": self.kind,
            "generation": self.generation,
            "target_url": self.target_url,
            "proxy_selection": self.proxy_selection,
            "cert": _describe_cert(self.cert),
            "identity": self.identity_name,
            "committed_at": self.committed_at,
            "environment": self.environment.to_dict(),
            "approved": self.approved,
        }


class ChannelGateway:
    """Facade for a two-channel procurement-style outbound system.

    The gateway wraps a Session and a ChannelRegistry.  Each round is
    prepared once; retries reuse copies of the prepared request so the
    commitment created on the first attempt (its generation and certificate
    handle) is bound to every attempt, even when the registry is hot-replaced
    mid-round.
    """

    def __init__(
        self,
        session: Session | None = None,
        registry: ChannelRegistry | None = None,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if session is None:
            from .sessions import Session as SessionClass

            session = SessionClass()
        self.session = session
        self.registry = registry if registry is not None else ChannelRegistry()
        self.session.channel_registry = self.registry  # type: ignore[attr-defined]
        self.session.channel_clock = clock  # type: ignore[attr-defined]

    def replace_config(
        self, channels: Sequence[Channel] | ChannelConfig
    ) -> ChannelConfig:
        """Hot-replace the channel configuration."""
        return self.registry.replace(channels)

    def request(
        self,
        channel_name: str,
        method: str,
        url: str,
        *,
        retries: int = 0,
        retry_on: tuple[type[BaseException], ...] = (
            RequestsConnectionError,
            RequestsTimeout,
        ),
        send_kwargs: Mapping[str, Any] | None = None,
        **prepare_kwargs: Any,
    ) -> Response:
        """Prepare and send a request through the named channel.

        :param retries: Number of additional attempts after a retryable
            failure.  Every attempt carries the same pinned commitment.
        :param retry_on: Exception types that trigger another attempt.
        :param send_kwargs: Keyword arguments forwarded to Session.send
            (timeout, stream, ...).
        :param prepare_kwargs: Keyword arguments forwarded to Request
            (params, json, headers, ...).
        """
        from .models import Request

        prepared = self.session.prepare_request(
            Request(method=method.upper(), url=url, **prepare_kwargs)
        )
        prepared._channel_name = channel_name  # type: ignore[attr-defined]
        call_kwargs = dict(send_kwargs or {})

        for attempt in range(retries + 1):
            attempt_request = prepared if attempt == 0 else prepared.copy()
            try:
                return self.session.send(attempt_request, **call_kwargs)
            except retry_on:
                if attempt == retries:
                    raise
        raise RuntimeError("ChannelGateway retry loop exited without a response")

    def get(self, channel_name: str, url: str, **kwargs: Any) -> Response:
        """Send a GET request through the named channel."""
        return self.request(channel_name, "GET", url, **kwargs)


__all__ = (
    "PUBLIC_CHANNEL",
    "PARTNER_CHANNEL",
    "CertHandle",
    "ServiceIdentity",
    "ProxyPolicy",
    "EnvironmentState",
    "Channel",
    "ChannelConfig",
    "ChannelRegistry",
    "IdentityCommitment",
    "ChannelGateway",
    "source_matches",
    "url_origin_parts",
)
