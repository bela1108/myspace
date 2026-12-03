"""
Attribution contracts for simulated connection tests.

The on-call dashboard routes connection alerts to the team responsible for the
phase the connection was in when it failed. This module turns an exception and
its :class:`ConnectionPhase` into a stable, privacy-conscious
:class:`ConnectionAttribution` contract that:

* keeps the lower-level exception category and the retry decision derived from
  :class:`~urllib3.util.retry.Retry`,
* never exposes host names, IP addresses or ports in its rendered messages, and
* distinguishes an explicit cancellation from a peer closing the connection
  early.
"""

from __future__ import annotations

import asyncio
import errno
import http.client
import re
import socket
import ssl
import typing
from dataclasses import dataclass
from enum import Enum

from .exceptions import (
    ConnectTimeoutError,
    NameResolutionError,
    NewConnectionError,
    ProtocolError,
    ProxyError,
    ReadTimeoutError,
)
from .util.retry import Retry

if typing.TYPE_CHECKING:
    from collections.abc import Iterator


class ConnectionPhase(str, Enum):
    """Phases of a simulated connection attempt."""

    #: Preparing the request for, or establishing the tunnel through, a proxy.
    PROXY_PREPARATION = "proxy_preparation"
    #: Opening the TCP/TLS connection to the target host.
    TARGET_CONNECT = "target_connect"
    #: Sending the request and reading the response from the target host.
    RESPONSE_READ = "response_read"


class OwnerGroup(str, Enum):
    """Teams that own connection alerts routed from the dashboard."""

    PROXY_TEAM = "proxy_team"
    TARGET_CONNECT_TEAM = "target_connect_team"
    RESPONSE_READ_TEAM = "response_read_team"


_PHASE_OWNERS: typing.Final[dict[ConnectionPhase, OwnerGroup]] = {
    ConnectionPhase.PROXY_PREPARATION: OwnerGroup.PROXY_TEAM,
    ConnectionPhase.TARGET_CONNECT: OwnerGroup.TARGET_CONNECT_TEAM,
    ConnectionPhase.RESPONSE_READ: OwnerGroup.RESPONSE_READ_TEAM,
}


class ErrorCategory(str, Enum):
    """Stable category of the lower-level exception."""

    CANCELLED = "cancelled"
    EARLY_CLOSE = "early_close"
    CONNECTION_REFUSED = "connection_refused"
    CONNECTION_RESET = "connection_reset"
    HOST_UNREACHABLE = "host_unreachable"
    NAME_RESOLUTION = "name_resolution"
    TLS = "tls"
    TIMEOUT = "timeout"
    PROTOCOL = "protocol"
    OTHER = "other"


class RetryBucket(str, Enum):
    """Retry counter an exception would consume, mirroring ``Retry``."""

    CONNECT = "connect"
    READ = "read"
    OTHER = "other"
    NONE = "none"


class CloseKind(str, Enum):
    """How a connection ended before a complete response was available."""

    #: The local caller cancelled the operation.
    CANCELLED = "cancelled"
    #: The peer closed or reset the connection without a complete response.
    EARLY_CLOSE = "early_close"
    #: The exception is neither a cancellation nor an early close.
    NOT_APPLICABLE = "not_applicable"


_REDACTED = "[redacted]"

# IPv6 (with optional zone id and port), IPv4 with optional port and bare
# ``host:port`` pairs. Matched before the generic domain rule so ports are
# redacted together with the address they belong to.
_ADDRESS_PATTERNS: typing.Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"\[[0-9a-fA-F:.]+(?:%[^\]\s]+)?\](?::\d+)?"),
    re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"),
    re.compile(r"\b[a-zA-Z0-9_.~-]+\.(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]+)(?::\d+)?\b"),
    re.compile(r"\b[a-zA-Z0-9_.-]+:\d{2,5}\b"),
)


def redact_addresses(text: str) -> str:
    """Replace host names, IP addresses and ports with a fixed placeholder."""
    redacted = text
    for pattern in _ADDRESS_PATTERNS:
        redacted = pattern.sub(_REDACTED, redacted)
    return redacted


def _iter_exception_chain(
    error: BaseException, seen: set[int] | None = None
) -> Iterator[BaseException]:
    if seen is None:
        seen = set()
    if id(error) in seen:
        return
    seen.add(id(error))
    current: BaseException | None = (
        error.original_error  # type: ignore[attr-defined]
        if isinstance(error, ProxyError)
        else error.__cause__ or error.__context__
    )
    if current is not None:
        yield from _iter_exception_chain(current, seen)
    # ``ProtocolError`` keeps its lower-level error in ``args`` instead of
    # the exception cause chain.
    for arg in error.args:
        if isinstance(arg, BaseException):
            yield from _iter_exception_chain(arg, seen)
    yield error


def _is_cancelled(error: BaseException) -> bool:
    return any(
        isinstance(item, (asyncio.CancelledError, KeyboardInterrupt))
        for item in _iter_exception_chain(error)
    )


def _classify_error(error: BaseException) -> ErrorCategory:
    if _is_cancelled(error):
        return ErrorCategory.CANCELLED

    # ``ProxyError`` only describes where the failure happened; the wrapped
    # error keeps the lower-level category that callers rely on.
    candidates: list[BaseException] = []
    for item in _iter_exception_chain(error):
        if isinstance(item, ProxyError):
            continue
        candidates.append(item)

    for item in candidates:
        if isinstance(item, (socket.gaierror, socket.herror, NameResolutionError)):
            return ErrorCategory.NAME_RESOLUTION
        if isinstance(item, http.client.RemoteDisconnected):
            return ErrorCategory.EARLY_CLOSE
        # ``NewConnectionError`` subclasses ``ConnectTimeoutError`` but wraps
        # refused/failed connections, so it must be checked before timeouts.
        if isinstance(item, NewConnectionError):
            return ErrorCategory.CONNECTION_REFUSED
        if isinstance(item, ConnectionRefusedError):
            return ErrorCategory.CONNECTION_REFUSED
        if isinstance(item, ConnectionResetError):
            return ErrorCategory.CONNECTION_RESET
        if isinstance(item, (ReadTimeoutError, ConnectTimeoutError, TimeoutError)):
            return ErrorCategory.TIMEOUT
        if isinstance(item, ssl.SSLError):
            return ErrorCategory.TLS
        if isinstance(item, OSError):
            if item.errno == errno.ECONNREFUSED:
                return ErrorCategory.CONNECTION_REFUSED
            if item.errno == errno.ECONNRESET:
                return ErrorCategory.CONNECTION_RESET
            if item.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
                return ErrorCategory.HOST_UNREACHABLE
        if isinstance(item, (ProtocolError, http.client.HTTPException)):
            return ErrorCategory.PROTOCOL

    return ErrorCategory.OTHER


_CATEGORY_CLOSE_KIND: typing.Final[dict[ErrorCategory, CloseKind]] = {
    ErrorCategory.CANCELLED: CloseKind.CANCELLED,
    ErrorCategory.EARLY_CLOSE: CloseKind.EARLY_CLOSE,
}


def _close_kind(category: ErrorCategory) -> CloseKind:
    return _CATEGORY_CLOSE_KIND.get(category, CloseKind.NOT_APPLICABLE)


def _retry_bucket(error: BaseException) -> RetryBucket:
    if _is_cancelled(error):
        return RetryBucket.NONE
    # Mirror ``Retry._is_connection_error``/``_is_read_error``: the bucket is
    # driven by the urllib3 exception type, independently of the dashboard
    # category. A raw ``ConnectionRefusedError`` is an "other" error until the
    # pool wraps it; a urllib3 ``NewConnectionError`` is a connect error.
    retry = Retry.DEFAULT
    for item in _iter_exception_chain(error):
        if retry._is_connection_error(typing.cast(Exception, item)):
            return RetryBucket.CONNECT
        if retry._is_read_error(typing.cast(Exception, item)):
            return RetryBucket.READ
    return RetryBucket.OTHER


def _would_retry(error: BaseException, method: str, retry: Retry) -> bool:
    if _is_cancelled(error):
        return False
    try:
        retry.increment(method=method, error=typing.cast(Exception, error))
    except Exception:
        return False
    return True


@dataclass(frozen=True, slots=True)
class ConnectionAttribution:
    """Privacy-conscious routing contract for one simulated connection alert.

    The :attr:`phase` and :attr:`owner` describe where the failure happened,
    while :attr:`category` and the retry attributes describe the lower-level
    exception. :attr:`safe_message` is the only rendered message and is safe
    for dashboards because it contains no addresses.
    """

    phase: ConnectionPhase
    owner: OwnerGroup
    category: ErrorCategory
    close_kind: CloseKind
    retry_bucket: RetryBucket
    retryable: bool
    safe_message: str


def attribute_connection_failure(
    error: BaseException,
    phase: ConnectionPhase,
    method: str = "GET",
    retry: Retry | None = None,
) -> ConnectionAttribution:
    """Build a :class:`ConnectionAttribution` for a simulated failure.

    :param error: The exception raised by the simulated connection. May be a
        :class:`~asyncio.CancelledError`, which is never retried.
    :param phase: The phase the simulated connection was in.
    :param method: HTTP method used for the retry decision. Read errors are
        only retried for retryable methods, mirroring :class:`Retry`.
    :param retry: Retry configuration. Defaults to :attr:`Retry.DEFAULT`.
    """
    retry_config = retry if retry is not None else Retry.DEFAULT
    category = _classify_error(error)
    safe_message = redact_addresses(f"{type(error).__name__}: {error}")
    return ConnectionAttribution(
        phase=phase,
        owner=_PHASE_OWNERS[phase],
        category=category,
        close_kind=_close_kind(category),
        retry_bucket=_retry_bucket(error),
        retryable=_would_retry(error, method, retry_config),
        safe_message=safe_message,
    )
