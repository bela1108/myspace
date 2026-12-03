from __future__ import annotations

import asyncio
import errno
import http.client
import socket
import ssl

import pytest

from test import DUMMY_POOL
from urllib3.connection import HTTPConnection
from urllib3.connection_attribution import (
    CloseKind,
    ConnectionAttribution,
    ConnectionPhase,
    ErrorCategory,
    OwnerGroup,
    RetryBucket,
    attribute_connection_failure,
    redact_addresses,
)
from urllib3.exceptions import (
    ConnectTimeoutError,
    NameResolutionError,
    NewConnectionError,
    ProtocolError,
    ProxyError,
    ReadTimeoutError,
)
from urllib3.util.retry import Retry

PHASE_OWNERS = [
    (ConnectionPhase.PROXY_PREPARATION, OwnerGroup.PROXY_TEAM),
    (ConnectionPhase.TARGET_CONNECT, OwnerGroup.TARGET_CONNECT_TEAM),
    (ConnectionPhase.RESPONSE_READ, OwnerGroup.RESPONSE_READ_TEAM),
]


class TestPhaseRouting:
    @pytest.mark.parametrize(("phase", "owner"), PHASE_OWNERS)
    def test_phase_routes_to_its_owner(
        self, phase: ConnectionPhase, owner: OwnerGroup
    ) -> None:
        error = ConnectionResetError(errno.ECONNRESET, "reset by 10.0.0.5:8443")
        attribution = attribute_connection_failure(error, phase)
        assert attribution.phase is phase
        assert attribution.owner is owner

    def test_same_low_level_error_changes_owner_with_phase(self) -> None:
        # The same wrapped lower-level error is attributed to a different team
        # depending on the phase the simulated connection was in.
        reset = ConnectionResetError(errno.ECONNRESET, "peer 10.0.0.5:8443 reset")
        error = ProtocolError("Connection aborted.", reset)

        connect_attribution = attribute_connection_failure(
            error, ConnectionPhase.TARGET_CONNECT
        )
        read_attribution = attribute_connection_failure(
            error, ConnectionPhase.RESPONSE_READ
        )

        assert connect_attribution.owner is OwnerGroup.TARGET_CONNECT_TEAM
        assert read_attribution.owner is OwnerGroup.RESPONSE_READ_TEAM
        # The lower-level category and retry decision are phase-independent.
        assert connect_attribution.category is ErrorCategory.CONNECTION_RESET
        assert read_attribution.category is ErrorCategory.CONNECTION_RESET
        assert connect_attribution.retry_bucket is RetryBucket.READ
        assert read_attribution.retry_bucket is RetryBucket.READ
        assert connect_attribution.retryable is read_attribution.retryable

    def test_proxy_failure_is_owned_by_proxy_team_but_keeps_category(self) -> None:
        wrapped = ConnectionRefusedError(errno.ECONNREFUSED, "10.0.0.1:3128")
        error = ProxyError("Cannot connect to proxy.", wrapped)
        attribution = attribute_connection_failure(
            error, ConnectionPhase.PROXY_PREPARATION
        )
        assert attribution.owner is OwnerGroup.PROXY_TEAM
        assert attribution.category is ErrorCategory.CONNECTION_REFUSED
        assert attribution.retry_bucket is RetryBucket.OTHER


class TestErrorCategories:
    @pytest.mark.parametrize(
        ("error", "category"),
        [
            (
                NewConnectionError(
                    HTTPConnection("10.0.0.5", 8443),
                    "Failed to establish a new connection",
                ),
                ErrorCategory.CONNECTION_REFUSED,
            ),
            (
                ConnectTimeoutError(DUMMY_POOL, "timed out connecting"),
                ErrorCategory.TIMEOUT,
            ),
            (
                ReadTimeoutError(DUMMY_POOL, "/path", "read timed out"),
                ErrorCategory.TIMEOUT,
            ),
            (
                NameResolutionError(
                    "secret.internal.example",
                    HTTPConnection("secret.internal.example"),
                    socket.gaierror(),
                ),
                ErrorCategory.NAME_RESOLUTION,
            ),
            (ssl.SSLError("certificate verify failed"), ErrorCategory.TLS),
            (
                http.client.RemoteDisconnected("Remote end closed connection"),
                ErrorCategory.EARLY_CLOSE,
            ),
            (
                ConnectionResetError(errno.ECONNRESET, "connection reset"),
                ErrorCategory.CONNECTION_RESET,
            ),
            (
                OSError(errno.EHOSTUNREACH, "no route to host"),
                ErrorCategory.HOST_UNREACHABLE,
            ),
            (RuntimeError("boom"), ErrorCategory.OTHER),
        ],
    )
    def test_lower_level_category_is_preserved(
        self, error: Exception, category: ErrorCategory
    ) -> None:
        attribution = attribute_connection_failure(error, ConnectionPhase.RESPONSE_READ)
        assert attribution.category is category

    def test_proxy_error_unwraps_to_lower_level_category(self) -> None:
        error = ProxyError("proxy", ssl.SSLError("handshake failure"))
        attribution = attribute_connection_failure(
            error, ConnectionPhase.PROXY_PREPARATION
        )
        assert attribution.category is ErrorCategory.TLS


class TestCancellationAndEarlyClose:
    def test_cancellation_is_distinct_from_early_close(self) -> None:
        cancelled = asyncio.CancelledError()
        attribution = attribute_connection_failure(
            cancelled, ConnectionPhase.RESPONSE_READ
        )
        assert attribution.category is ErrorCategory.CANCELLED
        assert attribution.close_kind is CloseKind.CANCELLED
        assert attribution.retry_bucket is RetryBucket.NONE
        assert attribution.retryable is False

    def test_early_close_is_peer_side_and_not_a_cancellation(self) -> None:
        error = http.client.RemoteDisconnected(
            "Remote end closed connection without response"
        )
        attribution = attribute_connection_failure(error, ConnectionPhase.RESPONSE_READ)
        assert attribution.category is ErrorCategory.EARLY_CLOSE
        assert attribution.close_kind is CloseKind.EARLY_CLOSE
        # A bare HTTPException consumes the "other" retry budget until the
        # connection pool wraps it, exactly like Retry.increment() treats it.
        assert attribution.retry_bucket is RetryBucket.OTHER

    def test_pool_wrapped_early_close_uses_read_bucket(self) -> None:
        error = ProtocolError(
            "Connection aborted.",
            http.client.RemoteDisconnected(
                "Remote end closed connection without response"
            ),
        )
        attribution = attribute_connection_failure(error, ConnectionPhase.RESPONSE_READ)
        assert attribution.category is ErrorCategory.EARLY_CLOSE
        assert attribution.close_kind is CloseKind.EARLY_CLOSE
        assert attribution.retry_bucket is RetryBucket.READ
        assert attribution.retryable is True

    def test_other_errors_are_neither_cancellation_nor_early_close(self) -> None:
        error = ReadTimeoutError(DUMMY_POOL, "/path", "read timed out")
        attribution = attribute_connection_failure(error, ConnectionPhase.RESPONSE_READ)
        assert attribution.close_kind is CloseKind.NOT_APPLICABLE


class TestRetryDecision:
    def test_connect_timeout_uses_connect_bucket_and_retries(self) -> None:
        error = ConnectTimeoutError(DUMMY_POOL, "connect timed out")
        attribution = attribute_connection_failure(
            error, ConnectionPhase.TARGET_CONNECT
        )
        assert attribution.retry_bucket is RetryBucket.CONNECT
        assert attribution.retryable is True

    def test_read_timeout_retries_get_but_not_post(self) -> None:
        error = ReadTimeoutError(DUMMY_POOL, "/path", "read timed out")
        get_attribution = attribute_connection_failure(
            error, ConnectionPhase.RESPONSE_READ, method="GET"
        )
        post_attribution = attribute_connection_failure(
            error, ConnectionPhase.RESPONSE_READ, method="POST"
        )
        assert get_attribution.retry_bucket is RetryBucket.READ
        assert get_attribution.retryable is True
        assert post_attribution.retryable is False

    def test_disabled_retries_are_reported_as_not_retryable(self) -> None:
        error = ConnectTimeoutError(DUMMY_POOL, "connect timed out")
        attribution = attribute_connection_failure(
            error,
            ConnectionPhase.TARGET_CONNECT,
            retry=Retry(False),
        )
        assert attribution.retry_bucket is RetryBucket.CONNECT
        assert attribution.retryable is False

    def test_exhausted_retry_budget_is_not_retryable(self) -> None:
        error = ReadTimeoutError(DUMMY_POOL, "/path", "read timed out")
        attribution = attribute_connection_failure(
            error,
            ConnectionPhase.RESPONSE_READ,
            retry=Retry(total=1, read=0),
        )
        assert attribution.retryable is False


class TestAddressRedaction:
    @pytest.mark.parametrize(
        "message",
        [
            "connect to 10.0.0.5:8443 failed",
            "cannot reach [2001:db8::1]:443",
            "proxy at proxy.internal.example:3128 refused",
            "host secret.internal.example did not answer",
            "plain text without an address",
        ],
    )
    def test_messages_have_no_addresses(self, message: str) -> None:
        redacted = redact_addresses(message)
        assert "10.0.0.5" not in redacted
        assert "2001:db8" not in redacted
        assert "proxy.internal.example" not in redacted
        assert "secret.internal.example" not in redacted
        assert "3128" not in redacted
        assert "8443" not in redacted

    def test_contract_message_redacts_error_addresses(self) -> None:
        error = ConnectionRefusedError(
            errno.ECONNREFUSED,
            "connection to 192.0.2.10:9200 was refused",
        )
        attribution = attribute_connection_failure(
            error, ConnectionPhase.TARGET_CONNECT
        )
        assert "192.0.2.10" not in attribution.safe_message
        assert "9200" not in attribution.safe_message
        assert "[redacted]" in attribution.safe_message
        assert attribution.safe_message.startswith("ConnectionRefusedError:")

    def test_contract_is_frozen(self) -> None:
        attribution = attribute_connection_failure(
            RuntimeError("boom"), ConnectionPhase.TARGET_CONNECT
        )
        with pytest.raises(AttributeError):
            attribution.owner = OwnerGroup.PROXY_TEAM  # type: ignore[misc]
        assert isinstance(attribution, ConnectionAttribution)
