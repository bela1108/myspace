"""Deterministic fixtures for the diagnostic projection task.

The fixture drives real urllib3 pools through the real retry/wrap machinery
but injects the connection failures at two distinct places, so no network
access or dummy server is required:

1. proxy_first_hop: the TCP connection to the proxy never establishes
   (connection refused while has_connected_to_proxy is False).  urllib3
   wraps the leaf in ProxyError -> NewConnectionError and the projection
   classifies the endpoint as the proxy hop.
2. origin_second_hop: the proxy TCP connection and the CONNECT tunnel are
   considered established and the failure is injected in the origin TLS
   handshake (ssl.SSLError).  The chain is MaxRetryError -> urllib3 SSLError
   -> ssl.SSLError and the projection classifies the terminal hop as origin.

The proxy URL carries obviously fake demo credentials.  Every projection
repr must stay free of those credential strings.
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from typing import Any

import urllib3
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.diagnostics import (
    DiagnosticProjection,
    RedactionPolicy,
    project_exception,
    summarize_projections,
)
from urllib3.exceptions import MaxRetryError, NewConnectionError
from urllib3.util.retry import Retry
from urllib3.util.url import parse_url

DEMO_PROXY_USERNAME = "demo-user"
DEMO_PROXY_PASSWORD = "demo-pass-087"
DEMO_PROXY_HOST = "127.0.0.1"
DEMO_PROXY_PORT = 3128
DEMO_PROXY_URL = (
    f"http://{DEMO_PROXY_USERNAME}:{DEMO_PROXY_PASSWORD}"
    f"@{DEMO_PROXY_HOST}:{DEMO_PROXY_PORT}"
)
DEMO_TARGET_HOST = "origin-demo.example"
DEMO_TARGET_HTTP_URL = f"http://{DEMO_TARGET_HOST}/health"
DEMO_TARGET_HTTPS_URL = f"https://{DEMO_TARGET_HOST}/health"

PROXY_URL = parse_url(DEMO_PROXY_URL)


class ProxyFirstHopFailureConnection(HTTPConnection):
    """Failure point 1: establishing the TCP connection to the proxy fails."""

    def _new_conn(self) -> Any:
        refused = ConnectionRefusedError(61, "Connection refused")
        raise NewConnectionError(
            self,
            "Failed to establish a new connection: [Errno 61] Connection refused",
        ) from refused


class OriginSecondHopTLSFailureConnection(HTTPSConnection):
    """Failure point 2: proxy/tunnel are up, origin TLS handshake fails."""

    def connect(self) -> None:
        # Simulate a completed TCP connection to the proxy and a successful
        # HTTP CONNECT tunnel; the injected failure is the origin TLS wrap.
        self._has_connected_to_proxy = True
        self._tunnel_host = DEMO_TARGET_HOST
        self._tunnel_port = 443
        raise ssl.SSLError("[SSL: WRONG_VERSION_NUMBER] wrong version number")


@dataclass(frozen=True)
class FailureCase:
    """One captured failing request plus its diagnostic projection."""

    name: str
    failure_point: str
    exc: MaxRetryError
    projection: DiagnosticProjection
    expected_host_role: str
    expected_disposition: str
    pool: Any


def _capture(
    *,
    name: str,
    failure_point: str,
    pool: Any,
    connection_cls: type,
    url: str,
    expected_host_role: str,
    expected_disposition: str,
    policy: RedactionPolicy | None,
) -> FailureCase:
    pool.ConnectionCls = connection_cls
    try:
        pool.urlopen(
            "GET",
            url,
            retries=pool.retries,
            assert_same_host=False,
        )
    except MaxRetryError as exc:
        projection = project_exception(exc, policy=policy)
        return FailureCase(
            name=name,
            failure_point=failure_point,
            exc=exc,
            projection=projection,
            expected_host_role=expected_host_role,
            expected_disposition=expected_disposition,
            pool=pool,
        )
    raise AssertionError(f"{name}: expected MaxRetryError was not raised")


def build_proxy_first_hop_case(
    policy: RedactionPolicy | None = None,
) -> FailureCase:
    """Build the projection for the proxy-side (first) failure point."""
    pool = urllib3.HTTPConnectionPool(
        host=DEMO_PROXY_HOST,
        port=DEMO_PROXY_PORT,
        retries=Retry(connect=1, total=2, backoff_factor=0),
        _proxy=PROXY_URL,
    )
    return _capture(
        name="proxy_first_hop",
        failure_point="tcp_connect_to_proxy",
        pool=pool,
        connection_cls=ProxyFirstHopFailureConnection,
        url=DEMO_TARGET_HTTP_URL,
        expected_host_role="proxy",
        expected_disposition="proxy_unreachable",
        policy=policy,
    )


def build_origin_second_hop_case(
    policy: RedactionPolicy | None = None,
) -> FailureCase:
    """Build the projection for the origin-side (second) failure point."""
    pool = urllib3.HTTPSConnectionPool(
        host=DEMO_TARGET_HOST,
        port=443,
        retries=Retry(connect=1, other=1, total=2, backoff_factor=0),
        _proxy=PROXY_URL,
    )
    return _capture(
        name="origin_second_hop",
        failure_point="origin_tls_after_proxy_tunnel",
        pool=pool,
        connection_cls=OriginSecondHopTLSFailureConnection,
        url=DEMO_TARGET_HTTPS_URL,
        expected_host_role="origin",
        expected_disposition="origin_tls_failure",
        policy=policy,
    )


def build_two_failure_cases(
    policy: RedactionPolicy | None = None,
) -> tuple[FailureCase, FailureCase]:
    """Return the two fixture cases (proxy failure, origin failure)."""
    return (
        build_proxy_first_hop_case(policy),
        build_origin_second_hop_case(policy),
    )


def two_projections(
    policy: RedactionPolicy | None = None,
) -> tuple[DiagnosticProjection, DiagnosticProjection]:
    """Return just the two projections used for classification statistics."""
    cases = build_two_failure_cases(policy)
    return cases[0].projection, cases[1].projection


def assert_repr_safe(case: FailureCase) -> None:
    """Assert no projection-layer repr exposes the demo credentials."""
    secret_markers = (DEMO_PROXY_PASSWORD, DEMO_PROXY_USERNAME)
    objects: list[Any] = [case.projection, case.projection.policy]
    objects.extend(case.projection.nodes)
    objects.extend(case.projection.attempts)
    objects.extend(case.projection.endpoints)
    for endpoint in case.projection.endpoints:
        if endpoint.credentials is not None:
            objects.append(endpoint.credentials)
    for obj in objects:
        rendered = repr(obj)
        for marker in secret_markers:
            assert marker not in rendered, (
                f"credential marker {marker!r} leaked in repr of "
                f"{type(obj).__name__}: {rendered!r}"
            )


def main() -> int:
    cases = build_two_failure_cases()
    for case in cases:
        print("=" * 72)
        print(f"CASE {case.name} ({case.failure_point})")
        print(case.projection.render())
        print("REPR:", repr(case.projection))
        assert_repr_safe(case)
    report = summarize_projections([case.projection for case in cases])
    print("=" * 72)
    print(report.render())
    print("REPR:", repr(report))
    blob = repr(report) + report.render() + report.to_json()
    assert DEMO_PROXY_PASSWORD not in blob
    assert report.by_host_class == {"proxy": 1, "origin": 1}
    assert report.by_host_disposition["proxy|proxy_unreachable"] == 1
    assert report.by_host_disposition["origin|origin_tls_failure"] == 1
    print("\nFIXTURE SELF-CHECK OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
