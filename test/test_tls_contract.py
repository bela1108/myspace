from __future__ import annotations

import hashlib
import ssl
import types
from typing import Any
from unittest import mock

import pytest

from urllib3.connection import (
    HTTPSConnection,
    _ssl_wrap_socket_and_match_hostname,
    _WrappedAndVerifiedSocket,
)
from urllib3.connectionpool import HTTPSConnectionPool
from urllib3.exceptions import TLSVerificationError
from urllib3.poolmanager import PoolManager
from urllib3.util.tls_contract import (
    TLSDestination,
    TLSHandshakeBinding,
    TLSVerificationContract,
    VerificationRole,
    chain_obligation,
    registered_certificate_obligation,
)

REGISTERED_CERT_DER = b"business-registered-leaf-certificate"
REGISTERED_FINGERPRINT = hashlib.sha256(REGISTERED_CERT_DER).hexdigest()
EXAMPLE_CERT_DICT = {"subjectAltName": (("DNS", "example.com"),)}


class StubPeerSocket:
    def __init__(
        self,
        der: bytes | None = REGISTERED_CERT_DER,
        cert: dict[str, object] | None = None,
    ) -> None:
        self._der = der
        self._cert = EXAMPLE_CERT_DICT if cert is None else cert
        self.closed = False

    def getpeercert(self, binary_form: bool = False) -> object:
        if binary_form:
            return self._der
        return self._cert

    def version(self) -> str:
        return "TLSv1.3"

    def close(self) -> None:
        self.closed = True


class StubSSLContext:
    def __init__(self, verify_mode: int = ssl.CERT_REQUIRED) -> None:
        self.verify_mode = verify_mode
        self.check_hostname = False
        self.alpn_protocols: list[str] | None = None
        self.wrap_calls: list[dict[str, object]] = []
        self.wrapped_sockets: list[StubPeerSocket] = []

    def set_alpn_protocols(self, protocols: list[str]) -> None:
        self.alpn_protocols = list(protocols)

    def load_default_certs(self) -> None:
        return None

    def load_verify_locations(self, *args: object, **kwargs: object) -> None:
        return None

    def wrap_socket(
        self, sock: object, server_hostname: str | None = None
    ) -> StubPeerSocket:
        peer_socket = StubPeerSocket()
        self.wrap_calls.append({"sock": sock, "server_hostname": server_hostname})
        self.wrapped_sockets.append(peer_socket)
        return peer_socket


def server_destination() -> TLSDestination:
    return TLSDestination("example.com", 443, "https", VerificationRole.SERVER.value)


def registered_contract() -> TLSVerificationContract:
    contract = TLSVerificationContract()
    contract.register(
        server_destination(),
        [
            chain_obligation("ordinary-chain", scope="business-scope"),
            registered_certificate_obligation(
                REGISTERED_CERT_DER,
                obligation_id="business-certificate",
                scope="business-scope",
            ),
        ],
    )
    return contract


def call_wrap(
    contract: TLSVerificationContract,
    context: Any,
    *,
    destination: TLSDestination | None = None,
    **overrides: Any,
) -> _WrappedAndVerifiedSocket:
    endpoint = destination or server_destination()
    role = endpoint.role or VerificationRole.SERVER.value
    binding = TLSHandshakeBinding(contract, role, endpoint)
    kwargs: dict[str, Any] = {
        "sock": object(),
        "cert_reqs": ssl.CERT_REQUIRED,
        "ssl_version": None,
        "ssl_minimum_version": None,
        "ssl_maximum_version": None,
        "cert_file": None,
        "key_file": None,
        "key_password": None,
        "ca_certs": None,
        "ca_cert_dir": None,
        "ca_cert_data": None,
        "assert_hostname": False,
        "assert_fingerprint": None,
        "server_hostname": "example.com",
        "ssl_context": context,
        "tls_binding": binding,
    }
    kwargs.update(overrides)
    return _ssl_wrap_socket_and_match_hostname(**kwargs)


def test_stub_custom_context_receives_each_registered_obligation() -> None:
    seen: list[object] = []
    contract = registered_contract()
    contract.add_observer(lambda observation: seen.append(observation))
    context = StubSSLContext()

    result = call_wrap(contract, context)

    assert result.verification is not None
    assert result.verification.verified
    assert [
        (item.obligation_id, item.status) for item in result.verification.results
    ] == [
        ("ordinary-chain", "verified"),
        ("business-certificate", "verified"),
    ]

    context_events = [
        event for event in contract.events if event.phase == "ssl_context"
    ]
    assert len(context_events) == 1
    event = context_events[0]
    assert event.context is context
    assert [item.id for item in event.obligations] == [
        "ordinary-chain",
        "business-certificate",
    ]
    assert getattr(context, "_urllib3_tls_obligations") == event.obligations
    assert contract.context_obligations(context) == event.obligations
    assert any(getattr(item, "phase", None) == "ssl_context" for item in seen)

    assert context.wrap_calls == [{"sock": mock.ANY, "server_hostname": "example.com"}]
    expected_socket = context.wrapped_sockets[0]
    assert result.socket is expected_socket
    assert result.context is context


def test_normal_ssl_context_wrap_entry_receives_same_obligations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    contract = registered_contract()
    spy = mock.Mock(return_value=StubPeerSocket())

    def recorded_wrap(
        self: ssl.SSLContext, sock: object, server_hostname: str | None = None
    ) -> StubPeerSocket:
        spy(self, sock, server_hostname=server_hostname)
        return StubPeerSocket()

    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", recorded_wrap)

    result = call_wrap(contract, None)

    assert result.context is not None
    spy.assert_called_once()
    assert spy.call_args.args[0] is result.context
    assert spy.call_args.kwargs["server_hostname"] == "example.com"
    assert [
        item.id for item in getattr(result.context, "_urllib3_tls_obligations")
    ] == [
        "ordinary-chain",
        "business-certificate",
    ]
    context_event = next(
        event for event in contract.events if event.phase == "ssl_context"
    )
    assert context_event.context is result.context
    assert context_event.obligations is not None
    handshake_event = next(
        event for event in contract.events if event.phase == "handshake"
    )
    assert handshake_event.conclusion is result.verification
    assert handshake_event.conclusion is not None
    assert handshake_event.conclusion.verified


def test_registry_matches_role_scope_and_default_ports() -> None:
    contract = TLSVerificationContract()
    contract.register_chain("https://proxy.example:8443", role="proxy", scope="edge")
    contract.register_registered_certificate(
        "https://api.example.com", REGISTERED_CERT_DER, role="server", scope="payments"
    )

    proxy = TLSDestination("proxy.example", 8443, "https", "proxy")
    server = TLSDestination("api.example.com", 443, "https", "server")
    assert [item.id for item in contract.obligations_for(proxy)] == ["ordinary-chain"]
    assert [item.id for item in contract.obligations_for(server)] == [
        "registered-certificate"
    ]
    assert (
        contract.obligations_for(
            TLSDestination("proxy.example", 8443, "https", "server")
        )
        == ()
    )
    assert contract.obligations_for("https://api.example.com")[0].id == (
        "registered-certificate"
    )


def test_unsupported_certificate_capability_is_unprovable_and_blocks() -> None:
    contract = TLSVerificationContract()
    contract.register(
        server_destination(),
        [registered_certificate_obligation(REGISTERED_CERT_DER)],
    )
    context = StubSSLContext()
    context.wrap_socket = lambda sock, server_hostname=None: StubPeerSocket(der=None, cert={})  # type: ignore[method-assign]

    with pytest.raises(TLSVerificationError) as exc_info:
        call_wrap(contract, context)

    conclusion = exc_info.value.conclusion
    assert conclusion is not None
    assert conclusion.status == "unprovable"
    assert conclusion.results[0].status == "unprovable"
    handshake = next(event for event in contract.events if event.phase == "handshake")
    assert handshake.conclusion is conclusion


def test_failed_business_certificate_blocks_before_request() -> None:
    contract = TLSVerificationContract()
    contract.register(
        server_destination(),
        [
            chain_obligation(),
            registered_certificate_obligation(b"different-registered-certificate"),
        ],
    )

    class BlockingConnection:
        def __init__(
            self, host: str, port: int | None = None, **kwargs: object
        ) -> None:
            self.host = host
            self.port = port
            self.tls_contract = kwargs.get("tls_contract")
            self.sock: object | None = None
            self.proxy = None
            self.has_connected_to_proxy = False
            self.request_started = False

        @property
        def is_closed(self) -> bool:
            return self.sock is None

        def connect(self) -> None:
            conclusion = contract.evaluate_missing_tls(
                TLSHandshakeBinding(contract, "server", server_destination()),
                detail="simulated failed contract handshake",
            )
            contract.require(conclusion)

        def request(self, *args: object, **kwargs: object) -> None:
            self.request_started = True
            raise AssertionError("application request must not be sent")

        def close(self) -> None:
            self.sock = None

    pool = HTTPSConnectionPool(
        "example.com", maxsize=1, retries=False, tls_contract=contract
    )
    pool.ConnectionCls = BlockingConnection  # type: ignore[assignment]

    with pytest.raises(TLSVerificationError):
        pool.urlopen("GET", "https://example.com/", retries=False)


def test_reused_connection_carries_and_checks_commitment() -> None:
    contract = registered_contract()
    context = StubSSLContext()
    result = call_wrap(contract, context)
    assert result.verification is not None
    commitment = contract.build_commitment({"server": result.verification})
    conn = HTTPSConnection("example.com", 443, tls_contract=contract)
    conn.sock = types.SimpleNamespace()
    conn.is_verified = True
    conn._tls_commitment = commitment

    returned = conn.validate_reused_tls_contract()
    assert returned is not None
    assert returned is conn._tls_commitment
    assert returned.conclusion_for("server") is result.verification
    reuse_events = [
        event for event in contract.events if event.phase == "connection_reuse"
    ]
    assert len(reuse_events) == 1
    assert reuse_events[0].conclusion is result.verification

    pool = HTTPSConnectionPool("example.com", tls_contract=contract)
    pool._validate_conn(conn)
    assert (
        len([event for event in contract.events if event.phase == "connection_reuse"])
        == 2
    )


def test_proxy_and_server_have_separate_commitment_conclusions() -> None:
    contract = TLSVerificationContract()
    proxy_endpoint = TLSDestination("proxy.example", 8443, "https", "proxy")
    server_endpoint = server_destination()
    contract.register(proxy_endpoint, [chain_obligation("proxy-chain")])
    contract.register(server_endpoint, [chain_obligation("server-chain")])

    proxy_context = StubSSLContext()
    proxy_result = call_wrap(contract, proxy_context, destination=proxy_endpoint)
    server_context = StubSSLContext()
    server_result = call_wrap(contract, server_context, destination=server_endpoint)
    contract.require(proxy_result.verification)
    contract.require(server_result.verification)
    assert proxy_result.verification is not None
    assert server_result.verification is not None
    commitment = contract.build_commitment(
        {
            "proxy": proxy_result.verification,
            "server": server_result.verification,
        }
    )

    proxy_conclusion = commitment.conclusion_for("proxy")
    server_conclusion = commitment.conclusion_for("origin")
    assert proxy_conclusion is not None
    assert server_conclusion is not None
    assert proxy_conclusion.results[0].obligation_id == "proxy-chain"
    assert server_conclusion.results[0].obligation_id == "server-chain"
    assert proxy_conclusion.verified
    assert server_conclusion.verified

    reused = contract.validate_reused_connection(
        types.SimpleNamespace(
            _tls_commitment=commitment, sock=object(), host="proxy.example"
        )
    )
    assert reused is commitment
    assert [
        event.role for event in contract.events if event.phase == "connection_reuse"
    ] == ["proxy", "server"]


def test_registered_fingerprint_obligation_and_manager_alias() -> None:
    contract = TLSVerificationContract()
    contract.register(
        server_destination(),
        [registered_certificate_obligation(fingerprints=REGISTERED_FINGERPRINT)],
    )
    result = call_wrap(contract, StubSSLContext())
    assert result.verification is not None
    assert result.verification.verified
    assert result.verification.results[0].fingerprint == REGISTERED_FINGERPRINT

    manager = PoolManager(verification_contract=contract)
    pool = manager.connection_from_url("https://example.com/")
    assert isinstance(pool, HTTPSConnectionPool)
    assert pool.tls_contract is contract
    assert manager.connection_pool_kw["tls_contract"] is contract
    manager.clear()
