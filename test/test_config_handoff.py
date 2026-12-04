"""Tests for the optional configuration-change handoff of connection pools.

The scenario mirrors a long-running audit service whose CA configuration is
rotated while a read-only response stream on an old connection is still
unconsumed. No network is involved: connections are fakes that only record
the configuration generation (config_version) they were created under.
"""

from __future__ import annotations

import pytest

from urllib3.config_handoff import (
    ConfigHandoff,
    ConfigHandoffError,
    ConnectionConfig,
)
from urllib3.connectionpool import HTTPConnectionPool
from urllib3.poolmanager import PoolManager
from urllib3.response import HTTPResponse


class FakeStream:
    """In-memory read-only body that behaves like a Content-Length stream."""

    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._position = 0
        self.closed = False

    def read(self, amt: int | None = None) -> bytes:
        if self.closed or self._position >= len(self._payload):
            return b""
        if amt is None:
            chunk = self._payload[self._position :]
            self._position = len(self._payload)
        else:
            end = self._position + amt
            chunk = self._payload[self._position : end]
            self._position += len(chunk)
        return chunk

    def close(self) -> None:
        self.closed = True

    @property
    def eof(self) -> bool:
        return self._position >= len(self._payload)


class FakeOriginalResponse:
    """Minimal stand-in for http.client.HTTPResponse used by urllib3."""

    def __init__(self, stream: FakeStream) -> None:
        self._stream = stream

    def isclosed(self) -> bool:
        return self._stream.closed or self._stream.eof

    def close(self) -> None:
        self._stream.close()


class FakeConnection:
    """Fake network connection that records its config version only.

    All security/connection keywords are kept in config_kwargs so tests can
    prove the two transactions never share a security configuration.
    """

    instances: list[FakeConnection] = []

    def __init__(
        self,
        host: str,
        port: int | None = None,
        timeout: object = None,
        **kwargs: object,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.config_version: object = kwargs.pop("config_version", None)
        self.config_kwargs = kwargs
        self.closed = False
        self.requests: list[dict[str, object]] = []
        self.payload = f"audit-stream-{len(FakeConnection.instances):02d}-".encode() * 6
        FakeConnection.instances.append(self)

    def request(
        self,
        method: str,
        url: str,
        body: object = None,
        headers: object = None,
        **options: object,
    ) -> None:
        self.requests.append({"method": method, "url": url, "options": options})

    def getresponse(self) -> HTTPResponse:
        stream = FakeStream(self.payload)
        return HTTPResponse(
            body=stream,
            headers={"Content-Length": str(len(self.payload))},
            status=200,
            version=11,
            version_string="HTTP/1.1 200",
            reason="OK",
            preload_content=False,
            decode_content=False,
            original_response=FakeOriginalResponse(stream),
        )

    def close(self) -> None:
        self.closed = True

    @property
    def is_closed(self) -> bool:
        return self.closed

    @property
    def is_connected(self) -> bool:
        return not self.closed


@pytest.fixture
def fake_connections():
    FakeConnection.instances.clear()
    yield FakeConnection
    FakeConnection.instances.clear()


def make_pool(**kwargs: object) -> HTTPConnectionPool:
    kwargs.setdefault("maxsize", 1)
    pool = HTTPConnectionPool("storage.internal", **kwargs)  # type: ignore[arg-type]
    pool.ConnectionCls = FakeConnection  # type: ignore[assignment]
    return pool


def test_handoff_disabled_by_default(fake_connections) -> None:
    pool = make_pool()
    try:
        assert pool.config_handoff is None
        assert pool.config_version is None

        response = pool.urlopen("GET", "/read-only", preload_content=False)
        conn = response.connection
        assert conn is FakeConnection.instances[0]
        assert conn.config_version is None

        assert response.read() == conn.payload
        assert conn.closed is False
    finally:
        pool.close()


@pytest.mark.parametrize(
    "factory",
    [
        lambda: HTTPConnectionPool("storage", config_handoff=True),
        lambda: HTTPConnectionPool("storage", config_handoff={}),
        lambda: HTTPConnectionPool("storage", config_handoff={"ca_certs": "/ca.pem"}),
        lambda: HTTPConnectionPool("storage", config_handoff={"version": ""}),
        lambda: ConfigHandoff({}),
        lambda: ConnectionConfig(config_version=None),
        lambda: ConnectionConfig(config_version="   "),
    ],
)
def test_missing_config_items_block_enablement(factory) -> None:
    with pytest.raises(ConfigHandoffError):
        factory()


def test_explicit_disable_keeps_default_behavior() -> None:
    pool = HTTPConnectionPool(
        "storage", config_handoff=False, config_version=1, maxsize=1
    )
    try:
        assert pool.config_handoff is None
        assert pool.config_version is None
    finally:
        pool.close()


def test_failed_handoff_is_atomic(fake_connections) -> None:
    pool = make_pool(config_handoff={"config_version": 1, "ca_certs": "/ca-v1.pem"})
    try:
        with pytest.raises(ConfigHandoffError):
            pool.handoff_config({"ca_certs": "/ca-broken.pem"})
        assert pool.config_version == 1

        response = pool.urlopen("GET", "/", preload_content=False)
        assert response.connection.config_version == 1
        response.read()
    finally:
        pool.close()


def test_old_stream_completes_before_next_generation_connection(
    fake_connections,
) -> None:
    pool = make_pool(
        config_handoff={
            "config_version": 1,
            "ca_certs": "/etc/internal/ca-v1.pem",
        }
    )
    try:
        # Transaction 1: a read-only stream on the v1 connection.
        old_response = pool.urlopen(
            "GET", "/audit/read-only-stream", preload_content=False
        )
        old_conn = old_response.connection
        assert old_conn is FakeConnection.instances[0]
        assert old_conn.config_version == 1
        assert old_conn.config_kwargs["ca_certs"] == "/etc/internal/ca-v1.pem"
        assert pool.config_version == 1

        # CA configuration is updated while the old stream is still open.
        new_config = ConnectionConfig(
            config_version=2, ca_certs="/etc/internal/ca-v2.pem"
        )
        assert pool.handoff_config(new_config) is new_config
        assert pool.config_version == 2

        # The active old transaction keeps its own security configuration.
        assert old_conn.config_version == 1
        assert old_conn.config_kwargs["ca_certs"] == "/etc/internal/ca-v1.pem"
        assert old_response.connection is old_conn

        # Let the old stream finish; exhaustion auto-releases the connection.
        assert old_response.read() == old_conn.payload
        assert old_response.connection is None
        assert old_conn.closed is True
        assert list(pool.pool.queue) == [None]  # type: ignore[union-attr]

        # Reuse the same call interface for transaction 2.
        new_response = pool.request("GET", "/audit/next", preload_content=False)
        new_conn = new_response.connection
        assert new_conn is not old_conn
        assert new_conn is FakeConnection.instances[1]
        assert new_conn.config_version == 2
        assert new_conn.config_kwargs["ca_certs"] == "/etc/internal/ca-v2.pem"
        assert new_conn.closed is False

        assert new_response.read() == new_conn.payload
        assert new_conn.closed is False

        # The current-generation connection is reusable from the queue.
        assert pool._get_conn() is new_conn
        pool._put_conn(new_conn)
    finally:
        pool.close()

    # The two transactions' security configurations never cross.
    assert old_conn.config_version != new_conn.config_version
    assert old_conn.config_kwargs["ca_certs"] != new_conn.config_kwargs["ca_certs"]


def test_idle_stale_connection_is_not_selected_for_new_request(
    fake_connections,
) -> None:
    pool = make_pool(config_handoff=ConfigHandoff(ConnectionConfig(config_version=1)))
    try:
        # A default (preloaded) request returns its v1 connection to the queue.
        pool.urlopen("GET", "/one")
        idle_v1 = FakeConnection.instances[0]
        assert idle_v1.config_version == 1

        pool.handoff_config({"config_version": 2})

        response = pool.urlopen("GET", "/two", preload_content=False)
        new_conn = response.connection
        assert new_conn is not idle_v1
        assert new_conn.config_version == 2
        assert idle_v1.closed is True
        response.read()
    finally:
        pool.close()


def test_handoff_api_spellings_and_shared_coordinator(fake_connections) -> None:
    handoff = ConfigHandoff(ConnectionConfig(config_version="gen-1", ca_certs="ca-1"))
    pool = make_pool(config_handoff=handoff)
    try:
        response = pool.urlopen("GET", "/", preload_content=False)
        assert response.connection.config_version == "gen-1"
        response.read()

        # pool.handoff is the callable coordinator: pool.handoff(cfg) works.
        pool.handoff(ConnectionConfig(config_version="gen-2", ca_certs="ca-2"))
        response = pool.urlopen("GET", "/", preload_content=False)
        assert response.connection.config_version == "gen-2"
        assert response.connection.config_kwargs["ca_certs"] == "ca-2"
        response.read()

        # Method alias with a mapping.
        pool.update_config({"config_version": 3, "ca_certs": "ca-3"})
        response = pool.urlopen("GET", "/", preload_content=False)
        assert response.connection.config_version == 3
        assert response.connection.config_kwargs["ca_certs"] == "ca-3"
        response.read()
    finally:
        pool.close()


def test_constructor_alias_keywords(fake_connections) -> None:
    pool = HTTPConnectionPool("storage", handoff={"config_version": 7}, maxsize=1)
    pool.ConnectionCls = FakeConnection  # type: ignore[assignment]
    try:
        assert pool.config_version == 7
        response = pool.urlopen("GET", "/", preload_content=False)
        assert response.connection.config_version == 7
        response.read()
    finally:
        pool.close()

    pool = HTTPConnectionPool(
        "storage", enable_config_handoff=True, config_version="on", maxsize=1
    )
    pool.ConnectionCls = FakeConnection  # type: ignore[assignment]
    try:
        assert pool.config_version == "on"
        response = pool.urlopen("GET", "/", preload_content=False)
        assert response.connection.config_version == "on"
        response.read()
    finally:
        pool.close()


class _FakePool(HTTPConnectionPool):
    ConnectionCls = FakeConnection  # type: ignore[assignment]


def test_pool_manager_handoff_rotates_shared_pools(fake_connections) -> None:
    manager = PoolManager(
        config_handoff=ConfigHandoff(
            ConnectionConfig(config_version=1, ca_certs="/ca-v1.pem")
        )
    )
    # Instance-local scheme mapping: do not mutate the module-level default
    # dict shared by every PoolManager in the process.
    manager.pool_classes_by_scheme = {
        **manager.pool_classes_by_scheme,
        "http": _FakePool,
    }
    try:
        old_response = manager.request(
            "GET", "http://storage.internal/stream", preload_content=False
        )
        old_conn = old_response.connection
        assert old_conn.config_version == 1
        assert old_conn.config_kwargs["ca_certs"] == "/ca-v1.pem"

        manager.handoff_config(
            ConnectionConfig(config_version=2, ca_certs="/ca-v2.pem")
        )

        assert old_response.read() == old_conn.payload
        assert old_conn.closed is True

        new_response = manager.request(
            "GET", "http://storage.internal/next", preload_content=False
        )
        new_conn = new_response.connection
        assert new_conn is not old_conn
        assert new_conn.config_version == 2
        assert new_conn.config_kwargs["ca_certs"] == "/ca-v2.pem"
        new_response.read()
    finally:
        manager.clear()


def test_pool_manager_accepts_mapping_handoff(fake_connections) -> None:
    manager = PoolManager(
        config_handoff={"config_version": "m1", "ca_certs": "/ca-m1.pem"}
    )
    manager.pool_classes_by_scheme = {
        **manager.pool_classes_by_scheme,
        "http": _FakePool,
    }
    try:
        response = manager.request(
            "GET", "http://storage.internal/", preload_content=False
        )
        conn = response.connection
        assert conn.config_version == "m1"
        assert conn.config_kwargs["ca_certs"] == "/ca-m1.pem"
        response.read()
    finally:
        manager.clear()


def test_config_version_assignment_performs_handoff(fake_connections) -> None:
    pool = make_pool(config_handoff={"config_version": 1})
    try:
        response = pool.urlopen("GET", "/", preload_content=False)
        assert response.connection.config_version == 1
        response.read()

        pool.config_version = 2
        assert pool.config_version == 2
        response = pool.urlopen("GET", "/", preload_content=False)
        assert response.connection.config_version == 2
        response.read()
    finally:
        pool.close()


def test_handoff_accepts_duck_typed_config_object(fake_connections) -> None:
    class PlainSecurityConfig:
        def __init__(self, version: str, ca_certs: str) -> None:
            self.config_version = version
            self.ca_certs = ca_certs

    pool = make_pool()
    try:
        pool.handoff_config(PlainSecurityConfig("duck-1", "/ca-duck.pem"))
        assert pool.config_version == "duck-1"
        response = pool.urlopen("GET", "/", preload_content=False)
        conn = response.connection
        assert conn.config_version == "duck-1"
        assert conn.config_kwargs["ca_certs"] == "/ca-duck.pem"
        response.read()
    finally:
        pool.close()
