import io
import logging

import pytest

import requests
from requests.adapters import BaseAdapter, HTTPAdapter
from requests.proxy_auth import (
    ProxySelectionState,
    merge_proxy_mappings,
    resolve_proxy_selection,
)
from requests.structures import CaseInsensitiveDict


class RecordingAdapter(BaseAdapter):
    def __init__(self):
        self.sends = []

    def send(self, request, **kwargs):
        self.sends.append((request, kwargs))
        body = request.body
        if body is not None and hasattr(body, "read"):
            body.read()

        response = requests.Response()
        response.status_code = 200
        response.request = request
        response.url = request.url
        response.headers = CaseInsensitiveDict()
        response.raw = io.BytesIO(b"")
        return response

    def close(self):
        pass


class OneShotBody:
    """An iterable body whose read counter is only advanced by a transport."""

    def __init__(self):
        self.reads = 0

    def __iter__(self):
        self.reads += 1
        yield b"payload"

    def read(self, size=-1):
        self.reads += 1
        return b"payload" if self.reads == 1 else b""


class CountingBytesIO(io.BytesIO):
    def __init__(self, value):
        super().__init__(value)
        self.reads = 0

    def read(self, size=-1):
        self.reads += 1
        return super().read(size)


def make_session(adapter, **kwargs):
    session = requests.Session(**kwargs)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def test_proxy_precedence_request_auth_session_environment(monkeypatch):
    monkeypatch.setenv("http_proxy", "http://environment:8080")
    auth = requests.ProxyAuthorization(
        {"http": "http://authorization:8080"}, generation=2, identity="svc"
    )

    merged = merge_proxy_mappings(
        "http://target.example",
        request_proxies={"http": "http://request:8080"},
        session_proxies={"http": "http://session:8080"},
        authorization=auth,
    )
    assert merged["http"] == "http://request:8080"

    merged = merge_proxy_mappings(
        "http://target.example",
        session_proxies={"http": "http://session:8080"},
        authorization=auth,
    )
    assert merged["http"] == "http://authorization:8080"

    merged = merge_proxy_mappings(
        "http://target.example", session_proxies={"http": "http://session:8080"}
    )
    assert merged["http"] == "http://session:8080"

    merged = merge_proxy_mappings(
        "http://target.example", authorization=auth, trust_env=True
    )
    assert merged["http"] == "http://authorization:8080"

    merged = merge_proxy_mappings("http://target.example", trust_env=False)
    assert "http" not in merged


def test_no_proxy_entry_is_direct_not_failure():
    selection = resolve_proxy_selection(
        "http://target.example", session_proxies={}, trust_env=False
    )
    assert selection.state is ProxySelectionState.DIRECT
    assert selection.proxy is None
    assert selection.reason == "no proxy entry applies"


def test_no_proxy_suppresses_environment_entries_only(monkeypatch):
    monkeypatch.setenv("http_proxy", "http://environment:8080")
    monkeypatch.setenv("no_proxy", "target.example")

    environment_only = resolve_proxy_selection("http://target.example", trust_env=True)
    assert environment_only.state is ProxySelectionState.DIRECT
    assert "no_proxy" in environment_only.reason

    session_default = resolve_proxy_selection(
        "http://target.example",
        session_proxies={"http": "http://session:8080"},
        trust_env=True,
    )
    assert session_default.state is ProxySelectionState.SELECTED
    assert session_default.proxy == "http://session:8080"


def test_malformed_proxy_is_a_selection_failure():
    selection = resolve_proxy_selection(
        "http://target.example",
        request_proxies={"http": "http:/badproxy:3128"},
        trust_env=False,
    )
    assert selection.state is ProxySelectionState.FAILED
    assert selection.reason == "proxy URL is malformed or has no host"


def test_send_records_actual_proxy_identity_and_generation(caplog):
    adapter = RecordingAdapter()
    auth = requests.ProxyAuthorization(
        {"http": "http://service:secret@proxy.example:8080"},
        generation=11,
        identity="service@proxy.example",
    )
    session = make_session(adapter, proxy_authorization=auth)

    with caplog.at_level(logging.INFO, logger="requests.proxy"):
        response = session.request("GET", "http://target.example/resource")

    assert response.proxy_audit.state is ProxySelectionState.SELECTED
    assert response.proxy_audit.identity == "service@proxy.example"
    assert response.proxy_audit.generation == 11
    assert response.proxy_audit.proxy == "http://service:secret@proxy.example:8080"
    assert response.proxy_audit.source == "authorization"
    assert response.request.proxy_audit is response.proxy_audit

    message = caplog.text
    assert "identity=service@proxy.example" in message
    assert "generation=11" in message
    assert "secret" not in message


def test_direct_send_records_direct_selection():
    adapter = RecordingAdapter()
    session = make_session(adapter)
    prepared = session.prepare_request(
        requests.Request("GET", "http://target.example/resource")
    )

    response = session.send(prepared, allow_redirects=False)

    assert response.proxy_audit.state is ProxySelectionState.DIRECT
    assert response.proxy_audit.proxy is None
    assert response.proxy_audit.reason == "no proxy entry applies"


def test_adapter_is_reused_by_target_while_proxy_selection_is_per_target():
    adapter = RecordingAdapter()
    session = make_session(adapter)
    session.proxies = {
        "http://one.example": "http://proxy-one:8080",
        "http://two.example": "http://proxy-two:8080",
    }

    first = session.send(
        session.prepare_request(requests.Request("GET", "http://one.example/")),
        allow_redirects=False,
    )
    second = session.send(
        session.prepare_request(requests.Request("GET", "http://two.example/")),
        allow_redirects=False,
    )

    assert session.get_adapter("http://one.example/") is adapter
    assert session.get_adapter("http://two.example/") is adapter
    assert first.proxy_audit.proxy == "http://proxy-one:8080"
    assert second.proxy_audit.proxy == "http://proxy-two:8080"
    assert first.proxy_audit.source == "session"
    assert second.proxy_audit.source == "session"


def test_request_send_prefers_explicit_then_session_then_environment(monkeypatch):
    monkeypatch.setenv("http_proxy", "http://environment:8080")
    adapter = RecordingAdapter()
    session = make_session(adapter)
    session.proxies = {"http": "http://session:8080"}

    explicit = session.request(
        "GET",
        "http://target.example/",
        proxies={"http": "http://request:8080"},
    )
    assert explicit.proxy_audit.source == "request"
    assert explicit.proxy_audit.proxy == "http://request:8080"

    default = session.request("GET", "http://target.example/")
    assert default.proxy_audit.source == "session"
    assert default.proxy_audit.proxy == "http://session:8080"

    environment_only = make_session(adapter).request("GET", "http://target.example/")
    assert environment_only.proxy_audit.source == "environment"
    assert environment_only.proxy_audit.proxy == "http://environment:8080"


def test_proxy_manager_reuse_is_keyed_by_authorization_generation(monkeypatch):
    managers = []

    def fake_proxy_from_url(*args, **kwargs):
        manager = object()
        managers.append(manager)
        return manager

    monkeypatch.setattr("requests.adapters.proxy_from_url", fake_proxy_from_url)
    adapter = HTTPAdapter()

    first = adapter.proxy_manager_for(
        "http://proxy.example:8080", cache_key=("proxy.example", "svc", 1)
    )
    again = adapter.proxy_manager_for(
        "http://proxy.example:8080", cache_key=("proxy.example", "svc", 1)
    )
    rotated = adapter.proxy_manager_for(
        "http://proxy.example:8080", cache_key=("proxy.example", "svc", 2)
    )

    assert first is again
    assert rotated is not first
    assert len(managers) == 2


def test_withdrawn_after_approval_does_not_send_or_read_one_shot_body():
    body = OneShotBody()
    adapter = RecordingAdapter()
    authorization = requests.ProxyAuthorization(
        {"http": "http://maintenance:secret@proxy.example:8080"},
        generation=7,
    )
    session = make_session(adapter, proxy_authorization=authorization)
    prepared = session.prepare_request(
        requests.Request("POST", "http://target.example/upload", data=body)
    )

    lease = authorization.lease()
    authorization.withdraw()

    with pytest.raises(requests.ProxyAuthorizationWithdrawn) as excinfo:
        session.send(
            prepared,
            proxy_authorization=lease,
            allow_redirects=False,
        )

    error = excinfo.value
    assert adapter.sends == []
    assert body.reads == 0
    assert prepared.body_replayable is False
    assert error.resent is False
    assert error.resubmit_allowed is False
    assert error.generation == 7
    assert error.identity == "maintenance@proxy.example:8080"
    assert "not resent" in str(error)
    assert prepared.proxy_audit.state is ProxySelectionState.FAILED
    assert prepared.proxy_audit.reason == "authorization withdrawn"


def test_replayable_body_can_be_resubmitted_after_rotation():
    body = CountingBytesIO(b"payload")
    adapter = RecordingAdapter()
    authorization = requests.ProxyAuthorization(
        {"http": "http://proxy-one:8080"}, generation=1, identity="proxy-one"
    )
    session = make_session(adapter, proxy_authorization=authorization)
    prepared = session.prepare_request(
        requests.Request("POST", "http://target.example/upload", data=body)
    )

    stale_lease = authorization.lease()
    authorization.rotate({"http": "http://proxy-two:8080"}, identity="proxy-two")

    with pytest.raises(requests.ProxyAuthorizationWithdrawn) as excinfo:
        session.send(
            prepared,
            proxy_authorization=stale_lease,
            allow_redirects=False,
        )

    assert adapter.sends == []
    assert body.reads == 0
    assert prepared.body_replayable is True
    assert excinfo.value.resubmit_allowed is True
    assert "superseded" in str(excinfo.value)

    current_lease = authorization.lease()
    response = session.send(
        prepared,
        proxy_authorization=current_lease,
        allow_redirects=False,
    )
    assert len(adapter.sends) == 1
    assert body.reads == 1
    assert response.proxy_audit.identity == "proxy-two"
    assert response.proxy_audit.generation == 2

    authorization.rotate({"http": "http://proxy-three:8080"}, identity="proxy-three")
    response = session.resubmit(
        prepared,
        proxy_authorization=authorization.lease(),
        allow_redirects=False,
    )
    assert len(adapter.sends) == 2
    assert body.reads == 2
    assert response.proxy_audit.identity == "proxy-three"
    assert response.proxy_audit.generation == 3
