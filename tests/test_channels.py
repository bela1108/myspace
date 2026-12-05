"""Tests for optional outbound-channel identity commitments.

The proof harness here uses a RecordingAdapter that records the exact
arguments handed to BaseAdapter.send.  The headline scenarios exercise the
two procurement channels across retries and hot configuration generations:

* the anonymous public channel never receives the restricted certificate
  handle, even when the session default carries one and the registry is
  replaced while a round is in flight;
* an approved partner round keeps using the certificate source pinned at
  commitment time for every retry, while a later round uses the new
  generation's bound source.
"""

from __future__ import annotations

import threading
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import pytest

import requests
import requests.channels as channels_mod
from requests import (
    CertHandle,
    Channel,
    ChannelGateway,
    ChannelRegistry,
    EnvironmentState,
    IdentityCommitment,
    ProxyPolicy,
    ServiceIdentity,
)
from requests.adapters import BaseAdapter
from requests.exceptions import (
    ChannelConfigError,
    ChannelTargetError,
    IdentityCommitmentError,
    RequestException,
)

PARTNER_ORIGIN = "https://partner.example.com"
PARTNER_URL = f"{PARTNER_ORIGIN}/orders"
PUBLIC_ORIGIN = "https://public-query.example"
PUBLIC_URL = f"{PUBLIC_ORIGIN}/search"
PARTNER_PROXY = "http://partner-proxy.example:3128"


class FakeClock:
    """Controllable zero-argument clock."""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class FakeRaw:
    def release_conn(self) -> None:
        return None


@dataclass
class RecordedCall:
    """One recorded adapter invocation with its actual arguments."""

    request: requests.PreparedRequest
    kwargs: dict[str, Any]

    @property
    def cert(self) -> Any:
        return self.kwargs.get("cert")

    @property
    def proxies(self) -> dict[str, str] | None:
        return self.kwargs.get("proxies")


class RecordingAdapter(BaseAdapter):
    """Adapter that records every send's request and keyword arguments.

    fail_times makes the first N recorded calls raise a transient connection
    error after the arguments have been recorded, so retry loops can be
    exercised deterministically.  on_send runs after recording and before the
    optional failure, which lets a test hot-reload config from inside an
    in-flight attempt.
    """

    def __init__(
        self,
        *,
        fail_times: int = 0,
        fail_exc: BaseException | None = None,
        on_send: Any = None,
        redirect_to: str | None = None,
        status_code: int = 200,
    ) -> None:
        self.calls: list[RecordedCall] = []
        self._failures_left = fail_times
        self.fail_exc = fail_exc or requests.exceptions.ConnectionError(
            "simulated transient failure"
        )
        self.on_send = on_send
        self.redirect_to = redirect_to
        self.status_code = status_code
        self.closed = False

    def send(
        self, request: requests.PreparedRequest, **kwargs: Any
    ) -> requests.Response:
        call = RecordedCall(request, dict(kwargs))
        self.calls.append(call)
        if self.on_send is not None:
            self.on_send(call, self)

        if self._failures_left > 0:
            self._failures_left -= 1
            raise self.fail_exc

        response = requests.Response()
        response.status_code = self.status_code
        response.url = request.url
        response.request = request
        response._content = b'{"ok": true}'
        response.raw = FakeRaw()

        if self.redirect_to is not None:
            location = self.redirect_to
            self.redirect_to = None
            response.status_code = 302
            response.headers["Location"] = location

        return response

    def close(self) -> None:
        self.closed = True


def partner_channel(
    cert: Any,
    *,
    proxy_url: str | None = PARTNER_PROXY,
    name: str = "partner",
) -> Channel:
    return Channel.partner(
        name,
        [PARTNER_ORIGIN, "https://*.partner.example.com"],
        ServiceIdentity("partner-service", cert=cert, source=PARTNER_ORIGIN),
        proxy=ProxyPolicy(proxy_url) if proxy_url else None,
    )


def public_channel(name: str = "public") -> Channel:
    return Channel.public(
        name,
        [PUBLIC_ORIGIN, "https://query.public.test"],
    )


@dataclass
class World:
    gateway: ChannelGateway
    registry: ChannelRegistry
    session: requests.Session
    adapter: RecordingAdapter
    partner_handle: CertHandle


def build_world(
    *,
    partner_cert: CertHandle | None = None,
    session_cert: Any = "default",
    adapter: RecordingAdapter | None = None,
    clock: FakeClock | None = None,
) -> World:
    handle = partner_cert or CertHandle("partner-cert-gen1", source=PARTNER_ORIGIN)
    registry = ChannelRegistry(
        [partner_channel(handle), public_channel()], generation=1
    )
    session = requests.Session()
    session.trust_env = False
    if session_cert != "default":
        session.cert = session_cert
    else:
        # The shared session default itself carries the restricted handle,
        # modelling a contaminated/default certificate configuration.
        session.cert = handle
    recording = adapter or RecordingAdapter()
    session.mount("https://", recording)
    gateway = ChannelGateway(session, registry, clock=clock or FakeClock())
    return World(gateway, registry, session, recording, handle)


def identity_in_tree(value: Any, handles: list[Any]) -> bool:
    """Return whether any handle object is reachable inside value."""
    for handle in handles:
        if value is handle:
            return True
    if isinstance(value, Mapping):
        return any(identity_in_tree(item, handles) for item in value.values())
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(identity_in_tree(item, handles) for item in value)
    return False


class TestSourceMatching:
    @pytest.mark.parametrize(
        ("pattern", "url", "expected"),
        [
            (
                "https://partner.example.com",
                "https://partner.example.com/orders",
                True,
            ),
            ("partner.example.com", "https://partner.example.com/", True),
            ("partner.example.com", "https://api.partner.example.com/", True),
            ("*.partner.example.com", "https://api.partner.example.com/", True),
            ("*.partner.example.com", "https://partner.example.com/", True),
            (
                "https://partner.example.com:8443",
                "https://partner.example.com:8443/",
                True,
            ),
            ("https://partner.example.com", "http://partner.example.com/", False),
            ("partner.example.com:8443", "https://partner.example.com/", False),
            ("partner.example.com", "https://evil.example.com/", False),
            ("public-query.example", "https://partner.example.com/", False),
        ],
    )
    def test_source_matches(self, pattern: str, url: str, expected: bool) -> None:
        assert channels_mod.source_matches(pattern, url) is expected


class TestChannelConfiguration:
    def test_public_channel_cannot_carry_identity(self) -> None:
        with pytest.raises(ChannelConfigError):
            Channel(
                "public",
                requests.PUBLIC_CHANNEL,
                [PUBLIC_ORIGIN],
                ServiceIdentity("svc", cert=object()),
            )

    def test_partner_channel_requires_identity(self) -> None:
        with pytest.raises(ChannelConfigError):
            Channel.partner(
                "partner",
                [PARTNER_ORIGIN],
                None,  # type: ignore[arg-type]
            )

    def test_partner_identity_requires_material(self) -> None:
        with pytest.raises(ChannelConfigError):
            partner_channel(None)

    def test_channel_requires_sources(self) -> None:
        with pytest.raises(ChannelConfigError):
            Channel.public("public", [])

    def test_unknown_channel_is_config_error(self) -> None:
        registry = ChannelRegistry([public_channel()])
        with pytest.raises(ChannelConfigError):
            registry.channel("missing")

    def test_registry_replace_advances_generation_and_pins_snapshots(self) -> None:
        h1 = CertHandle("h1")
        h2 = CertHandle("h2")
        registry = ChannelRegistry([partner_channel(h1), public_channel()])
        first = registry.snapshot()
        assert first.generation == 1

        second = registry.replace([partner_channel(h2), public_channel()])
        assert second.generation == 2
        assert registry.generation == 2

        # The old snapshot is immutable and still references gen-1 material.
        assert first.channel("partner").identity.cert is h1
        assert registry.channel("partner").identity.cert is h2

        third = registry.add(public_channel("public-extra"))
        assert third.generation == 3
        assert registry.channel("public-extra").name == "public-extra"

    def test_cert_handle_repr_does_not_leak_reference(self) -> None:
        handle = CertHandle(
            "secret",
            source=PARTNER_ORIGIN,
            reference=("/tmp/secret.pem", "/tmp/key.pem"),
        )
        rendered = repr(handle)
        assert "secret" in rendered
        assert "/tmp/secret.pem" not in rendered
        assert "/tmp/key.pem" not in rendered


class TestEnvironmentState:
    def test_trust_env_false_snapshots_empty_proxies(self) -> None:
        state = EnvironmentState.capture(PUBLIC_URL, trust_env=False)
        assert state.trust_env is False
        assert dict(state.env_proxies) == {}

    def test_capture_reads_bundle_and_proxy_env(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("HTTPS_PROXY", "http://env-proxy.example:9000")
        monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/tmp/ca-bundle.pem")
        monkeypatch.setattr(
            channels_mod,
            "get_environ_proxies",
            lambda url, no_proxy=None: {"https": "http://env-proxy.example:9000"},
        )
        state = EnvironmentState.capture(PUBLIC_URL, trust_env=True)
        assert state.ca_bundle == "/tmp/ca-bundle.pem"
        assert "HTTPS_PROXY" in state.proxy_env_keys
        assert state.env_proxies["https"] == "http://env-proxy.example:9000"
        diagnostic = state.to_dict()
        assert diagnostic["env_proxies"]["https"] == "http://env-proxy.example:9000"


class TestCommitmentWiring:
    def test_public_request_commits_anonymous_and_records_copy(self) -> None:
        world = build_world()
        assert world.session.cert is world.partner_handle  # contaminated default

        response = world.session.request(
            "GET", PUBLIC_URL, params={"q": "bolt"}, channel="public"
        )

        assert response.status_code == 200
        assert len(world.adapter.calls) == 1
        call = world.adapter.calls[0]
        assert call.cert is None
        assert call.kwargs["proxies"] == {}

        commitment = call.request._identity_commitment
        assert isinstance(commitment, IdentityCommitment)
        assert commitment.channel_name == "public"
        assert commitment.kind == "public"
        assert commitment.generation == 1
        assert commitment.identity_name is None
        assert commitment.cert is None
        assert commitment.environment.trust_env is False
        assert commitment.proxy_selection is None
        assert commitment.adapter is world.adapter
        assert commitment.proxies == {}
        # The commitment keeps a distinct copy of the prepared request.
        assert commitment.request_copy is not call.request
        assert commitment.request_copy.url == call.request.url
        assert "q=bolt" in commitment.request_copy.url
        assert commitment.to_dict()["cert"] is None

    def test_partner_request_pins_bound_handle_and_verified_proxy(self) -> None:
        world = build_world()

        response = world.session.request(
            "GET",
            PARTNER_URL,
            channel="partner",
            proxies={"https": PARTNER_PROXY},
        )

        assert response.status_code == 200
        call = world.adapter.calls[0]
        assert call.cert is world.partner_handle
        assert call.proxies is not None
        assert call.proxies["https"] == PARTNER_PROXY
        commitment = call.request._identity_commitment
        assert commitment.generation == 1
        assert commitment.identity_name == "partner-service"
        assert commitment.proxy_selection == PARTNER_PROXY
        assert commitment.to_dict()["cert"] == "CertHandle('partner-cert-gen1')"

    def test_proxy_mismatch_is_rejected_before_adapter_send(self) -> None:
        world = build_world()
        with pytest.raises(IdentityCommitmentError):
            world.session.request("GET", PARTNER_URL, channel="partner")
        assert world.adapter.calls == []

    def test_unconfirmed_target_is_rejected_before_adapter(self) -> None:
        world = build_world()
        with pytest.raises(ChannelTargetError):
            world.gateway.request("partner", "GET", "https://evil.example.com/")
        assert world.adapter.calls == []

        with pytest.raises(ChannelTargetError):
            world.gateway.request("public", "GET", "https://unknown-public.example/")
        assert world.adapter.calls == []

    def test_legacy_session_without_channel_keeps_behavior(self) -> None:
        session = requests.Session()
        adapter = RecordingAdapter()
        session.mount("https://", adapter)

        response = session.request("GET", "https://example.com/plain")

        assert response.status_code == 200
        assert len(adapter.calls) == 1
        assert adapter.calls[0].cert is None
        assert adapter.calls[0].request._channel_name is None
        assert adapter.calls[0].request._identity_commitment is None

    def test_legacy_session_cert_still_passes_without_channel(self) -> None:
        session = requests.Session()
        adapter = RecordingAdapter()
        session.mount("https://", adapter)
        session.cert = "/etc/ssl/client.pem"

        session.request("GET", "https://example.com/plain")

        assert adapter.calls[0].cert == "/etc/ssl/client.pem"

    def test_public_api_exports_and_alias_module(self) -> None:
        for name in (
            "IdentityCommitment",
            "Channel",
            "ChannelConfig",
            "ChannelRegistry",
            "ChannelGateway",
            "CertHandle",
            "ServiceIdentity",
            "ProxyPolicy",
            "EnvironmentState",
            "ChannelError",
            "ChannelConfigError",
            "ChannelTargetError",
            "IdentityCommitmentError",
        ):
            assert hasattr(requests, name), name

        from requests import identity_commitment as alias

        assert alias.IdentityCommitment is requests.IdentityCommitment
        assert issubclass(ChannelTargetError, RequestException)
        assert issubclass(IdentityCommitmentError, RequestException)


class TestConfinementProof:
    """The scenario proof requested by the task."""

    def test_public_channel_never_receives_handle_after_retries_and_generations(
        self,
    ) -> None:
        h1 = CertHandle("partner-cert-gen1", source=PARTNER_ORIGIN)
        h2 = CertHandle("partner-cert-gen2", source=PARTNER_ORIGIN)
        h3 = CertHandle("partner-cert-gen3", source=PARTNER_ORIGIN)
        restricted = [h1, h2, h3]

        registry = ChannelRegistry(
            [partner_channel(h1), public_channel()], generation=1
        )
        session = requests.Session()
        session.trust_env = False
        # The shared session default carries restricted material.
        session.cert = h1
        adapter = RecordingAdapter(fail_times=1)
        session.mount("https://", adapter)
        gateway = ChannelGateway(session, registry, clock=FakeClock())

        swap_state = {"count": 0}

        def hot_swap(call: RecordedCall, _adapter: RecordingAdapter) -> None:
            # A configuration replacement lands while an attempt is in
            # flight; rotate the partner certificate generation.
            handle = restricted[swap_state["count"] % len(restricted)]
            swap_state["count"] += 1
            registry.replace([partner_channel(handle), public_channel()])

        adapter.on_send = hot_swap

        urls = [
            f"{PUBLIC_ORIGIN}/search",
            f"{PUBLIC_ORIGIN}/query",
            f"{PUBLIC_ORIGIN}/lookup",
        ]
        for round_index, url in enumerate(urls):
            if round_index == 1:
                registry.replace([partner_channel(h2), public_channel()])
            elif round_index == 2:
                registry.replace([partner_channel(h3), public_channel()])
            adapter._failures_left = 1
            response = gateway.get(
                "public", url, params={"q": f"bolt-{round_index}"}, retries=2
            )
            assert response.status_code == 200

        # Three rounds, each with one recorded failed attempt and one retry.
        assert len(adapter.calls) == 6
        assert registry.generation > 3  # many hot replacements happened

        for call in adapter.calls:
            # The certificate argument is always explicitly anonymous.
            assert call.cert is None
            assert not any(call.cert is handle for handle in restricted)
            # No restricted handle hides anywhere in the recorded args.
            assert not identity_in_tree(call.kwargs, restricted)

            commitment = call.request._identity_commitment
            assert isinstance(commitment, IdentityCommitment)
            assert commitment.kind == "public"
            assert commitment.cert is None
            assert commitment.identity_name is None
            assert commitment.channel.is_public

        # Every query reached the public target with its query string intact.
        recorded_urls = [call.request.url for call in adapter.calls]
        assert any("bolt-0" in url for url in recorded_urls)
        assert any("bolt-1" in url for url in recorded_urls)
        assert any("bolt-2" in url for url in recorded_urls)

    def test_partner_approved_round_uses_bound_source_through_retries_and_reload(
        self,
    ) -> None:
        h1 = CertHandle("partner-cert-gen1", source=PARTNER_ORIGIN)
        h2 = CertHandle("partner-cert-gen2", source=PARTNER_ORIGIN)

        registry = ChannelRegistry(
            [partner_channel(h1), public_channel()], generation=1
        )
        session = requests.Session()
        session.trust_env = False
        session.cert = h1
        adapter = RecordingAdapter(fail_times=1)
        session.mount("https://", adapter)
        gateway = ChannelGateway(session, registry, clock=FakeClock())

        reload_state = {"swapped": False}

        def reload_to_generation_two(
            _call: RecordedCall, _adapter: RecordingAdapter
        ) -> None:
            if not reload_state["swapped"]:
                reload_state["swapped"] = True
                registry.replace([partner_channel(h2), public_channel()])

        adapter.on_send = reload_to_generation_two

        response = gateway.request(
            "partner",
            "GET",
            PARTNER_URL,
            retries=2,
            send_kwargs={"proxies": {"https": PARTNER_PROXY}},
        )

        assert response.status_code == 200
        assert len(adapter.calls) == 2

        pinned = adapter.calls[0].request._identity_commitment
        assert isinstance(pinned, IdentityCommitment)
        assert pinned.generation == 1
        assert pinned.cert is h1
        assert pinned.identity_name == "partner-service"

        for call in adapter.calls:
            # Retries reuse the source bound at commitment time.
            assert call.cert is h1
            assert call.cert is not h2
            assert call.proxies is not None
            assert call.proxies["https"] == PARTNER_PROXY

        # The retry copy carries the very same pinned commitment object.
        assert adapter.calls[1].request._identity_commitment is pinned
        assert adapter.calls[1].request is not adapter.calls[0].request

        # A fresh approved round after the reload commits to generation 2
        # and therefore uses the new bound source.
        adapter._failures_left = 0
        adapter.on_send = None
        second = gateway.request(
            "partner",
            "GET",
            PARTNER_URL,
            send_kwargs={"proxies": {"https": PARTNER_PROXY}},
        )
        assert second.status_code == 200
        later_call = adapter.calls[-1]
        assert later_call.cert is h2
        assert later_call.request._identity_commitment.generation == 2
        assert later_call.request._identity_commitment.cert is h2

    def test_redirect_hops_keep_pinned_commitment_and_source(self) -> None:
        world = build_world()
        world.adapter.redirect_to = f"{PARTNER_ORIGIN}/next"

        response = world.gateway.request(
            "partner",
            "GET",
            PARTNER_URL,
            send_kwargs={"proxies": {"https": PARTNER_PROXY}},
        )

        assert response.status_code == 200
        assert len(world.adapter.calls) == 2
        pinned = world.adapter.calls[0].request._identity_commitment
        for call in world.adapter.calls:
            assert call.cert is world.partner_handle
            assert call.request._identity_commitment is pinned

    def test_redirect_off_bound_source_is_rejected_before_second_adapter_call(
        self,
    ) -> None:
        world = build_world()
        world.adapter.redirect_to = "https://evil.example.com/redirect"

        with pytest.raises(ChannelTargetError):
            world.gateway.request(
                "partner",
                "GET",
                PARTNER_URL,
                send_kwargs={"proxies": {"https": PARTNER_PROXY}},
            )

        assert len(world.adapter.calls) == 1
        assert world.adapter.calls[0].cert is world.partner_handle

    def test_concurrent_public_rounds_during_config_reloads(self) -> None:
        handle = CertHandle("partner-cert-stable", source=PARTNER_ORIGIN)
        registry = ChannelRegistry([partner_channel(handle), public_channel()])
        session = requests.Session()
        session.trust_env = False
        session.cert = handle
        adapter = RecordingAdapter()
        session.mount("https://", adapter)
        gateway = ChannelGateway(session, registry)

        errors: list[BaseException] = []

        def worker(index: int) -> None:
            try:
                gateway.get("public", f"{PUBLIC_ORIGIN}/t{index}")
            except BaseException as exc:  # pragma: no cover - asserted below
                errors.append(exc)

        stop_reloader = threading.Event()

        def reloader() -> None:
            counter = 0
            while not stop_reloader.is_set():
                rotated = CertHandle(f"partner-cert-{counter}")
                counter += 1
                registry.replace([partner_channel(rotated), public_channel()])

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        reload_thread = threading.Thread(target=reloader)
        reload_thread.start()
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        stop_reloader.set()
        reload_thread.join()

        assert errors == []
        assert len(adapter.calls) == 8
        for call in adapter.calls:
            assert call.cert is None


class TestRetryExceptionSemantics:
    def test_non_retryable_commitment_error_is_not_retried(self) -> None:
        world = build_world()
        with pytest.raises(IdentityCommitmentError):
            world.gateway.request("partner", "GET", PARTNER_URL, retries=3)
        assert world.adapter.calls == []

    def test_exhausted_retries_raise_last_error(self) -> None:
        adapter = RecordingAdapter(fail_times=5)
        world = build_world(adapter=adapter)
        with pytest.raises(requests.exceptions.ConnectionError):
            world.gateway.get("public", PUBLIC_URL, retries=2)
        # One initial attempt plus two retries, all recorded.
        assert len(adapter.calls) == 3
