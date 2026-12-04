"""Tests for explicit credential-identity binding on a Session."""

import pickle

import pytest

import requests
from requests import Identity, Session
from requests.adapters import BaseAdapter
from requests.exceptions import (
    IdentityError,
    IdentityExpiredError,
    IdentityMismatchError,
    IdentityReuseError,
)


class FakeClock:
    """Controllable stand-in for the session clock."""

    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


class RecordingAdapter(BaseAdapter):
    """Adapter that records every request it is asked to send.

    Optionally returns a redirect on the first call. ``after_hop`` runs after
    a redirect response is produced, allowing a test to rotate credentials or
    advance the clock between hops.
    """

    def __init__(self, redirect_to=None, after_hop=None):
        self.redirect_to = redirect_to
        self.after_hop = after_hop
        self.calls = []

    def send(self, request, **kwargs):
        self.calls.append(request)
        response = requests.Response()
        response.url = request.url
        response.request = request
        response._content = b"ok"
        if self.redirect_to is not None:
            response.status_code = 302
            response.headers["Location"] = self.redirect_to
            self.redirect_to = None
            if self.after_hop is not None:
                self.after_hop()
        else:
            response.status_code = 200
        response.raw = _FakeRaw()
        return response

    def close(self):
        pass


class _FakeRaw:
    def release_conn(self):
        return None


def make_session(identity=None, redirect_to=None, after_hop=None, now=1000.0):
    clock = FakeClock(now)
    session = Session()
    session.clock = clock
    if identity is not None:
        session.identity = identity
    adapter = RecordingAdapter(redirect_to=redirect_to, after_hop=after_hop)
    session.mount("https://", adapter)
    return session, clock, adapter


def prepared(session, path="/", **kwargs):
    return session.prepare_request(
        requests.Request("GET", f"https://example.com{path}", **kwargs)
    )


class TestIdentityModel:
    def test_identity_without_expiry_never_expires(self):
        identity = Identity("vendor-a")
        assert identity.expires_at is None
        assert identity.is_expired(10**12) is False

    def test_identity_expiry_boundary(self):
        identity = Identity("vendor-a", expires_at=1500.0)
        assert identity.is_expired(1499.999) is False
        assert identity.is_expired(1500.0) is True

    def test_identity_equality_uses_name_and_expiry(self):
        assert Identity("a", 1.0) == Identity("a", 1.0)
        assert Identity("a", 1.0) != Identity("a", 2.0)
        assert Identity("a", 1.0) != Identity("b", 1.0)
        assert hash(Identity("a", 1.0)) == hash(Identity("a", 1.0))


class TestBindingPreparation:
    def test_prepare_records_identity_snapshot(self):
        session, clock, _ = make_session(
            Identity("vendor-a", expires_at=1500.0), now=1000.0
        )
        prep = prepared(session)
        binding = prep._identity_binding
        assert binding is not None
        assert binding.identity_name == "vendor-a"
        assert binding.expires_at == 1500.0
        assert binding.prepared_at == 1000.0
        assert binding.sent is False

    def test_legacy_session_prepares_unbound_request(self):
        session, _, _ = make_session()
        prep = prepared(session)
        assert prep._identity_binding is None

    def test_removing_identity_restores_legacy_behaviour(self):
        session, _, _ = make_session(Identity("vendor-a"))
        session.identity = None
        assert prepared(session)._identity_binding is None

    def test_explicit_per_request_auth_is_not_bound(self):
        session, clock, adapter = make_session(Identity("vendor-a"))
        prep = prepared(session, auth=("user", "pass"))
        assert prep._identity_binding is None

        # Even with an expired/rotated identity, explicit auth follows its
        # own lifecycle and is delivered normally.
        clock.now = 9999.0
        session.identity = Identity("vendor-b")
        response = session.send(prep)
        assert response.status_code == 200
        assert len(adapter.calls) == 1
        assert adapter.calls[0].headers["Authorization"].startswith("Basic ")

    def test_rotating_identity_after_prepare_does_not_mutate_binding(self):
        session, _, _ = make_session(Identity("vendor-a", expires_at=1500.0))
        prep = prepared(session)
        session.identity = Identity("vendor-b", expires_at=2000.0)
        assert prep._identity_binding.identity_name == "vendor-a"
        assert prep._identity_binding.expires_at == 1500.0


class TestSendVerification:
    def test_matching_identity_is_sent_and_marked(self):
        session, clock, adapter = make_session(
            Identity("vendor-a", expires_at=1500.0)
        )
        prep = prepared(session)
        clock.now = 1200.0

        response = session.send(prep)

        assert response.status_code == 200
        assert len(adapter.calls) == 1
        assert prep._identity_binding.sent is True

    def test_expired_credentials_are_rejected_before_adapter(self):
        session, clock, adapter = make_session(
            Identity("vendor-a", expires_at=1500.0), now=1000.0
        )
        prep = prepared(session)

        # Move the fake clock past the credential's expiry.
        clock.now = 1600.0
        with pytest.raises(IdentityExpiredError) as excinfo:
            session.send(prep)

        assert excinfo.value.request is prep
        assert adapter.calls == []  # the adapter never receives the request
        assert prep._identity_binding.sent is False

    def test_identity_mismatch_is_rejected_before_adapter(self):
        session, _, adapter = make_session(Identity("vendor-a"))
        prep = prepared(session)
        session.identity = Identity("vendor-b")

        with pytest.raises(IdentityMismatchError):
            session.send(prep)
        assert adapter.calls == []

    def test_identity_removed_before_send_is_a_mismatch(self):
        session, _, _ = make_session(Identity("vendor-a"))
        prep = prepared(session)
        session.identity = None
        with pytest.raises(IdentityMismatchError):
            session.send(prep)

    def test_active_identity_expiry_also_blocks_send(self):
        session, clock, adapter = make_session(
            Identity("vendor-a", expires_at=1500.0)
        )
        prep = prepared(session)
        # A new credential object with the same name but an already-passed
        # expiry must not be used to transmit the prepared request.
        session.identity = Identity("vendor-a", expires_at=1100.0)
        clock.now = 1200.0
        with pytest.raises(IdentityExpiredError):
            session.send(prep)
        assert adapter.calls == []

    def test_all_identity_errors_share_base_class(self):
        for error in (
            IdentityExpiredError,
            IdentityMismatchError,
            IdentityReuseError,
        ):
            assert issubclass(error, IdentityError)
            assert issubclass(error, requests.RequestException)


class TestResendLifecycle:
    def test_resending_bound_request_is_rejected(self):
        session, clock, adapter = make_session(Identity("vendor-a"))
        prep = prepared(session)
        session.send(prep)

        clock.now = 5000.0
        with pytest.raises(IdentityReuseError):
            session.send(prep)
        # Only the first transmission ever reached the adapter.
        assert len(adapter.calls) == 1

    def test_legacy_request_can_still_be_resent(self):
        session, _, adapter = make_session()
        prep = prepared(session)
        session.send(prep)
        session.send(prep)
        assert len(adapter.calls) == 2

    def test_explicit_auth_request_can_be_resent(self):
        session, _, adapter = make_session(Identity("vendor-a"))
        prep = prepared(session, auth=("u", "p"))
        session.send(prep)
        session.send(prep)
        assert len(adapter.calls) == 2


class TestRedirectLifecycle:
    def test_redirect_carries_binding_with_fresh_single_use_marker(self):
        session, clock, adapter = make_session(
            Identity("vendor-a", expires_at=3000.0),
            redirect_to="https://example.com/next",
        )
        prep = prepared(session)
        response = session.send(prep)

        assert response.status_code == 200
        assert len(adapter.calls) == 2
        assert all(call._identity_binding is not None for call in adapter.calls)
        assert all(call._identity_binding.sent for call in adapter.calls)
        # The hop bindings are distinct objects; the original stays single-use.
        assert (
            adapter.calls[0]._identity_binding
            is not adapter.calls[1]._identity_binding
        )
        assert adapter.calls[1]._identity_binding.identity_name == "vendor-a"
        with pytest.raises(IdentityReuseError):
            session.send(prep)

    def test_redirect_blocked_when_credentials_expire_between_hops(self):
        clock = FakeClock(1000.0)
        session, clock, adapter = make_session(
            Identity("vendor-a", expires_at=1500.0),
            redirect_to="https://example.com/next",
            after_hop=lambda: setattr(clock, "now", 1600.0),
            now=1000.0,
        )
        prep = prepared(session)
        with pytest.raises(IdentityExpiredError):
            session.send(prep)
        # First hop delivered, redirect hop was refused before the adapter.
        assert len(adapter.calls) == 1

    def test_redirect_blocked_when_identity_rotates_between_hops(self):
        def rotate():
            session.identity = Identity("vendor-b")

        session, clock, adapter = make_session(
            Identity("vendor-a"),
            redirect_to="https://example.com/next",
            after_hop=rotate,
        )
        prep = prepared(session)
        with pytest.raises(IdentityMismatchError):
            session.send(prep)
        assert len(adapter.calls) == 1

    def test_redirect_of_unbound_request_keeps_legacy_behaviour(self):
        session, _, adapter = make_session(
            redirect_to="https://example.com/next"
        )
        prep = prepared(session)
        response = session.send(prep)
        assert response.status_code == 200
        assert len(adapter.calls) == 2
        assert all(call._identity_binding is None for call in adapter.calls)

    def test_redirect_of_explicit_auth_request_stays_unbound(self):
        session, _, adapter = make_session(
            Identity("vendor-a"),
            redirect_to="https://example.com/next",
        )
        prep = prepared(session, auth=("user", "pass"))
        response = session.send(prep)
        assert response.status_code == 200
        assert len(adapter.calls) == 2
        assert all(call._identity_binding is None for call in adapter.calls)

    def test_deferred_redirect_request_carries_fresh_binding(self):
        session, clock, adapter = make_session(
            Identity("vendor-a", expires_at=3000.0),
            redirect_to="https://example.com/next",
        )
        prep = prepared(session)
        response = session.send(prep, allow_redirects=False)

        next_request = response.next
        assert next_request is not None
        assert next_request._identity_binding is not None
        assert next_request._identity_binding.identity_name == "vendor-a"
        assert next_request._identity_binding.sent is False
        # Only the original hop has reached the adapter so far.
        assert len(adapter.calls) == 1


class TestSerialization:
    def test_bound_prepared_request_round_trips_pickle(self):
        session, clock, _ = make_session(
            Identity("vendor-a", expires_at=1500.0), now=1000.0
        )
        prep = prepared(session)
        restored = pickle.loads(pickle.dumps(prep))
        binding = restored._identity_binding
        assert binding.identity_name == "vendor-a"
        assert binding.expires_at == 1500.0
        assert binding.prepared_at == 1000.0
        assert binding.sent is False

    def test_session_pickle_preserves_identity_and_restores_clock(self):
        session, clock, _ = make_session(Identity("vendor-a"))
        restored = pickle.loads(pickle.dumps(session))
        assert restored.identity == Identity("vendor-a")
        assert callable(restored.clock)

    def test_unbound_prepared_request_remains_pickleable(self):
        session, _, _ = make_session()
        prep = prepared(session)
        restored = pickle.loads(pickle.dumps(prep))
        assert restored._identity_binding is None
