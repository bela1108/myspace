"""Offline tests for the Session merge audit.

These tests never touch the network: a single RecordingAdapter fake is
mounted on each Session and records the exact adapter arguments. The
headline scenario sends both verify=False and an omitted verify through that
same adapter and checks that the audit report lines up with the two recorded
argument lists while keeping paths/credentials redacted.
"""

from __future__ import annotations

import json

import pytest

import requests
from requests.session_audit import (
    EXPLICIT_REVOCATION,
    INHERITED_ENVIRONMENT,
    INHERITED_SESSION,
    LEGACY_UNRESOLVED,
    RecordingAdapter,
    SessionMergeAudit,
    audited_session,
    fingerprint_value,
    redact_cert,
    redact_verify,
    safe_audit_url,
)

AUDIT_URL = "https://session-audit.invalid/secure"

SECRET_CA_BUNDLE = "/sentinel/ca-bundle-REQUESTS_CA_BUNDLE.pem"
SECRET_CURL_BUNDLE = "/sentinel/curl-ca-bundle.pem"
SECRET_CERT = "/sentinel/client-cert.pem"
SECRET_KEY = "/sentinel/client-key.pem"
PROXY_WITH_CREDENTIALS = "http://proxy-user:proxy-pass@proxy.example.internal:8443"


@pytest.fixture
def audit_stack(monkeypatch):
    # Deterministic environment: no ambient CA bundle may influence the
    # inheritance assertions.
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    monkeypatch.delenv("CURL_CA_BUNDLE", raising=False)

    session = requests.Session()
    adapter = RecordingAdapter()
    audit = SessionMergeAudit(session, adapter=adapter)
    audit.attach()
    try:
        yield audit
    finally:
        audit.detach()
        session.close()


def test_false_and_omitted_share_one_fake_adapter_and_match_args(audit_stack):
    audit = audit_stack
    session = audit.session
    adapter = audit.adapter

    # The audit mounted its one and only fake adapter for the URL scheme.
    assert session.get_adapter(AUDIT_URL) is adapter

    revoked_response = session.get(AUDIT_URL, verify=False)
    inherited_response = session.get(AUDIT_URL)  # verify deliberately omitted

    assert revoked_response.status_code == 200
    assert inherited_response.status_code == 200

    # Both argument sets were delivered to the SAME fake adapter, in order.
    assert adapter.call_count == 2
    false_call, omitted_call = adapter.calls
    assert false_call.seq == 1
    assert omitted_call.seq == 2
    assert false_call.kwargs["verify"] is False
    assert omitted_call.kwargs["verify"] is True  # Session.verify default

    report = audit.report()
    # The report is plain JSON data (no raw objects / tuples / secrets).
    json.dumps(report, allow_nan=False)

    entries = report["entries"]
    assert [entry["adapter_seq"] for entry in entries] == [1, 2]
    false_entry, omitted_entry = entries

    # First call: explicit revocation at the call boundary.
    assert false_entry["provenance"] == EXPLICIT_REVOCATION
    assert false_entry["kind"] == "session_request"
    assert false_entry["caller"]["verify_present"] is True
    assert false_entry["caller"]["verify"]["kind"] == "boolean"
    assert false_entry["caller"]["verify"]["value"] is False
    assert false_entry["resolution"]["verify"]["reason"] == "caller_passed_verify_false"
    assert false_entry["resolution"]["verify"]["verification_enabled"] is False
    assert false_entry["adapter_calls"][0]["kwargs"]["verify"]["value"] is False
    assert false_entry["reconciliation"]["verify_merge_matches_adapter"] is True
    assert false_entry["warnings"] == []

    # Second call: verify omitted -> inherited Session default (True).
    assert omitted_entry["provenance"] == INHERITED_SESSION
    assert omitted_entry["caller"]["verify_present"] is False
    assert omitted_entry["caller"]["verify"]["kind"] == "omitted"
    assert omitted_entry["resolution"]["verify"]["reason"] == "session_verify_default_true"
    assert omitted_entry["resolution"]["verify"]["source"] == "session.verify"
    assert omitted_entry["resolution"]["verify"]["verification_enabled"] is True
    assert omitted_entry["adapter_calls"][0]["kwargs"]["verify"]["value"] is True
    assert omitted_entry["reconciliation"]["verify_merge_matches_adapter"] is True

    # The audit output can be joined back to the two raw adapter argument
    # lists recorded by the shared fake adapter.
    pairings = audit.pairings()
    assert [(entry["trace_id"], invocation.seq) for entry, invocation in pairings] == [
        ("trace-001", 1),
        ("trace-002", 2),
    ]
    paired_by_seq = {
        invocation.seq: invocation for _entry, invocation in pairings
    }
    assert paired_by_seq[1].kwargs["verify"] is False
    assert paired_by_seq[2].kwargs["verify"] is True
    for entry, invocation in pairings:
        assert (
            entry["adapter_calls"][0]["kwargs"]["verify"]
            == redact_verify(invocation.kwargs["verify"])
        )

    assert report["summary"]["by_provenance"] == {
        EXPLICIT_REVOCATION: 1,
        INHERITED_SESSION: 1,
    }
    assert report["summary"]["adapter_call_count"] == 2
    assert report["summary"]["traced_entry_count"] == 2
    assert report["summary"]["legacy_unresolved_count"] == 0
    assert report["summary"]["verification_disabled_trace_ids"] == ["trace-001"]
    assert any(
        finding["code"] == "explicit_verification_revoked" for finding in report["findings"]
    )


def test_environment_bundle_provenance_and_full_redaction(monkeypatch, audit_stack):
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", SECRET_CA_BUNDLE)
    monkeypatch.setenv("CURL_CA_BUNDLE", SECRET_CURL_BUNDLE)

    audit = audit_stack
    session = audit.session
    adapter = audit.adapter

    session.get(AUDIT_URL)  # omitted verify -> REQUESTS_CA_BUNDLE wins
    session.get(
        AUDIT_URL,
        cert=(SECRET_CERT, SECRET_KEY),
        proxies={"https": PROXY_WITH_CREDENTIALS},
    )
    session.get(AUDIT_URL, verify=True)  # explicit True is still env-overridden

    encoded = audit.to_json()
    for secret in (
        SECRET_CA_BUNDLE,
        SECRET_CURL_BUNDLE,
        SECRET_CERT,
        SECRET_KEY,
        "proxy-user",
        "proxy-pass",
        "proxy.example.internal",
    ):
        assert secret not in encoded, f"audit report leaked secret fragment: {secret!r}"

    report = audit.report()
    entries_by_seq = {entry["adapter_seq"]: entry for entry in report["entries"]}

    env_entry = entries_by_seq[1]
    assert env_entry["provenance"] == INHERITED_ENVIRONMENT
    assert env_entry["resolution"]["verify"]["reason"] == (
        "environment_bundle:REQUESTS_CA_BUNDLE"
    )
    merge_stage = env_entry["merge_stages"][0]
    assert merge_stage["environment"]["effective_variable"] == "REQUESTS_CA_BUNDLE"
    assert merge_stage["environment"]["variables"]["CURL_CA_BUNDLE"]["nonempty"] is True

    verify_view = env_entry["adapter_calls"][0]["kwargs"]["verify"]
    assert verify_view["kind"] == "ca_bundle_path"
    assert verify_view["redacted"] is True
    assert verify_view["fingerprint"] == fingerprint_value(SECRET_CA_BUNDLE)
    # The fake adapter still holds the raw argument; the report joins via the
    # fingerprint without embedding the path.
    assert adapter.calls[0].kwargs["verify"] == SECRET_CA_BUNDLE
    assert verify_view["fingerprint"] == redact_verify(adapter.calls[0].kwargs["verify"])[
        "fingerprint"
    ]

    cert_entry = entries_by_seq[2]
    cert_view = cert_entry["adapter_calls"][0]["kwargs"]["cert"]
    assert cert_view["kind"] == "client_cert_pair"
    assert cert_view["redacted"] is True
    assert cert_view["components"] == ["cert", "key"]
    assert "fingerprint" in cert_view
    proxy_view = cert_entry["adapter_calls"][0]["kwargs"]["proxies"]
    assert proxy_view["kind"] == "mapping"
    assert proxy_view["scheme_keys"] == ["https"]

    explicit_true_entry = entries_by_seq[3]
    assert explicit_true_entry["caller"]["verify_present"] is True
    assert explicit_true_entry["caller"]["verify"]["value"] is True
    # requests' env branch also fires for verify=True, so the effective value
    # is still the environment bundle.
    assert explicit_true_entry["provenance"] == INHERITED_ENVIRONMENT

    assert report["summary"]["environment_sourced_trace_ids"] == [
        "trace-001",
        "trace-002",
        "trace-003",
    ]
    env_findings = [finding for finding in report["findings"] if finding["code"] == "environment_ca_bundle"]
    assert len(env_findings) == 3
    assert "REQUESTS_CA_BUNDLE" in env_findings[0]["message_zh"]


def test_explicit_none_is_recorded_as_present_but_inherits(audit_stack):
    audit = audit_stack
    session = audit.session
    adapter = audit.adapter

    session.request("GET", AUDIT_URL, verify=None)

    entry = audit.report()["entries"][0]
    assert entry["caller"]["verify_present"] is True
    assert entry["caller"]["verify"]["kind"] == "null"
    assert entry["caller"]["verify"]["value"] is None
    # Explicit None behaves like omission in the merge and inherits True.
    assert entry["provenance"] == INHERITED_SESSION
    assert adapter.calls[0].kwargs["verify"] is True


def test_session_level_false_is_inherited_revocation(audit_stack):
    audit = audit_stack
    session = audit.session
    adapter = audit.adapter

    session.verify = False
    session.get(AUDIT_URL)  # omitted at the call site

    report = audit.report()
    entry = report["entries"][0]
    assert entry["provenance"] == INHERITED_SESSION
    assert entry["resolution"]["verify"]["reason"] == "session_verify_false"
    assert entry["resolution"]["verify"]["verification_enabled"] is False
    assert adapter.calls[0].kwargs["verify"] is False
    assert report["summary"]["verification_disabled_trace_ids"] == ["trace-001"]
    assert any(
        finding["code"] == "session_level_verification_revoked"
        for finding in report["findings"]
    )


def test_direct_adapter_call_is_legacy_unresolved_and_send_is_attributed(audit_stack):
    audit = audit_stack
    session = audit.session
    adapter = audit.adapter

    session.get(AUDIT_URL, verify=False)  # traced request -> adapter seq 1

    # Legacy integration path: call the fake adapter directly with a prepared
    # request, bypassing Session.request / merge_environment_settings.
    legacy_prepared = requests.Request("GET", AUDIT_URL).prepare()
    adapter.send(
        legacy_prepared,
        verify=None,
        cert=None,
        proxies={},
        stream=False,
        timeout=None,
    )  # adapter seq 2, no trace

    report = audit.report()
    assert report["summary"]["adapter_call_count"] == 2
    assert report["summary"]["legacy_unresolved_count"] == 1
    legacy_entry = next(entry for entry in report["entries"] if entry["kind"] == "legacy_adapter")
    assert legacy_entry["provenance"] == LEGACY_UNRESOLVED
    assert legacy_entry["adapter_seq"] == 2
    assert legacy_entry["resolution"]["verify"]["reason"] == (
        "adapter_call_without_preparation_trace"
    )
    assert legacy_entry["resolution"]["verify"]["effective"]["kind"] == "null"
    assert any(
        finding["code"] == "legacy_call_source_unknown" for finding in report["findings"]
    )

    # A direct Session.send(prepared) still passes through the instrumented
    # send boundary and is attributable to Session inheritance.
    send_prepared = requests.Request("GET", AUDIT_URL).prepare()
    session.send(send_prepared)  # adapter seq 3

    updated = audit.report()
    send_entry = next(entry for entry in updated["entries"] if entry["kind"] == "session_send")
    assert send_entry["adapter_seq"] == 3
    assert send_entry["provenance"] == INHERITED_SESSION
    assert send_entry["resolution"]["verify"]["reason"] == "session_verify_default_true"
    assert adapter.calls[2].kwargs["verify"] is True
    assert updated["summary"]["legacy_unresolved_count"] == 1


def test_audited_session_context_manager_delivers_pair():
    with audited_session() as (session, audit, adapter):
        assert isinstance(adapter, RecordingAdapter)
        session.get(AUDIT_URL, verify=False)
        session.get(AUDIT_URL)  # omitted
        assert adapter.call_count == 2
        raw_verify = [call.kwargs["verify"] for call in adapter.calls]
        assert raw_verify == [False, True]

    report = audit.report()
    assert report["summary"]["by_provenance"] == {
        EXPLICIT_REVOCATION: 1,
        INHERITED_SESSION: 1,
    }
    assert [entry["adapter_seq"] for entry in report["entries"]] == [1, 2]


def test_recording_adapter_is_usable_standalone_offline():
    session = requests.Session()
    adapter = RecordingAdapter(headers={"X-Audit": "1"})
    session.mount("https://", adapter)
    try:
        response = session.get(AUDIT_URL)
        assert response.status_code == 200
        assert response.headers["X-Audit"] == "1"
        assert adapter.call_count == 1
        assert adapter.calls[0].kwargs["verify"] is True
        assert adapter.kwargs_list()[0]["stream"] is False
    finally:
        session.close()


def test_redaction_helpers_keep_booleans_and_hide_material():
    assert redact_verify(False) == {
        "option": "verify",
        "provided": True,
        "kind": "boolean",
        "value": False,
    }
    assert redact_verify(True)["value"] is True

    path_descriptor = redact_verify("/etc/secret/ca-bundle.pem")
    assert path_descriptor["kind"] == "ca_bundle_path"
    assert path_descriptor["redacted"] is True
    assert "/etc/secret" not in json.dumps(path_descriptor)
    assert path_descriptor["fingerprint"] == fingerprint_value("/etc/secret/ca-bundle.pem")
    assert redact_verify("/ca-a.pem")["fingerprint"] != redact_verify("/ca-b.pem")["fingerprint"]

    cert_descriptor = redact_cert((SECRET_CERT, SECRET_KEY))
    assert cert_descriptor["kind"] == "client_cert_pair"
    assert cert_descriptor["redacted"] is True
    assert SECRET_CERT not in json.dumps(cert_descriptor)
    assert SECRET_KEY not in json.dumps(cert_descriptor)

    assert (
        safe_audit_url("https://user:pass@host.example:8443/path?token=x#fragment")
        == "https://host.example:8443/path"
    )
    assert safe_audit_url("https://host.example/path") == "https://host.example/path"


def test_public_audit_api_is_exported_from_requests():
    assert requests.SessionMergeAudit is SessionMergeAudit
    assert requests.RecordingAdapter is RecordingAdapter
    assert requests.EXPLICIT_REVOCATION == EXPLICIT_REVOCATION
    assert requests.INHERITED_ENVIRONMENT == INHERITED_ENVIRONMENT
    assert requests.LEGACY_UNRESOLVED == LEGACY_UNRESOLVED
