"""Integration tests for examples/approval_elevation.

The example lives outside the packaged werkzeug tree, so the example
directory is added to sys.path before importing its modules.  All HTTP
behavior is exercised through werkzeug.test.Client against the real WSGI
application; the reusable toolkit is also tested directly.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qs
from urllib.parse import urlparse

from werkzeug.test import Client

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_DIR = REPO_ROOT / "examples" / "approval_elevation"
if str(EXAMPLE_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLE_DIR))

import approval_app  # noqa: E402
import approval_kit as kit  # noqa: E402


def make_client() -> tuple[Client, approval_app.ApprovalElevationApp]:
    app = approval_app.ApprovalElevationApp()
    return Client(app), app


def sso_visitor(client: Client, principal: str) -> str:
    response = client.get(f"/auth/sso-callback?principal={principal}")
    assert response.status_code == 303
    assert response.headers["Location"] == "/visitor/home"
    cookie = client.get_cookie(kit.COOKIE_NAME)
    assert cookie is not None
    return cookie.value


def complete_two_step_approval(
    client: Client,
    principal: str = "alice",
    *,
    approver1: str = "lead.wang",
    approver2: str = "security.chen",
) -> tuple[str, str]:
    """Run request + two approvals; return (sid, one-time ticket token)."""
    sid = sso_visitor(client, principal)
    requested = client.post("/elevation/request")
    assert requested.status_code == 303
    case_id = requested.headers["Location"].rsplit("/", 1)[-1]

    first = client.post(
        f"/approvals/{case_id}/steps/1",
        data={"approver": approver1, "decision": "approved", "comment": "step one"},
    )
    assert first.status_code == 303
    assert first.headers["Location"] == f"/approvals/{case_id}"

    second = client.post(
        f"/approvals/{case_id}/steps/2",
        data={"approver": approver2, "decision": "approved", "comment": "step two"},
    )
    assert second.status_code == 303
    location = second.headers["Location"]
    assert location.startswith("/auth/elevate?ticket=")
    token = parse_qs(urlparse(location).query)["ticket"][0]
    return sid, token


def test_legal_two_step_elevation_writes_real_generations() -> None:
    client, app = make_client()
    sid, token = complete_two_step_approval(client, "alice")

    state = app.sessions.get(sid)
    assert state is not None
    assert state.role == kit.ROLE_VISITOR
    assert state.generation == 3
    assert state.approval_steps == 2

    elevated = client.get(f"/auth/elevate?ticket={token}")
    assert elevated.status_code == 303
    assert elevated.headers["Location"] == "/console"

    state = app.sessions.get(sid)
    assert state is not None
    assert state.role == kit.ROLE_ELEVATED
    assert state.generation == 4
    assert state.elevated_at is not None

    session_payload = client.get("/api/session").get_json()
    assert session_payload["ok"] is True
    assert session_payload["session_id"] == sid
    assert session_payload["session_short"] == sid[-8:]
    assert session_payload["principal"] == "alice"
    assert session_payload["role"] == "elevated"
    assert session_payload["generation"] == 4
    assert session_payload["approval_steps"] == 2
    assert session_payload["approval_status"] == "approved"

    console = client.get("/console")
    assert console.status_code == 200
    assert "alice" in console.text
    assert "lead.wang" in console.text
    assert "security.chen" in console.text

    home = client.get("/visitor/home")
    assert home.status_code == 200
    assert "generation=4" in home.text


def test_old_proof_replay_is_rejected_and_generation_frozen() -> None:
    client, app = make_client()
    sid, token = complete_two_step_approval(client, "alice")
    assert client.get(f"/auth/elevate?ticket={token}").status_code == 303
    assert app.sessions.get(sid).generation == 4

    replay = client.get(
        f"/auth/elevate?ticket={token}", headers={"Accept": "application/json"}
    )
    assert replay.status_code == 403
    body = replay.get_json()
    assert body["reason"] == kit.REASON_PROOF_REPLAYED

    state = app.sessions.get(sid)
    assert state is not None
    assert state.generation == 4
    assert state.role == kit.ROLE_ELEVATED

    replay_events = app.audit.for_reason(kit.REASON_PROOF_REPLAYED)
    assert len(replay_events) == 1
    assert replay_events[0].generation == 4
    assert replay_events[0].session_id == sid

    assert client.get("/visitor/home").status_code == 200
    assert client.get("/visitor/board").status_code == 200
    assert client.get("/console").status_code == 200


def test_proof_cannot_be_reused_by_another_session() -> None:
    bob_client, app = make_client()
    bob_sid, bob_token = complete_two_step_approval(bob_client, "bob")

    carol_client = Client(app)
    carol_sid = sso_visitor(carol_client, "carol")

    cross = carol_client.get(
        f"/auth/elevate?ticket={bob_token}",
        headers={"Accept": "application/json"},
    )
    assert cross.status_code == 403
    assert cross.get_json()["reason"] == kit.REASON_PROOF_SESSION_MISMATCH

    carol_state = app.sessions.get(carol_sid)
    assert carol_state is not None
    assert carol_state.role == kit.ROLE_VISITOR
    assert carol_state.generation == 1

    board = carol_client.get("/visitor/board")
    assert board.status_code == 200
    assert "访客公告板" in board.text

    console = carol_client.get("/console")
    assert console.status_code == 403
    assert kit.REASON_ELEVATED_REQUIRED in console.text

    ticket_payload = app.workflow.ticket_signer.verify(bob_token, kind=kit.TICKET_KIND)
    proof = app.workflow.proofs.get(ticket_payload["ticket_id"])
    assert proof is not None
    assert proof.consumed is False

    # The bound session can still consume its own proof after the attack.
    legal = bob_client.get(f"/auth/elevate?ticket={bob_token}")
    assert legal.status_code == 303
    assert legal.headers["Location"] == "/console"
    bob_state = app.sessions.get(bob_sid)
    assert bob_state is not None
    assert bob_state.role == kit.ROLE_ELEVATED
    assert bob_state.generation == 4


def test_silent_cookie_drop_audits_sufficient_reason() -> None:
    dana_client, app = make_client()
    dana_sid, token = complete_two_step_approval(dana_client, "dana")

    dropped = Client(app, use_cookies=False)
    denied = dropped.get(
        f"/auth/elevate?ticket={token}",
        headers={"Accept": "application/json"},
    )
    assert denied.status_code == 403
    body = denied.get_json()
    assert body["reason"] == kit.REASON_SESSION_COOKIE_MISSING

    events = app.audit.for_reason(kit.REASON_SESSION_COOKIE_MISSING)
    assert events, "cookie loss must produce an audit event"
    detail = events[-1].detail
    assert kit.COOKIE_NAME in detail
    assert "静默丢弃" in detail
    assert dana_sid[-8:] in detail

    payload = app.workflow.ticket_signer.verify(token, kind=kit.TICKET_KIND)
    proof = app.workflow.proofs.get(payload["ticket_id"])
    assert proof is not None
    assert proof.consumed is False

    # The real browser profile still has the cookie: visitor scope works and
    # the same proof can be consumed once the cookie is present.
    assert dana_client.get("/visitor/home").status_code == 200
    ok = dana_client.get(f"/auth/elevate?ticket={token}")
    assert ok.status_code == 303
    dana_state = app.sessions.get(dana_sid)
    assert dana_state is not None
    assert dana_state.role == kit.ROLE_ELEVATED
    assert dana_state.generation == 4


def test_attribution_is_preserved_across_the_two_paths() -> None:
    client, app = make_client()
    sid, token = complete_two_step_approval(client, "alice")
    state_before = app.sessions.get(sid)
    assert state_before is not None
    case_id = state_before.case_id
    assert case_id is not None

    case_page = client.get(f"/approvals/{case_id}")
    assert case_page.status_code == 200
    assert "审批主体归属" in case_page.text
    assert "alice" in case_page.text
    assert "lead.wang" in case_page.text
    assert "security.chen" in case_page.text

    payload = app.workflow.ticket_signer.verify(token, kind=kit.TICKET_KIND)
    assert payload["subject"] == "alice"
    assert payload["session_id"] == sid
    assert payload["case_id"] == case_id

    case = app.approvals.get_case(case_id)
    assert case is not None
    assert case.subject == "alice"
    assert case.session_id == sid
    assert [result.approver for result in case.results.values()] == [
        "lead.wang",
        "security.chen",
    ]
    assert all(result.subject == "alice" for result in case.results.values())

    assert client.get(f"/auth/elevate?ticket={token}").status_code == 303
    elevated = [
        event for event in app.audit.events if event.stage == "session_elevated"
    ]
    assert len(elevated) == 1
    assert elevated[0].principal == "alice"
    assert elevated[0].session_id == sid
    assert elevated[0].generation == 4


def test_rejected_approval_keeps_visitor_scope() -> None:
    client, app = make_client()
    sid = sso_visitor(client, "erin")
    requested = client.post("/elevation/request")
    case_id = requested.headers["Location"].rsplit("/", 1)[-1]

    first = client.post(
        f"/approvals/{case_id}/steps/1",
        data={"approver": "lead.wang", "decision": "approved", "comment": "ok"},
    )
    assert first.status_code == 303

    rejected = client.post(
        f"/approvals/{case_id}/steps/2",
        data={
            "approver": "security.chen",
            "decision": "rejected",
            "comment": "材料不足",
        },
    )
    assert rejected.status_code == 303
    assert rejected.headers["Location"] == f"/approvals/{case_id}"

    state = app.sessions.get(sid)
    assert state is not None
    assert state.role == kit.ROLE_VISITOR
    assert state.approval_status == "rejected"
    assert state.generation == 3

    assert client.get("/visitor/home").status_code == 200
    assert client.get("/visitor/board").status_code == 200
    assert client.get("/console").status_code == 403
    assert app.audit.for_reason("approval_rejected")


def test_approval_step_order_and_duplicates_are_enforced() -> None:
    client, _app = make_client()
    sso_visitor(client, "frank")
    requested = client.post("/elevation/request")
    case_id = requested.headers["Location"].rsplit("/", 1)[-1]

    out_of_order = client.post(
        f"/approvals/{case_id}/steps/2",
        data={"approver": "security.chen", "decision": "approved"},
        headers={"Accept": "application/json"},
    )
    assert out_of_order.status_code == 409
    assert out_of_order.get_json()["reason"] == kit.REASON_STEP_OUT_OF_ORDER

    first = client.post(
        f"/approvals/{case_id}/steps/1",
        data={"approver": "lead.wang", "decision": "approved"},
    )
    assert first.status_code == 303

    duplicate = client.post(
        f"/approvals/{case_id}/steps/1",
        data={"approver": "lead.wang", "decision": "approved"},
        headers={"Accept": "application/json"},
    )
    assert duplicate.status_code == 409
    assert duplicate.get_json()["reason"] == kit.REASON_STEP_ALREADY_RECORDED

    unknown_case = client.post(
        "/approvals/case_does_not_exist/steps/1",
        data={"approver": "x", "decision": "approved"},
        headers={"Accept": "application/json"},
    )
    assert unknown_case.status_code == 404
    assert unknown_case.get_json()["reason"] == kit.REASON_APPROVAL_CASE_UNKNOWN


def test_bad_and_expired_proof_tokens_are_rejected() -> None:
    client, _app = make_client()
    malformed = client.get(
        "/auth/elevate?ticket=not-a-token",
        headers={"Accept": "application/json"},
    )
    assert malformed.status_code == 403
    assert malformed.get_json()["reason"] == kit.REASON_PROOF_MALFORMED

    _sid, token = complete_two_step_approval(client, "grace")
    tampered = token[:-1] + ("0" if token[-1] != "0" else "1")
    bad_signature = client.get(
        f"/auth/elevate?ticket={tampered}",
        headers={"Accept": "application/json"},
    )
    assert bad_signature.status_code == 403
    assert bad_signature.get_json()["reason"] == kit.REASON_PROOF_BAD_SIGNATURE

    clock = {"now": 1_000.0}
    signer = kit.TokenSigner("unit-secret", clock=lambda: clock["now"])
    expired = signer.issue(kit.TICKET_KIND, {"ticket_id": "tk_x"}, ttl=10)
    clock["now"] = 2_000.0
    try:
        signer.verify(expired, kind=kit.TICKET_KIND)
    except kit.TokenError as exc:
        assert exc.reason == kit.REASON_PROOF_EXPIRED
    else:  # pragma: no cover - the token must be rejected
        raise AssertionError("expired token was accepted")


def test_audit_api_exposes_reason_codes() -> None:
    client, app = make_client()
    _sid, token = complete_two_step_approval(client, "henry")
    assert client.get(f"/auth/elevate?ticket={token}").status_code == 303
    replay = client.get(
        f"/auth/elevate?ticket={token}", headers={"Accept": "application/json"}
    )
    assert replay.status_code == 403

    audit = client.get("/api/audit").get_json()
    assert audit["ok"] is True
    reasons = {event["reason"] for event in audit["events"]}
    assert kit.REASON_PROOF_REPLAYED in reasons
    elevation_events = [
        event
        for event in audit["events"]
        if event["stage"] in ("session_elevate", "session_elevated")
    ]
    assert any(
        event["outcome"] == "ok" and event["generation"] == 4
        for event in elevation_events
    )
    assert any(
        event["outcome"] == "denied" and event["reason"] == kit.REASON_PROOF_REPLAYED
        for event in elevation_events
    )
    assert len(audit["events"]) == len(app.audit.events)


def test_demo_script_runs_and_prints_actual_generations() -> None:
    demo_path = EXAMPLE_DIR / "demo.py"
    completed = subprocess.run(
        [sys.executable, str(demo_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, completed.stderr
    output = completed.stdout
    assert "DEMO OK" in output
    assert "GENERATION_FACTS alice=4/elevated bob=4/elevated carol=1/visitor" in output
    assert "proof_replayed" in output
    assert "proof_session_mismatch" in output
    assert "session_cookie_missing" in output
    assert "generation=1" in output and "generation=4" in output
