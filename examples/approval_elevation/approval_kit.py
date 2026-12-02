"""Reusable core for the visitor -> two-step approval -> session elevation flow.

This module is framework agnostic: it owns the monotonic session state
generations, the independent (sealed) approval results, the one-time
elevation proofs and the audit trail.  ``approval_app.py`` wires these pieces
to Werkzeug's ``Request``/``Response`` and ``demo.py`` drives the whole flow
with ``werkzeug.test.Client``.

Security contract implemented here:

* A unified-authentication callback only establishes a *visitor* session.
* Two independent approval results (steps 1 and 2, each sealed by the
  separate approval business) are required before a completion proof exists.
* The completion proof is a signed, one-time token bound to
  ``(case_id, subject, session_id)`` and delivered across a redirect.
* Consuming the proof at the login endpoint elevates the *same* session and
  advances its monotonic generation.
* A consumed proof is rejected on replay (``proof_replayed``); a proof
  presented by another session is rejected
  (``proof_session_mismatch``); a request that lost its session cookie is
  audited with an explicit reason (``session_cookie_missing``).
* Every denial is non-mutating, so the visitor operable scope survives.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import asdict
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Callable

COOKIE_NAME = "myspace_session"

ROLE_VISITOR = "visitor"
ROLE_ELEVATED = "elevated"

TICKET_KIND = "elevation-proof"

# Stable machine-readable reasons used by audit events and HTTP responses.
REASON_TICKET_MISSING = "ticket_missing"
REASON_PROOF_MALFORMED = "proof_malformed"
REASON_PROOF_BAD_SIGNATURE = "proof_bad_signature"
REASON_PROOF_EXPIRED = "proof_expired"
REASON_PROOF_WRONG_KIND = "proof_wrong_kind"
REASON_PROOF_NOT_REGISTERED = "proof_not_registered"
REASON_PROOF_REPLAYED = "proof_replayed"
REASON_SESSION_COOKIE_MISSING = "session_cookie_missing"
REASON_SESSION_NOT_FOUND = "session_not_found"
REASON_PROOF_SESSION_MISMATCH = "proof_session_mismatch"
REASON_PROOF_PRINCIPAL_MISMATCH = "proof_principal_mismatch"
REASON_APPROVAL_INCOMPLETE = "approval_incomplete"
REASON_ELEVATED_REQUIRED = "elevated_required"
REASON_APPROVAL_CASE_UNKNOWN = "approval_case_unknown"
REASON_STEP_ALREADY_RECORDED = "step_already_recorded"
REASON_STEP_OUT_OF_ORDER = "step_out_of_order"
REASON_INVALID_STEP = "invalid_approval_step"
REASON_INVALID_DECISION = "invalid_decision"
REASON_APPROVER_MISSING = "approver_missing"
REASON_SSO_PRINCIPAL_MISSING = "sso_principal_missing"


def short_id(value: str | None, length: int = 8) -> str:
    """Return a short non-sensitive suffix for logs and demo output."""
    if not value:
        return "-"
    return value[-length:]


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


class TokenError(Exception):
    """A sealed token could not be decoded or verified."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


class ApprovalKitError(Exception):
    """A domain rule was violated while recording an approval result."""

    def __init__(self, reason: str, detail: str, status: int = 409) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail
        self.status = status


class TokenSigner:
    """HMAC-SHA256 sealed tokens using only the standard library.

    ``seal``/``open_seal`` produce deterministic signatures over canonical
    JSON and are used for immutable approval results.  ``issue``/``verify``
    add ``kind``/``iat``/``exp`` claims for the short-lived elevation proof.
    """

    def __init__(self, secret: str, *, clock: Callable[[], float] = time.time) -> None:
        if not secret:
            raise ValueError("signing secret must not be empty")
        self._secret = secret.encode("utf-8")
        self._clock = clock

    def _body(self, payload: dict[str, Any]) -> str:
        raw = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return _b64encode(raw)

    def _sign(self, body: str) -> str:
        return hmac.new(self._secret, body.encode("ascii"), hashlib.sha256).hexdigest()

    def seal(self, payload: dict[str, Any]) -> str:
        body = self._body(payload)
        return f"{body}.{self._sign(body)}"

    def open_seal(self, token: str) -> dict[str, Any]:
        return self._decode(token)

    def issue(self, kind: str, payload: dict[str, Any], *, ttl: float = 900.0) -> str:
        now = self._clock()
        claims: dict[str, Any] = {"kind": kind, "iat": now, "exp": now + ttl}
        claims.update(payload)
        return self.seal(claims)

    def verify(self, token: str, *, kind: str | None = None) -> dict[str, Any]:
        data = self._decode(token)
        if kind is not None and data.get("kind") != kind:
            raise TokenError(
                REASON_PROOF_WRONG_KIND,
                f"token kind {data.get('kind')!r} is not {kind!r}",
            )
        expires = data.get("exp")
        if isinstance(expires, (int, float)) and self._clock() > float(expires):
            raise TokenError(REASON_PROOF_EXPIRED, "proof token has expired")
        return data

    def _decode(self, token: str) -> dict[str, Any]:
        if not isinstance(token, str) or token.count(".") != 1:
            raise TokenError(
                REASON_PROOF_MALFORMED, "token is not a sealed body.signature value"
            )
        body, signature = token.split(".", 1)
        if not hmac.compare_digest(signature, self._sign(body)):
            raise TokenError(
                REASON_PROOF_BAD_SIGNATURE,
                "token signature does not match the server secret",
            )
        try:
            data = json.loads(_b64decode(body).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise TokenError(
                REASON_PROOF_MALFORMED, "token body is not valid JSON"
            ) from exc
        if not isinstance(data, dict):
            raise TokenError(REASON_PROOF_MALFORMED, "token body is not a JSON object")
        return data


@dataclass(frozen=True)
class AuditEvent:
    """One audit record.  Denials always carry a stable ``reason`` code and a
    human-readable ``detail`` that explains the actual cause."""

    seq: int
    ts: float
    stage: str
    outcome: str  # "ok" | "denied" | "info"
    detail: str
    reason: str | None = None
    session_id: str | None = None
    principal: str | None = None
    generation: int | None = None
    path: str | None = None

    def render(self) -> str:
        sid = short_id(self.session_id) if self.session_id else "-"
        generation = (
            f"gen={self.generation}" if self.generation is not None else "gen=-"
        )
        reason = self.reason or "-"
        return (
            f"#{self.seq:03d} {self.outcome:<7} {self.stage:<26} "
            f"reason={reason:<26} sid={sid:<10} {generation:<8} {self.detail}"
        )


class AuditLog:
    """Append-only, thread-safe audit trail used by the app and the demo."""

    def __init__(self, *, clock: Callable[[], float] = time.time) -> None:
        self._events: list[AuditEvent] = []
        self._lock = threading.RLock()
        self._clock = clock

    def record(
        self,
        *,
        stage: str,
        outcome: str,
        detail: str,
        reason: str | None = None,
        session_id: str | None = None,
        principal: str | None = None,
        generation: int | None = None,
        path: str | None = None,
    ) -> AuditEvent:
        with self._lock:
            event = AuditEvent(
                seq=len(self._events) + 1,
                ts=self._clock(),
                stage=stage,
                outcome=outcome,
                detail=detail,
                reason=reason,
                session_id=session_id,
                principal=principal,
                generation=generation,
                path=path,
            )
            self._events.append(event)
            return event

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def for_reason(self, reason: str) -> list[AuditEvent]:
        return [event for event in self.events if event.reason == reason]

    def render(self) -> list[str]:
        return [event.render() for event in self.events]

    def as_dicts(self) -> list[dict[str, Any]]:
        return [asdict(event) for event in self.events]


@dataclass
class SessionState:
    """Server-side session.  ``generation`` is the monotonic state epoch:
    creation is generation 1 and every committed transition bumps it by one.
    """

    sid: str
    principal: str
    role: str = ROLE_VISITOR
    generation: int = 1
    case_id: str | None = None
    approval_steps: int = 0
    approval_status: str | None = None
    elevated_at: float | None = None
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)


class SessionStore:
    """In-memory session table with generation-tracked state transitions."""

    def __init__(self, *, clock: Callable[[], float] = time.time) -> None:
        self._sessions: dict[str, SessionState] = {}
        self._lock = threading.RLock()
        self._clock = clock

    def create_visitor(self, principal: str) -> SessionState:
        state = SessionState(
            sid="sess_" + secrets.token_hex(10),
            principal=principal,
            created_at=self._clock(),
            updated_at=self._clock(),
        )
        with self._lock:
            self._sessions[state.sid] = state
        return state

    def get(self, sid: str | None) -> SessionState | None:
        if not sid:
            return None
        with self._lock:
            return self._sessions.get(sid)

    def list(self) -> list[SessionState]:
        with self._lock:
            return list(self._sessions.values())

    def advance(self, state: SessionState, **changes: Any) -> SessionState:
        """Commit a transition: apply changes, then bump the generation."""
        with self._lock:
            for key, value in changes.items():
                setattr(state, key, value)
            state.generation += 1
            state.updated_at = self._clock()
            return state


@dataclass(frozen=True)
class ApprovalResult:
    """One independent, sealed approval verdict from the approval business."""

    result_id: str
    case_id: str
    step: int
    subject: str
    approver: str
    decision: str
    comment: str
    issued_at: float
    seal: str


@dataclass
class ApprovalCase:
    """A two-step approval case bound to the requesting session/principal."""

    case_id: str
    subject: str
    session_id: str
    created_at: float
    results: dict[int, ApprovalResult] = field(default_factory=dict)

    def approved_steps(self) -> list[int]:
        return [
            step
            for step in sorted(self.results)
            if self.results[step].decision == "approved"
        ]

    def rejected_result(self) -> ApprovalResult | None:
        return next(
            (
                result
                for result in self.results.values()
                if result.decision == "rejected"
            ),
            None,
        )

    def fully_approved(self) -> bool:
        return all(
            (result := self.results.get(step)) is not None
            and result.decision == "approved"
            for step in (1, 2)
        )

    def status(self) -> str:
        if self.rejected_result() is not None:
            return "rejected"
        if self.fully_approved():
            return "fully_approved"
        return "pending"


class ApprovalService:
    """The independent approval business.

    Owns cases and produces sealed per-step results.  It never touches the
    session table: the integration layer applies each independent result to
    session state through :class:`ApprovalWorkflow`.
    """

    def __init__(
        self,
        *,
        secret: str = "approval-service-secret",
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._signer = TokenSigner(secret, clock=clock)
        self._cases: dict[str, ApprovalCase] = {}
        self._lock = threading.RLock()
        self._clock = clock

    def open_case(self, *, subject: str, session_id: str) -> ApprovalCase:
        case = ApprovalCase(
            case_id="case_" + secrets.token_hex(8),
            subject=subject,
            session_id=session_id,
            created_at=self._clock(),
        )
        with self._lock:
            self._cases[case.case_id] = case
        return case

    def get_case(self, case_id: str) -> ApprovalCase | None:
        with self._lock:
            return self._cases.get(case_id)

    def record_decision(
        self,
        case_id: str,
        *,
        step: int,
        approver: str,
        decision: str,
        comment: str = "",
    ) -> ApprovalResult:
        if not isinstance(step, int) or isinstance(step, bool) or step not in (1, 2):
            raise ApprovalKitError(
                REASON_INVALID_STEP,
                f"approval step must be 1 or 2, got {step!r}",
                status=400,
            )
        if decision not in ("approved", "rejected"):
            raise ApprovalKitError(
                REASON_INVALID_DECISION,
                f"decision must be 'approved' or 'rejected', got {decision!r}",
                status=400,
            )
        if not isinstance(approver, str) or not approver.strip():
            raise ApprovalKitError(
                REASON_APPROVER_MISSING, "approver identity is required", status=400
            )
        with self._lock:
            case = self._cases.get(case_id)
            if case is None:
                raise ApprovalKitError(
                    REASON_APPROVAL_CASE_UNKNOWN,
                    f"unknown approval case {case_id!r}",
                    status=404,
                )
            if step in case.results:
                raise ApprovalKitError(
                    REASON_STEP_ALREADY_RECORDED,
                    f"step {step} of case {case_id} already has a recorded result",
                    status=409,
                )
            if step == 2 and 1 not in case.results:
                raise ApprovalKitError(
                    REASON_STEP_OUT_OF_ORDER,
                    "step 2 cannot be recorded before step 1",
                    status=409,
                )
            result_id = "apr_" + secrets.token_hex(8)
            issued_at = self._clock()
            payload = {
                "result_id": result_id,
                "case_id": case_id,
                "step": step,
                # The subject attribution is inherited from the case, never
                # from the approver submitting the decision.
                "subject": case.subject,
                "approver": approver.strip(),
                "decision": decision,
                "comment": comment,
                "issued_at": issued_at,
            }
            seal = self._signer.seal(payload)
            result = ApprovalResult(seal=seal, **payload)
            case.results[step] = result
            return result

    def verify_result(self, result: ApprovalResult) -> bool:
        payload = {
            "result_id": result.result_id,
            "case_id": result.case_id,
            "step": result.step,
            "subject": result.subject,
            "approver": result.approver,
            "decision": result.decision,
            "comment": result.comment,
            "issued_at": result.issued_at,
        }
        try:
            return hmac.compare_digest(self._signer.seal(payload), result.seal)
        except (ValueError, TypeError):
            return False


@dataclass
class ProofRecord:
    """Registry entry for a one-time elevation proof."""

    ticket_id: str
    token: str
    case_id: str
    subject: str
    session_id: str
    issued_at: float
    expires_at: float
    consumed: bool = False
    consumed_at: float | None = None


class ProofRegistry:
    """Tracks issued elevation proofs and their one-time consumption."""

    def __init__(
        self, signer: TokenSigner, *, clock: Callable[[], float] = time.time
    ) -> None:
        self._signer = signer
        self._clock = clock
        self._records: dict[str, ProofRecord] = {}
        self._lock = threading.RLock()

    def issue(self, case: ApprovalCase, *, ttl: float = 900.0) -> ProofRecord:
        now = self._clock()
        ticket_id = "tk_" + secrets.token_hex(10)
        payload = {
            "ticket_id": ticket_id,
            "case_id": case.case_id,
            "subject": case.subject,
            "session_id": case.session_id,
            "required_steps": [1, 2],
        }
        token = self._signer.issue(TICKET_KIND, payload, ttl=ttl)
        record = ProofRecord(
            ticket_id=ticket_id,
            token=token,
            case_id=case.case_id,
            subject=case.subject,
            session_id=case.session_id,
            issued_at=now,
            expires_at=now + ttl,
        )
        with self._lock:
            self._records[ticket_id] = record
        return record

    def get(self, ticket_id: str) -> ProofRecord | None:
        with self._lock:
            return self._records.get(ticket_id)

    def mark_consumed(self, record: ProofRecord) -> None:
        with self._lock:
            record.consumed = True
            record.consumed_at = self._clock()


@dataclass
class ConsumeResult:
    """Outcome of the login endpoint consuming an elevation proof."""

    ok: bool
    reason: str | None
    detail: str
    session: SessionState | None = None
    proof: ProofRecord | None = None
    generation: int | None = None


class ApprovalWorkflow:
    """Integration orchestrator: independent approval results -> session state.

    The web layer calls :meth:`request_elevation` when a visitor asks for
    upgrade, :meth:`apply_decision` for each independent approval result, and
    :meth:`consume_ticket` at the login endpoint that performs the actual
    session elevation.
    """

    def __init__(
        self,
        *,
        audit: AuditLog | None = None,
        sessions: SessionStore | None = None,
        approvals: ApprovalService | None = None,
        ticket_secret: str = "approval-elevation-demo-ticket-secret",
        ticket_ttl: float = 900.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.audit = audit or AuditLog(clock=clock)
        self.sessions = sessions or SessionStore(clock=clock)
        self.approvals = approvals or ApprovalService(clock=clock)
        self.ticket_signer = TokenSigner(ticket_secret, clock=clock)
        self.proofs = ProofRegistry(self.ticket_signer, clock=clock)
        self.ticket_ttl = ticket_ttl
        self._clock = clock

    def request_elevation(self, state: SessionState) -> ApprovalCase:
        case = self.approvals.open_case(subject=state.principal, session_id=state.sid)
        self.audit.record(
            stage="elevation_request",
            outcome="ok",
            detail=(
                f"主体 {state.principal} 的访客会话发起两步审批；案件 {case.case_id} "
                f"绑定会话 {short_id(state.sid)}，等待独立审批结果"
            ),
            session_id=state.sid,
            principal=state.principal,
            generation=state.generation,
            path="/elevation/request",
        )
        return case

    def apply_decision(
        self,
        case_id: str,
        *,
        step: int,
        approver: str,
        decision: str,
        comment: str = "",
        path: str = "/approvals",
    ) -> tuple[ApprovalResult, ApprovalCase, SessionState, ProofRecord | None]:
        result = self.approvals.record_decision(
            case_id,
            step=step,
            approver=approver,
            decision=decision,
            comment=comment,
        )
        if not self.approvals.verify_result(result):
            raise ApprovalKitError(
                REASON_PROOF_BAD_SIGNATURE,
                "approval result seal verification failed",
                status=409,
            )
        case = self.approvals.get_case(case_id)
        assert case is not None  # record_decision just stored it
        state = self.sessions.get(case.session_id)
        if state is None:
            self.audit.record(
                stage="approval_result_applied",
                outcome="denied",
                reason=REASON_SESSION_NOT_FOUND,
                detail=(
                    f"审批结果 {result.result_id} 指向的绑定会话 "
                    f"{short_id(case.session_id)} 已不存在"
                ),
                principal=case.subject,
                path=path,
            )
            raise ApprovalKitError(
                REASON_SESSION_NOT_FOUND,
                "bound session for approval case is missing",
                status=409,
            )

        # The independent approval result is what commits new session state.
        self.sessions.advance(
            state,
            case_id=case.case_id,
            approval_steps=len(case.approved_steps()),
            approval_status=case.status(),
        )
        self.audit.record(
            stage="approval_result_applied",
            outcome="ok",
            detail=(
                f"独立审批结果 {result.result_id}（第 {step} 步，审批人 {approver}，"
                f"决定 {decision}）更新会话状态；审批主体归属={case.subject}；"
                f"状态代次推进到 generation={state.generation}"
            ),
            session_id=state.sid,
            principal=case.subject,
            generation=state.generation,
            path=path,
        )

        ticket: ProofRecord | None = None
        if case.status() == "rejected":
            rejected = case.rejected_result()
            assert rejected is not None
            self.audit.record(
                stage="approval_decision",
                outcome="denied",
                reason="approval_rejected",
                detail=(
                    f"第 {rejected.step} 步审批被 {rejected.approver} 拒绝："
                    f"{rejected.comment or '无意见'}；会话保持访客可操作范围"
                ),
                session_id=state.sid,
                principal=case.subject,
                generation=state.generation,
                path=path,
            )
        elif case.fully_approved():
            ticket = self.proofs.issue(case, ttl=self.ticket_ttl)
            approver_chain = ", ".join(
                f"step{result.step}:{result.approver}"
                for result in sorted(case.results.values(), key=lambda item: item.step)
            )
            self.audit.record(
                stage="completion_proof_issued",
                outcome="ok",
                detail=(
                    f"两步审批齐备（{approver_chain}）；签发一次性提升证明 "
                    f"{ticket.ticket_id}，绑定主体 {case.subject}/会话 "
                    f"{short_id(case.session_id)}；将通过 303 跨重定向交付到登录端 /auth/elevate"
                ),
                session_id=state.sid,
                principal=case.subject,
                generation=state.generation,
                path=path,
            )
        return result, case, state, ticket

    def consume_ticket(
        self,
        token: str,
        *,
        current_sid: str | None,
        cookie_note: str | None = None,
        path: str = "/auth/elevate",
    ) -> ConsumeResult:
        try:
            payload = self.ticket_signer.verify(token, kind=TICKET_KIND)
        except TokenError as exc:
            self.audit.record(
                stage="session_elevate",
                outcome="denied",
                reason=exc.reason,
                detail=f"提升证明校验失败：{exc.detail}",
                path=path,
            )
            return ConsumeResult(False, exc.reason, exc.detail)

        record = self.proofs.get(str(payload.get("ticket_id", "")))
        if record is None:
            reason = REASON_PROOF_NOT_REGISTERED
            detail = (
                f"证明 {payload.get('ticket_id')!r} 签名有效但未在 ProofRegistry 登记"
                "（可能来自其他环境或已被清理）"
            )
            self.audit.record(
                stage="session_elevate",
                outcome="denied",
                reason=reason,
                detail=detail,
                principal=payload.get("subject"),
                path=path,
            )
            return ConsumeResult(False, reason, detail)

        if current_sid is None:
            reason = REASON_SESSION_COOKIE_MISSING
            detail = (
                f"登录端收到提升证明 {record.ticket_id}，但请求中没有可用的 "
                f"{COOKIE_NAME} 会话 cookie（{cookie_note or 'Cookie 头缺失或未携带该 cookie'}）。"
                "浏览器可能已静默丢弃该 cookie（常见于 SameSite/Secure/域名策略或隐私模式）。"
                f"证明仍绑定原始会话 {short_id(record.session_id)}（主体 {record.subject}）；"
                "本次不消费证明、不改变任何会话状态，访客范围不受影响。"
            )
            self.audit.record(
                stage="session_elevate",
                outcome="denied",
                reason=reason,
                detail=detail,
                session_id=record.session_id,
                principal=record.subject,
                path=path,
            )
            return ConsumeResult(False, reason, detail, proof=record)

        current = self.sessions.get(current_sid)
        if current is None:
            reason = REASON_SESSION_NOT_FOUND
            detail = (
                f"cookie 中的会话 {short_id(current_sid)} 在服务端会话表中不存在"
                "（过期或已清理）；证明未被消费，会话状态不变"
            )
            self.audit.record(
                stage="session_elevate",
                outcome="denied",
                reason=reason,
                detail=detail,
                session_id=current_sid,
                path=path,
            )
            return ConsumeResult(False, reason, detail, proof=record)

        if record.consumed:
            reason = REASON_PROOF_REPLAYED
            detail = (
                f"提升证明 {record.ticket_id} 已被一次性消费"
                f"（consumed_at={record.consumed_at}）；旧证明不能再次提升会话，"
                f"本次重放被拒绝，会话 generation 保持 {current.generation}"
            )
            self.audit.record(
                stage="session_elevate",
                outcome="denied",
                reason=reason,
                detail=detail,
                session_id=current.sid,
                principal=current.principal,
                generation=current.generation,
                path=path,
            )
            return ConsumeResult(
                False,
                reason,
                detail,
                session=current,
                proof=record,
                generation=current.generation,
            )

        if record.session_id != current.sid:
            reason = REASON_PROOF_SESSION_MISMATCH
            detail = (
                f"拒绝跨会话直接复用证明 {record.ticket_id}：证明绑定会话 "
                f"{short_id(record.session_id)}（主体 {record.subject}），"
                f"当前 cookie 属于会话 {short_id(current.sid)}（主体 {current.principal}）；"
                "证明保持未消费，当前访客会话状态不变"
            )
            self.audit.record(
                stage="session_elevate",
                outcome="denied",
                reason=reason,
                detail=detail,
                session_id=current.sid,
                principal=current.principal,
                generation=current.generation,
                path=path,
            )
            return ConsumeResult(
                False,
                reason,
                detail,
                session=current,
                proof=record,
                generation=current.generation,
            )

        if record.subject != current.principal:
            reason = REASON_PROOF_PRINCIPAL_MISMATCH
            detail = f"证明主体 {record.subject!r} 与会话主体 {current.principal!r} 不一致，拒绝提升"
            self.audit.record(
                stage="session_elevate",
                outcome="denied",
                reason=reason,
                detail=detail,
                session_id=current.sid,
                principal=current.principal,
                generation=current.generation,
                path=path,
            )
            return ConsumeResult(
                False,
                reason,
                detail,
                session=current,
                proof=record,
                generation=current.generation,
            )

        case = self.approvals.get_case(record.case_id)
        if case is None or not case.fully_approved():
            reason = REASON_APPROVAL_INCOMPLETE
            detail = f"证明关联案件 {record.case_id} 缺少两步批准结果，拒绝提升"
            self.audit.record(
                stage="session_elevate",
                outcome="denied",
                reason=reason,
                detail=detail,
                session_id=current.sid,
                principal=current.principal,
                generation=current.generation,
                path=path,
            )
            return ConsumeResult(
                False,
                reason,
                detail,
                session=current,
                proof=record,
                generation=current.generation,
            )

        # All checks pass: consume the one-time proof and elevate the same
        # session, which commits a new generation.
        self.proofs.mark_consumed(record)
        self.sessions.advance(
            current,
            role=ROLE_ELEVATED,
            elevated_at=self._clock(),
            approval_status="approved",
        )
        approver_chain = ", ".join(
            f"step{result.step}:{result.approver}"
            for result in sorted(case.results.values(), key=lambda item: item.step)
        )
        detail = (
            f"登录端核验通过：案件 {case.case_id} 两步审批齐备（{approver_chain}），"
            f"证明 {record.ticket_id} 一次性消费；会话 {short_id(current.sid)}"
            f"（主体 {current.principal}）由 visitor 提升为 elevated，"
            f"真实状态代次 generation={current.generation}"
        )
        self.audit.record(
            stage="session_elevated",
            outcome="ok",
            detail=detail,
            session_id=current.sid,
            principal=current.principal,
            generation=current.generation,
            path=path,
        )
        return ConsumeResult(
            True,
            None,
            detail,
            session=current,
            proof=record,
            generation=current.generation,
        )


def build_workflow(
    *,
    ticket_secret: str = "approval-elevation-demo-ticket-secret",
    approval_secret: str = "approval-elevation-demo-approval-secret",
    clock: Callable[[], float] = time.time,
) -> ApprovalWorkflow:
    """Wire the default in-memory stores and audit log together."""
    audit = AuditLog(clock=clock)
    sessions = SessionStore(clock=clock)
    approvals = ApprovalService(secret=approval_secret, clock=clock)
    return ApprovalWorkflow(
        audit=audit,
        sessions=sessions,
        approvals=approvals,
        ticket_secret=ticket_secret,
        clock=clock,
    )
