#!/usr/bin/env python3
"""End-to-end integration demonstration using Werkzeug's test client.

Run from the repository root (or anywhere) with the project virtualenv:

    .venv/bin/python examples/approval_elevation/demo.py

The script drives ApprovalElevationApp with werkzeug.test.Client and prints
the real session state generations read from SessionStore after every
transition.  It exercises, in order:

1. Enterprise unified-auth callback establishing an alice visitor session.
2. Elevation request -> approval case bound to alice's session/principal.
3. Two independent approval results (lead.wang, security.chen), each applied
   to the session and bumping its generation.
4. Cross-redirect delivery of the one-time proof from the approval path
   (/approvals/<case>/steps/2) to the login endpoint (/auth/elevate).
5. Legal elevation of alice's session (generation 1 -> 2 -> 3 -> 4).
6. Replay of the old proof: rejected with proof_replayed, generation stays 4.
7. A second flow for bob; carol reuses bob's unconsumed proof from another
   session: rejected with proof_session_mismatch; carol keeps visitor scope.
8. A client whose browser silently dropped the cookie: audited with
   session_cookie_missing and a detailed reason; proof stays unconsumed.
9. Bob consumes his own proof successfully (generation -> 4).

The process exits 0 only if every invariant check passes.
"""

from __future__ import annotations

import sys
from pathlib import Path
from urllib.parse import parse_qs
from urllib.parse import urlparse

try:  # pragma: no cover - not needed on UTF-8 capable terminals
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
except AttributeError:  # pragma: no cover
    pass

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from werkzeug.test import Client  # noqa: E402

from approval_app import ApprovalElevationApp  # noqa: E402
from approval_kit import COOKIE_NAME  # noqa: E402
from approval_kit import ROLE_ELEVATED  # noqa: E402
from approval_kit import ROLE_VISITOR  # noqa: E402
from approval_kit import short_id  # noqa: E402


class DemoRunner:
    def __init__(self) -> None:
        self.app = ApprovalElevationApp()
        self.workflow = self.app.workflow
        self.sessions = self.workflow.sessions
        self.audit = self.workflow.audit
        self.checks: list[tuple[bool, str]] = []

    def line(self, text: str = "") -> None:
        print(text)

    def section(self, title: str) -> None:
        self.line()
        self.line(title)

    def check(self, condition: bool, label: str) -> bool:
        self.checks.append((bool(condition), label))
        self.line(f"  [{'PASS' if condition else 'FAIL'}] {label}")
        return bool(condition)

    def request(
        self,
        client: Client,
        method: str,
        target: str,
        *,
        want_json: bool = False,
        **kwargs,
    ):
        self.line(f"  -> {method.upper()} {target}")
        if kwargs.get("data"):
            self.line(f"       form={kwargs['data']}")
        if want_json:
            headers = dict(kwargs.get("headers") or {})
            headers["Accept"] = "application/json"
            kwargs["headers"] = headers
        response = getattr(client, method)(target, **kwargs)
        location = response.headers.get("Location")
        set_cookie = response.headers.get("Set-Cookie")
        cookie_part = ""
        if set_cookie:
            cookie_part = f"  Set-Cookie: {set_cookie.split(';', 1)[0]}"
        self.line(
            f"  <- {response.status}  Location={location or '-'}".rstrip() + cookie_part
        )
        return response

    @staticmethod
    def ticket_from(response) -> str:
        location = response.headers["Location"]
        return parse_qs(urlparse(location).query)["ticket"][0]

    def sid_of(self, client: Client) -> str:
        cookie = client.get_cookie(COOKIE_NAME)
        assert cookie is not None, "client should hold the session cookie"
        return cookie.value

    def proof_record(self, token: str):
        payload = self.workflow.ticket_signer.verify(token, kind="elevation-proof")
        return self.workflow.proofs.get(payload["ticket_id"])

    def run(self) -> int:
        self.line("=" * 84)
        self.line(
            "企业统一认证 + 两步审批 -> 登录端会话提升 | Werkzeug Request/Test Client 集成演示"
        )
        self.line("所有 generation 均在请求后直接读取 SessionStore 中的真实状态")
        self.line("=" * 84)

        # Scenario 1: alice completes the legal two-step elevation.
        self.section("[1] 企业统一认证回调 GET /auth/sso-callback?principal=alice")
        alice = Client(self.app)
        response = self.request(alice, "get", "/auth/sso-callback?principal=alice")
        self.check(
            response.status_code == 303
            and response.headers["Location"] == "/visitor/home",
            "SSO 回调返回 303 并指向访客首页",
        )
        alice_sid = self.sid_of(alice)
        alice_state = self.sessions.get(alice_sid)
        assert alice_state is not None
        self.line(
            f"  真实会话: principal={alice_state.principal} sid={short_id(alice_sid)} "
            f"role={alice_state.role} generation={alice_state.generation}"
        )
        self.check(
            alice_state.role == ROLE_VISITOR and alice_state.generation == 1,
            "统一认证后只建立访客会话，初始状态代次 generation=1",
        )

        self.section("[2] 访客可操作页面基线")
        response = self.request(alice, "get", "/visitor/home")
        self.check(
            response.status_code == 200 and "访客可操作范围" in response.text,
            "访客首页 200 且列出访客可操作范围",
        )
        response = self.request(alice, "get", "/visitor/board")
        self.check(
            response.status_code == 200 and "访客公告板" in response.text,
            "访客公告板 200（统一认证后展示的部分页面）",
        )

        self.section("[3] 访客发起提升申请 POST /elevation/request")
        response = self.request(alice, "post", "/elevation/request")
        self.check(
            response.status_code == 303
            and response.headers["Location"].startswith("/approvals/case_"),
            "申请创建审批案件并 303 到第一个合法路径 /approvals/<case_id>",
        )
        alice_case_id = response.headers["Location"].rsplit("/", 1)[-1]
        alice_case = self.workflow.approvals.get_case(alice_case_id)
        assert alice_case is not None
        self.check(
            alice_case.subject == "alice" and alice_case.session_id == alice_sid,
            "审批案件保留主体归属 alice 并绑定 alice 的会话",
        )

        self.section("[4] 第一步独立审批结果（审批人 lead.wang，主体归属仍为 alice）")
        response = self.request(
            alice,
            "post",
            f"/approvals/{alice_case_id}/steps/1",
            data={
                "approver": "lead.wang",
                "decision": "approved",
                "comment": "直属主管确认身份与提升申请",
            },
        )
        self.check(
            response.status_code == 303
            and response.headers["Location"] == f"/approvals/{alice_case_id}",
            "第 1 步独立结果 sealed 落库后 PRG 回审批路径",
        )
        alice_state = self.sessions.get(alice_sid)
        assert alice_state is not None
        self.line(
            f"  真实会话状态: role={alice_state.role} steps={alice_state.approval_steps} "
            f"generation={alice_state.generation}"
        )
        self.check(
            alice_state.generation == 2 and alice_state.approval_steps == 1,
            "独立审批结果更新会话：状态代次 1 -> 2",
        )

        self.section(
            "[5] 第二步独立审批结果（审批人 security.chen）-> 签发证明并跨重定向交付"
        )
        response = self.request(
            alice,
            "post",
            f"/approvals/{alice_case_id}/steps/2",
            data={
                "approver": "security.chen",
                "decision": "approved",
                "comment": "安全合规复核通过",
            },
        )
        self.check(
            response.status_code == 303
            and response.headers["Location"].startswith("/auth/elevate?ticket="),
            "第 2 步完成后 303 跨两个合法路径交付证明到登录端 /auth/elevate",
        )
        ticket_alice = self.ticket_from(response)
        alice_state = self.sessions.get(alice_sid)
        assert alice_state is not None
        self.line(
            f"  交付证明 ticket={short_id(ticket_alice, 14)}... "
            f"会话 steps={alice_state.approval_steps} generation={alice_state.generation}"
        )
        self.check(
            alice_state.generation == 3 and alice_state.approval_steps == 2,
            "两步独立结果齐备：状态代次 2 -> 3（此刻会话仍是 visitor）",
        )

        self.section(
            "[6] 登录端消费证明 GET /auth/elevate（第二个合法路径）-> 合法提升"
        )
        response = self.request(alice, "get", f"/auth/elevate?ticket={ticket_alice}")
        self.check(
            response.status_code == 303 and response.headers["Location"] == "/console",
            "登录端核验通过，303 到 /console 完成会话提升",
        )
        alice_state = self.sessions.get(alice_sid)
        assert alice_state is not None
        self.line(
            f"  真实会话状态: principal={alice_state.principal} role={alice_state.role} "
            f"generation={alice_state.generation} elevated_at={alice_state.elevated_at is not None}"
        )
        self.check(
            alice_state.role == ROLE_ELEVATED and alice_state.generation == 4,
            "同一会话提升为 elevated：真实状态代次 3 -> 4",
        )
        response = self.request(alice, "get", "/console")
        self.check(
            response.status_code == 200
            and "lead.wang" in response.text
            and "security.chen" in response.text
            and "alice" in response.text,
            "控制台 200，且跨路径保留两步审批的主体/审批人归属链",
        )
        response = self.request(alice, "get", "/api/session")
        session_payload = response.get_json()
        self.line(f"  GET /api/session -> {session_payload}")
        self.check(
            session_payload["role"] == ROLE_ELEVATED
            and session_payload["generation"] == 4
            and session_payload["principal"] == "alice",
            "/api/session 对外报告 generation=4 / role=elevated",
        )

        # Scenario 2: replay the old proof with the same session.
        self.section("[7] 再次使用旧证明 T1（同一 alice 会话重放）")
        response = self.request(
            alice, "get", f"/auth/elevate?ticket={ticket_alice}", want_json=True
        )
        body = response.get_json()
        self.line(f"  拒绝响应 JSON: {body}")
        self.check(
            response.status_code == 403 and body["reason"] == "proof_replayed",
            "旧证明重放被拒绝，审计原因码 proof_replayed",
        )
        alice_state = self.sessions.get(alice_sid)
        assert alice_state is not None
        self.check(
            alice_state.generation == 4 and alice_state.role == ROLE_ELEVATED,
            "重放被拒后 alice 状态代次仍为 4，未发生新的状态提交",
        )
        response_home = self.request(alice, "get", "/visitor/home")
        response_board = self.request(alice, "get", "/visitor/board")
        self.check(
            response_home.status_code == 200 and response_board.status_code == 200,
            "失败后访客页面范围仍可访问（访客能力不被收回）",
        )

        # Scenario 3: bob's fresh proof is reused cross-session by carol;
        # a cookie-less client simulates silent cookie dropping; bob wins.
        self.section("[8] 平行流程：bob 完成两步审批，取得尚未消费的证明 T2")
        bob = Client(self.app)
        self.request(bob, "get", "/auth/sso-callback?principal=bob")
        bob_sid = self.sid_of(bob)
        response = self.request(bob, "post", "/elevation/request")
        bob_case_id = response.headers["Location"].rsplit("/", 1)[-1]
        self.request(
            bob,
            "post",
            f"/approvals/{bob_case_id}/steps/1",
            data={"approver": "lead.wang", "decision": "approved", "comment": "ok"},
        )
        response = self.request(
            bob,
            "post",
            f"/approvals/{bob_case_id}/steps/2",
            data={"approver": "security.chen", "decision": "approved", "comment": "ok"},
        )
        ticket_bob = self.ticket_from(response)
        bob_state = self.sessions.get(bob_sid)
        assert bob_state is not None
        self.check(
            bob_state.generation == 3,
            f"bob 两步审批完成时代次=3（实际 {bob_state.generation}）",
        )
        bob_proof_before = self.proof_record(ticket_bob)
        assert bob_proof_before is not None and not bob_proof_before.consumed

        self.section("[9] 另一个访客 carol 持自己的会话 cookie 直接复用 bob 的证明 T2")
        carol = Client(self.app)
        self.request(carol, "get", "/auth/sso-callback?principal=carol")
        carol_sid = self.sid_of(carol)
        response = self.request(
            carol, "get", f"/auth/elevate?ticket={ticket_bob}", want_json=True
        )
        body = response.get_json()
        self.line(f"  拒绝响应 JSON: {body}")
        self.check(
            response.status_code == 403 and body["reason"] == "proof_session_mismatch",
            "跨会话复用证明被拒绝，原因码 proof_session_mismatch",
        )
        carol_state = self.sessions.get(carol_sid)
        assert carol_state is not None
        self.check(
            carol_state.role == ROLE_VISITOR and carol_state.generation == 1,
            "carol 仍为访客且代次保持 1（拒绝不产生状态提交）",
        )
        response = self.request(carol, "get", "/visitor/board")
        self.check(
            response.status_code == 200, "carol 失败后访客公告板仍 200（访客范围保留）"
        )
        response = self.request(carol, "get", "/console")
        self.check(
            response.status_code == 403, "carol 访问 elevated 控制台仍被 403 拒绝"
        )
        bob_proof_after_carol = self.proof_record(ticket_bob)
        assert bob_proof_after_carol is not None
        self.check(
            not bob_proof_after_carol.consumed,
            "跨会话尝试没有消费 bob 的证明（绑定校验先于消费）",
        )

        self.section("[10] 浏览器静默丢弃 cookie：无 Cookie 请求携带 T2")
        dropped_client = Client(self.app, use_cookies=False)
        response = self.request(
            dropped_client, "get", f"/auth/elevate?ticket={ticket_bob}", want_json=True
        )
        body = response.get_json()
        self.line(f"  拒绝响应 JSON: {body}")
        self.check(
            response.status_code == 403 and body["reason"] == "session_cookie_missing",
            "缺少会话 cookie 时被拒，原因码 session_cookie_missing",
        )
        missing_events = self.audit.for_reason("session_cookie_missing")
        latest_missing = missing_events[-1] if missing_events else None
        self.check(
            latest_missing is not None
            and COOKIE_NAME in latest_missing.detail
            and "静默丢弃" in latest_missing.detail
            and short_id(bob_sid) in latest_missing.detail,
            "审计结果给出充分原因：cookie 名称、静默丢弃场景、证明绑定的原始会话",
        )
        bob_proof_after_drop = self.proof_record(ticket_bob)
        assert bob_proof_after_drop is not None
        self.check(not bob_proof_after_drop.consumed, "丢 cookie 路径不消费证明")

        self.section("[11] bob 在正常持有 cookie 的客户端中消费自己的 T2 -> 合法提升")
        response = self.request(bob, "get", f"/auth/elevate?ticket={ticket_bob}")
        self.check(
            response.status_code == 303 and response.headers["Location"] == "/console",
            "bob 本人会话消费绑定证明成功并跳转控制台",
        )
        bob_state = self.sessions.get(bob_sid)
        assert bob_state is not None
        self.check(
            bob_state.role == ROLE_ELEVATED and bob_state.generation == 4,
            f"bob 会话代次 3 -> 4（实际 generation={bob_state.generation}）",
        )

        self.section("[12] 畸形证明的快速检查")
        response = self.request(
            alice, "get", "/auth/elevate?ticket=not-a-valid-token", want_json=True
        )
        body = response.get_json()
        self.check(
            response.status_code == 403 and body["reason"] == "proof_malformed",
            "畸形 token 被拒，原因码 proof_malformed",
        )

        # Final ledgers read from the real stores.
        self.line()
        self.line("=" * 84)
        self.line(
            "状态代次台账（直接读取 SessionStore.list()，数值为运行时真实发生值）"
        )
        self.line(
            f"  {'principal':<10} {'sid_suffix':<12} {'role':<10} {'generation':>10} "
            f"{'steps':>6}  case_suffix"
        )
        for state in sorted(self.sessions.list(), key=lambda item: item.created_at):
            self.line(
                f"  {state.principal:<10} {short_id(state.sid):<12} {state.role:<10} "
                f"{state.generation:>10} {state.approval_steps:>6}  "
                f"{short_id(state.case_id) if state.case_id else '-'}"
            )
        facts = "GENERATION_FACTS " + " ".join(
            f"{state.principal}={state.generation}/{state.role}"
            for state in sorted(self.sessions.list(), key=lambda item: item.created_at)
        )
        self.line(facts)

        self.line()
        self.line("审计结果全量轨迹（AuditLog；拒绝事件均带稳定 reason 与充分 detail）")
        for event in self.audit.events:
            self.line("  " + event.render())

        failed = [label for ok, label in self.checks if not ok]
        self.line()
        self.line("-" * 84)
        if failed:
            self.line(f"DEMO FAILED: {len(failed)} 项断言未通过：")
            for label in failed:
                self.line(f"  - {label}")
            return 1
        self.line(f"DEMO OK: {len(self.checks)} 项行为断言全部通过。")
        self.line(
            "关键代次事实：alice 合法提升 generation 1(访客) -> 2(审批1) -> 3(审批2) -> 4(提升)；"
        )
        self.line("旧证明 T1 重放命中 proof_replayed，alice generation 停在 4；")
        self.line(
            "bob 的 T2 被 carol 跨会话复用命中 proof_session_mismatch；无 cookie 请求命中"
        )
        self.line(
            "session_cookie_missing（审计含 cookie 名与静默丢弃原因）；bob 本人随后合法提升到 4。"
        )
        return 0


def main() -> int:
    return DemoRunner().run()


if __name__ == "__main__":
    raise SystemExit(main())
