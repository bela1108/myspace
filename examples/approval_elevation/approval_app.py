"""Werkzeug backend integration for the two-step approval elevation example.

The application is a plain WSGI callable built on
werkzeug.wrappers.Request and werkzeug.wrappers.Response.
Drive it with werkzeug.test.Client (see demo.py) or serve it with
werkzeug.serving.run_simple.

Route map (the approval proof crosses exactly two legitimate paths):

* GET  /auth/sso-callback                 unified-auth callback -> visitor
* GET  /visitor/home                      visitor landing (visitor scope)
* GET  /visitor/board                     visitor bulletin board (scope)
* POST /elevation/request                 visitor opens a bound approval case
* GET  /approvals/<case_id>               approval console - path 1
* POST /approvals/<case_id>/steps/1|2     independent approval results
* GET  /auth/elevate?ticket=...          login endpoint consumes proof - path 2
* GET  /console                           elevated-only workspace
* GET  /api/session and /api/audit        machine-readable state and audit
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from markupsafe import escape
from werkzeug.wrappers import Request
from werkzeug.wrappers import Response

if __package__:
    from .approval_kit import (
        COOKIE_NAME,
        REASON_SESSION_COOKIE_MISSING,
        REASON_TICKET_MISSING,
        REASON_ELEVATED_REQUIRED,
        ROLE_ELEVATED,
        ApprovalKitError,
        ApprovalWorkflow,
        build_workflow,
        short_id,
    )
else:  # pragma: no cover - supports direct sys.path script imports
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from approval_kit import (  # type: ignore[no-redef]
        COOKIE_NAME,
        REASON_SESSION_COOKIE_MISSING,
        REASON_TICKET_MISSING,
        REASON_ELEVATED_REQUIRED,
        ROLE_ELEVATED,
        ApprovalKitError,
        ApprovalWorkflow,
        build_workflow,
        short_id,
    )

_PRINCIPAL_RE = re.compile(r"[A-Za-z0-9._-]{1,64}\Z")
_CASE_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")

_STYLE = """
body{font-family:-apple-system,'PingFang SC','Segoe UI',sans-serif;margin:0;background:#f4f6fa;color:#1f2937}
header{background:#10243e;color:#fff;padding:14px 24px;display:flex;gap:18px;align-items:center}
header a{color:#cdd9ea;text-decoration:none;margin-right:14px}
header a:hover{color:#fff}
main{max-width:920px;margin:24px auto;padding:0 16px}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:18px 22px;margin-bottom:18px;box-shadow:0 1px 2px rgba(16,36,62,.05)}
h1{margin-top:0;font-size:22px} h2{font-size:17px;margin:0 0 12px}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:600}
.visitor{background:#e0edff;color:#1d4ed8} .elevated{background:#dcfce7;color:#15803d}
.denied{background:#fee2e2;color:#b91c1c} .ok{background:#dcfce7;color:#15803d}
table{border-collapse:collapse;width:100%;font-size:14px} th,td{border:1px solid #e2e8f0;padding:8px 10px;text-align:left;vertical-align:top}
th{background:#f8fafc}
code{background:#f1f5f9;padding:1px 6px;border-radius:4px;font-size:13px}
form{display:inline} input,select,textarea{padding:6px 8px;border:1px solid #cbd5e1;border-radius:6px;font:inherit;margin:2px 6px 2px 0}
button{padding:8px 16px;border:0;border-radius:6px;background:#1d4ed8;color:#fff;font:inherit;cursor:pointer}
button:hover{background:#1e40af}
.muted{color:#64748b;font-size:13px} .reason{font-family:ui-monospace,Menlo,monospace;background:#111827;color:#fca5a5;padding:2px 8px;border-radius:4px}
.meta dt{float:left;clear:left;width:96px;color:#64748b} .meta dd{margin:0 0 6px 104px}
.banner-ok{border-left:4px solid #16a34a} .banner-deny{border-left:4px solid #dc2626}
"""


class ApprovalElevationApp:
    """WSGI application implementing the integrated approval elevation flow."""

    def __init__(self, workflow: ApprovalWorkflow | None = None) -> None:
        self.workflow = workflow or build_workflow()

    @property
    def audit(self):
        return self.workflow.audit

    @property
    def sessions(self):
        return self.workflow.sessions

    @property
    def approvals(self):
        return self.workflow.approvals

    # -- WSGI entry point -------------------------------------------------

    def __call__(self, environ: dict[str, Any], start_response: Any) -> Any:
        request = Request(environ)
        try:
            response = self.dispatch(request)
        except ApprovalKitError as exc:
            response = self.kit_error_response(exc, request)
        return response(environ, start_response)

    # -- response helpers -------------------------------------------------

    def json_response(self, payload: Any, status: int = 200) -> Response:
        return Response(
            json.dumps(payload, ensure_ascii=False, indent=2),
            status=status,
            mimetype="application/json",
        )

    def html_response(self, body: str, status: int = 200) -> Response:
        return Response(body, status=status, mimetype="text/html; charset=utf-8")

    def redirect(self, location: str, status: int = 303) -> Response:
        return Response("", status=status, headers={"Location": location})

    @staticmethod
    def wants_json(request: Request) -> bool:
        accept = request.headers.get("Accept", "")
        return "application/json" in accept or request.args.get("format") == "json"

    def current_session(self, request: Request):
        sid = request.cookies.get(COOKIE_NAME)
        return self.sessions.get(sid), sid

    @staticmethod
    def cookie_note(request: Request) -> str:
        header = request.headers.get("Cookie")
        if not header:
            return "请求没有 Cookie 头"
        if COOKIE_NAME not in header:
            return f"Cookie 头中没有 {COOKIE_NAME}"
        return f"Cookie 头存在但未解析到 {COOKIE_NAME} 值"

    def layout(self, title: str, body: str, principal: str | None = None) -> str:
        user = (
            f'<span class="muted">主体：{escape(principal)}</span>' if principal else ""
        )
        return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)}</title><style>{_STYLE}</style></head>
<body><header>
  <strong>MySpace 企业工作台</strong>
  <nav>
    <a href="/">首页</a>
    <a href="/visitor/home">访客首页</a>
    <a href="/visitor/board">访客公告板</a>
    <a href="/console">登录端控制台</a>
    <a href="/api/audit">审计结果</a>
  </nav>
  {user}
</header><main>{body}</main></body></html>"""

    def deny_page(
        self,
        request: Request,
        reason: str,
        detail: str,
        *,
        status: int = 403,
        back: str = "/visitor/home",
    ) -> Response:
        if self.wants_json(request):
            return self.json_response(
                {"ok": False, "reason": reason, "detail": detail}, status=status
            )
        cookie_hint = ""
        if reason == REASON_SESSION_COOKIE_MISSING:
            cookie_hint = (
                '<p class="muted">若你正在浏览器中操作，这通常意味着浏览器因 '
                "SameSite/Secure/域名策略或隐私模式静默丢弃了会话 cookie；"
                "请在正常浏览器中重新完成统一认证。</p>"
            )
        body = f"""
<section class="card banner-deny">
  <h1>操作被拒绝 <span class="badge denied">HTTP {status}</span></h1>
  <p>审计原因码：<span class="reason">{escape(reason)}</span></p>
  <p>{escape(detail)}</p>
  {cookie_hint}
  <p><a href="{escape(back)}">返回安全页面</a> · <a href="/api/audit">查看审计结果</a></p>
</section>"""
        return self.html_response(self.layout("操作被拒绝", body), status=status)

    def session_required(self, request: Request, target: str) -> Response:
        self.audit.record(
            stage="page_access",
            outcome="denied",
            reason=REASON_SESSION_COOKIE_MISSING,
            detail=(
                f"访问 {target} 时没有可用的 {COOKIE_NAME} 会话 cookie"
                f"（{self.cookie_note(request)}）；未建立访客会话"
            ),
            path=request.path,
        )
        return self.deny_page(
            request,
            REASON_SESSION_COOKIE_MISSING,
            f"访问 {target} 需要先通过企业统一认证建立访客会话。",
            status=401,
            back="/",
        )

    def kit_error_response(self, exc: ApprovalKitError, request: Request) -> Response:
        self.audit.record(
            stage="approval_api",
            outcome="denied",
            reason=exc.reason,
            detail=exc.detail,
            path=request.path,
        )
        return self.deny_page(request, exc.reason, exc.detail, status=exc.status)

    # -- routing ----------------------------------------------------------

    def dispatch(self, request: Request) -> Response:
        method = request.method
        path = request.path

        if method == "GET" and path == "/":
            return self.index()
        if method == "GET" and path == "/healthz":
            return self.json_response(
                {"ok": True, "service": "approval-elevation-example"}
            )

        if method == "GET" and path == "/auth/sso-callback":
            return self.sso_callback(request)
        if method == "GET" and path == "/visitor/home":
            return self.visitor_home(request)
        if method == "GET" and path == "/visitor/board":
            return self.visitor_board(request)
        if method == "POST" and path == "/elevation/request":
            return self.elevation_request(request)

        match = re.fullmatch(r"/approvals/([A-Za-z0-9_-]+)", path)
        if method == "GET" and match:
            return self.approval_case_page(request, match.group(1))

        match = re.fullmatch(r"/approvals/([A-Za-z0-9_-]+)/steps/([12])", path)
        if method == "POST" and match:
            return self.approval_step(request, match.group(1), int(match.group(2)))

        if method == "GET" and path == "/auth/elevate":
            return self.elevate(request)
        if method == "GET" and path == "/console":
            return self.console(request)
        if method == "GET" and path == "/api/session":
            return self.api_session(request)
        if method == "GET" and path == "/api/audit":
            return self.api_audit()

        body = (
            "<section class='card'><h1>404</h1><p>路径不存在：<code>"
            + escape(path)
            + "</code></p></section>"
        )
        return self.html_response(self.layout("404", body), status=404)

    # -- pages and handlers ----------------------------------------------

    def index(self) -> Response:
        body = """
<section class="card">
  <h1>企业统一认证后的访客会话与两步审批提升</h1>
  <p>本示例演示：统一认证先建立 <span class="badge visitor">visitor</span> 访客会话，
  两个独立审批结果齐备后，由登录端 <code>/auth/elevate</code> 消费一次性、会话绑定的证明，
  把<strong>同一会话</strong>提升为 <span class="badge elevated">elevated</span>，
  并推进真实的状态代次 <code>generation</code>。</p>
  <ol>
    <li>模拟统一认证回调：<a href="/auth/sso-callback?principal=alice">/auth/sso-callback?principal=alice</a></li>
    <li>在<a href="/visitor/home">访客首页</a>发起提升申请，进入审批路径 <code>/approvals/&lt;case&gt;</code></li>
    <li>分别提交第 1、2 步独立审批结果（审批人不同，主体归属始终是申请人）</li>
    <li>第 2 步完成后 303 跨重定向交付证明到登录端 <code>/auth/elevate</code></li>
    <li>查看<a href="/console">登录端控制台</a>与<a href="/api/audit">审计结果</a></li>
  </ol>
  <p class="muted">命令行完整脚本（含旧证明重放、跨会话复用、cookie 静默丢弃）：
  <code>.venv/bin/python examples/approval_elevation/demo.py</code></p>
</section>"""
        return self.html_response(self.layout("审批提升示例", body))

    def sso_callback(self, request: Request) -> Response:
        principal = request.args.get("principal", "").strip()
        if not _PRINCIPAL_RE.fullmatch(principal):
            self.audit.record(
                stage="sso_callback",
                outcome="denied",
                reason="sso_principal_missing",
                detail=(
                    "企业统一认证回调缺少合法 principal 断言"
                    "（示例用 ?principal= 模拟 SSO 主体；生产环境必须验签 OIDC/SAML 断言）"
                ),
                path=request.path,
            )
            return self.deny_page(
                request,
                "sso_principal_missing",
                "统一认证回调缺少合法的主体标识。",
                status=400,
                back="/",
            )
        state = self.sessions.create_visitor(principal)
        self.audit.record(
            stage="sso_visitor_established",
            outcome="ok",
            detail=(
                f"企业统一认证成功，主体 {principal} 暂时以访客身份显示部分页面；"
                f"签发 {COOKIE_NAME} 会话 cookie，初始状态代次 generation={state.generation}"
            ),
            session_id=state.sid,
            principal=principal,
            generation=state.generation,
            path=request.path,
        )
        response = self.redirect("/visitor/home")
        response.set_cookie(
            COOKIE_NAME,
            state.sid,
            max_age=3600,
            httponly=True,
            samesite="Lax",
            path="/",
        )
        return response

    def visitor_home(self, request: Request) -> Response:
        state, _sid = self.current_session(request)
        if state is None:
            return self.session_required(request, "/visitor/home")
        if state.role == ROLE_ELEVATED:
            banner = (
                '<section class="card banner-ok"><h2>会话已提升</h2>'
                f'<p>当前已是 <span class="badge elevated">elevated</span>，'
                f"真实代次 <code>generation={state.generation}</code>；"
                '<a href="/console">进入登录端控制台 →</a></p></section>'
            )
        else:
            banner = """
<section class="card">
  <h2>发起两步审批</h2>
  <p class="muted">申请会创建绑定当前会话与主体的审批案件；两个独立审批结果齐备后，
  登录端才会提升会话。</p>
  <form method="post" action="/elevation/request">
    <button type="submit">申请提升（两步审批）</button>
  </form>
</section>"""
        progress = f"{state.approval_steps}/2 步"
        case_line = escape(state.case_id) if state.case_id else "尚未发起"
        body = f"""
<section class="card">
  <h1>访客工作台</h1>
  <p>企业统一认证已确认主体 <strong>{escape(state.principal)}</strong>，
  当前以 <span class="badge visitor">visitor</span> 身份访问允许的页面。</p>
  <dl class="meta">
    <dt>会话标识</dt><dd><code>{escape(short_id(state.sid))}</code>（仅展示后缀）</dd>
    <dt>状态代次</dt><dd><code id="generation">generation={state.generation}</code></dd>
    <dt>审批进度</dt><dd>{progress}；案件 <code>{case_line}</code></dd>
  </dl>
</section>
{banner}
<section class="card">
  <h2>访客可操作范围</h2>
  <ul>
    <li><a href="/visitor/home">访客首页</a>：查看主体归属、会话代次与审批进度</li>
    <li><a href="/visitor/board">访客公告板</a>：阅读企业公告（访客可读）</li>
    <li>提交提升申请，进入审批路径 <code>/approvals/&lt;case_id&gt;</code></li>
  </ul>
  <p class="muted">任何提升失败（证明重放、跨会话复用、cookie 丢失）都不会收回这些访客能力。</p>
</section>"""
        return self.html_response(self.layout("访客首页", body, state.principal))

    def visitor_board(self, request: Request) -> Response:
        state, _sid = self.current_session(request)
        if state is None:
            return self.session_required(request, "/visitor/board")
        body = f"""
<section class="card">
  <h1>访客公告板</h1>
  <p class="muted">本页面属于统一认证后即可展示的“部分页面”，访客会话可稳定访问。</p>
  <table>
    <tr><th>公告</th><th>说明</th></tr>
    <tr><td>企业统一认证上线</td><td>统一认证成功后先进入访客模式，敏感操作需两步审批提升。</td></tr>
    <tr><td>审批流程</td><td>直属主管 → 安全合规，两个独立结果齐备后由登录端提升会话。</td></tr>
    <tr><td>当前代次</td><td><code>generation={state.generation}</code>（{escape(state.principal)} / {state.role}）</td></tr>
  </table>
  <p><a href="/visitor/home">返回访客首页</a></p>
</section>"""
        return self.html_response(self.layout("访客公告板", body, state.principal))

    def elevation_request(self, request: Request) -> Response:
        state, _sid = self.current_session(request)
        if state is None:
            return self.session_required(request, "/elevation/request")
        if state.role == ROLE_ELEVATED:
            return self.redirect("/console")
        case = self.workflow.request_elevation(state)
        return self.redirect(f"/approvals/{case.case_id}")

    def approval_case_page(self, request: Request, case_id: str) -> Response:
        if not _CASE_ID_RE.fullmatch(case_id):
            return self.html_response("<h1>404</h1>", status=404)
        case = self.approvals.get_case(case_id)
        if case is None:
            self.audit.record(
                stage="approval_console",
                outcome="denied",
                reason="approval_case_unknown",
                detail=f"审批控制台访问了不存在的案件 {case_id!r}",
                path=request.path,
            )
            body = "<section class='card'><h1>案件不存在</h1><p><a href='/visitor/home'>返回访客首页</a></p></section>"
            return self.html_response(self.layout("案件不存在", body), status=404)
        state = self.sessions.get(case.session_id)
        body = self.render_case(case, state)
        return self.html_response(
            self.layout(f"审批案件 {short_id(case.case_id)}", body, case.subject)
        )

    def render_case(self, case: Any, state: Any) -> str:
        rows = []
        step_meta = {
            1: ("第一步 · 直属主管审批", "lead.wang"),
            2: ("第二步 · 安全合规审批", "security.chen"),
        }
        for step in (1, 2):
            result = case.results.get(step)
            title, default_approver = step_meta[step]
            if result is None:
                form = f"""
<form method="post" action="/approvals/{case.case_id}/steps/{step}">
  <strong>{title}</strong><br>
  审批人主体 <input name="approver" value="{default_approver}" size="16">
  <select name="decision">
    <option value="approved">approved</option>
    <option value="rejected">rejected</option>
  </select>
  <input name="comment" placeholder="审批意见" size="36">
  <button type="submit">提交第 {step} 步独立结果</button>
</form>"""
                rows.append(
                    f"<tr><td>{title}</td><td><span class='badge visitor'>pending</span></td>"
                    f"<td colspan='3'>{form}</td></tr>"
                )
            else:
                badge_class = "ok" if result.decision == "approved" else "denied"
                rows.append(
                    f"<tr><td>{title}</td>"
                    f"<td><span class='badge {badge_class}'>{escape(result.decision)}</span></td>"
                    f"<td>{escape(result.approver)}</td>"
                    f"<td>{escape(result.comment or '—')}</td>"
                    f"<td><code>{escape(result.result_id[-12:])}</code></td></tr>"
                )
        status_badge = {
            "pending": "visitor",
            "fully_approved": "elevated",
            "rejected": "denied",
        }[case.status()]
        next_hint = ""
        if case.fully_approved():
            next_hint = (
                '<p class="muted">两步结果齐备：第 2 步提交响应会 303 跨重定向交付一次性证明到 '
                "<code>/auth/elevate</code>，由登录端提升会话。</p>"
            )
        elif case.status() == "rejected":
            next_hint = '<p class="muted">案件已拒绝：访客会话范围保持可用，可重新发起申请。</p>'
        generation_line = f"；当前代次 generation={state.generation}" if state else ""
        return f"""
<section class="card">
  <h1>审批控制台 <span class="badge {status_badge}">{case.status()}</span></h1>
  <dl class="meta">
    <dt>案件</dt><dd><code>{escape(case.case_id)}</code></dd>
    <dt>审批主体归属</dt><dd><strong>{escape(case.subject)}</strong>（两步审批都归属该企业主体，不随审批人切换）</dd>
    <dt>绑定会话</dt><dd><code>{escape(short_id(case.session_id))}</code>{generation_line}</dd>
  </dl>
  <table>
    <tr><th>步骤</th><th>决定</th><th>审批人</th><th>意见</th><th>结果编号</th></tr>
    {"".join(rows)}
  </table>
  {next_hint}
  <p><a href="/visitor/home">返回访客首页</a></p>
</section>"""

    def approval_step(self, request: Request, case_id: str, step: int) -> Response:
        form = request.form
        approver = (form.get("approver") or "").strip()
        decision = (form.get("decision") or "").strip()
        comment = (form.get("comment") or "").strip()
        try:
            _result, case, _state, ticket = self.workflow.apply_decision(
                case_id,
                step=step,
                approver=approver,
                decision=decision,
                comment=comment,
                path=request.path,
            )
        except ApprovalKitError as exc:
            self.audit.record(
                stage="approval_decision",
                outcome="denied",
                reason=exc.reason,
                detail=exc.detail,
                path=request.path,
            )
            return self.deny_page(
                request,
                exc.reason,
                exc.detail,
                status=exc.status,
                back=f"/approvals/{case_id}",
            )
        if ticket is not None:
            # Cross-redirect delivery across the two legitimate paths:
            # /approvals/<case>/steps/2 (approval path) -> /auth/elevate
            # (login endpoint path), carrying the one-time proof.
            location = "/auth/elevate?" + urlencode({"ticket": ticket.token})
            return self.redirect(location)
        return self.redirect(f"/approvals/{case.case_id}")

    def elevate(self, request: Request) -> Response:
        token = request.args.get("ticket")
        if not token:
            event = self.audit.record(
                stage="session_elevate",
                outcome="denied",
                reason=REASON_TICKET_MISSING,
                detail="登录端 /auth/elevate 请求缺少 ticket 查询参数",
                path=request.path,
            )
            return self.deny_page(
                request, REASON_TICKET_MISSING, event.detail, status=400, back="/"
            )
        sid = request.cookies.get(COOKIE_NAME)
        outcome = self.workflow.consume_ticket(
            token,
            current_sid=sid,
            cookie_note=self.cookie_note(request),
            path=request.path,
        )
        if outcome.ok:
            return self.redirect("/console")
        return self.deny_page(
            request,
            outcome.reason or "elevation_denied",
            outcome.detail,
            status=403,
        )

    def console(self, request: Request) -> Response:
        state, _sid = self.current_session(request)
        if state is None:
            return self.session_required(request, "/console")
        if state.role != ROLE_ELEVATED:
            self.audit.record(
                stage="console_access",
                outcome="denied",
                reason=REASON_ELEVATED_REQUIRED,
                detail=(
                    f"会话 {short_id(state.sid)} 主体 {state.principal} 仍为 "
                    f"visitor（generation={state.generation}），禁止进入登录端控制台"
                ),
                session_id=state.sid,
                principal=state.principal,
                generation=state.generation,
                path=request.path,
            )
            return self.deny_page(
                request,
                REASON_ELEVATED_REQUIRED,
                "控制台仅对完成两步审批并被登录端提升的会话开放。",
                status=403,
            )
        case = self.approvals.get_case(state.case_id) if state.case_id else None
        chain = ""
        if case is not None:
            chain = (
                "<ul>"
                + "".join(
                    f"<li>第 {result.step} 步：{escape(result.approver)} → {escape(result.decision)} "
                    f"（归属主体 {escape(result.subject)}，结果 <code>{escape(result.result_id[-12:])}</code>）</li>"
                    for result in sorted(
                        case.results.values(), key=lambda item: item.step
                    )
                )
                + "</ul>"
            )
        body = f"""
<section class="card banner-ok">
  <h1>登录端控制台 <span class="badge elevated">elevated</span></h1>
  <p>会话已由登录端完成提升，主体 <strong>{escape(state.principal)}</strong>，
  真实状态代次 <code id="generation">generation={state.generation}</code>。</p>
  <dl class="meta">
    <dt>会话标识</dt><dd><code>{escape(short_id(state.sid))}</code></dd>
    <dt>提升时间</dt><dd>{state.elevated_at:.3f}</dd>
  </dl>
</section>
<section class="card">
  <h2>审批过程主体归属链</h2>
  {chain}
</section>
<section class="card">
  <h2>提升后可用能力</h2>
  <ul>
    <li>发布企业公告、访问审批中台</li>
    <li>管理本主体的两步审批案件</li>
    <li>访客页面（<a href="/visitor/home">访客首页</a>、<a href="/visitor/board">公告板</a>）依然可访问</li>
  </ul>
</section>"""
        return self.html_response(self.layout("登录端控制台", body, state.principal))

    def api_session(self, request: Request) -> Response:
        state, _sid = self.current_session(request)
        if state is None:
            return self.json_response(
                {
                    "ok": False,
                    "reason": REASON_SESSION_COOKIE_MISSING,
                    "detail": f"request carries no {COOKIE_NAME} cookie",
                },
                status=401,
            )
        return self.json_response(
            {
                "ok": True,
                "session_id": state.sid,
                "session_short": short_id(state.sid),
                "principal": state.principal,
                "role": state.role,
                "generation": state.generation,
                "case_id": state.case_id,
                "approval_steps": state.approval_steps,
                "approval_status": state.approval_status,
            }
        )

    def api_audit(self) -> Response:
        return self.json_response({"ok": True, "events": self.audit.as_dicts()})


def create_app() -> ApprovalElevationApp:
    """Factory used by tests, the demo and WSGI servers."""
    return ApprovalElevationApp()


if __name__ == "__main__":  # pragma: no cover
    from werkzeug.serving import run_simple

    run_simple("127.0.0.1", 5000, create_app(), use_debugger=True)
