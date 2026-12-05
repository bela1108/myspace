# SPDX-License-Identifier: CC0-1.0
# This contribution is dedicated to the public domain (CC0 1.0).
"""Bottle Web 层: JSON API + 两张业务表单的 HTML 界面。

路由约定（同时接受 JSON、urlencoded 表单与 multipart 表单；经办人可用
``operator`` 字段或 ``X-Operator-Id`` 请求头标识）:

* 第一张表单（仅登记材料编号）:
  ``POST /api/materials``  字段 ``material_no``（必填）、
  ``nominal_owner``（名义所有者，可选）、``operator``（登记经办人）。
* 临时附件暂存:
  ``POST /api/temp-attachments``  multipart 字段 ``file`` + ``material_no``。
* 并发接手（登记唯一接收者）:
  ``POST /api/materials/<material_no>/claim``  字段 ``operator``。
* 第二张表单（只引用临时编号）:
  ``POST /api/materials/<material_no>/confirm``  字段 ``temp_id``、``operator``。
* 撤回:
  ``POST /api/materials/<material_no>/withdraw``  字段 ``operator``、``reason``。
* 查询绑定状态: ``GET /api/materials/<material_no>``。
* 临时内容下载（绑定鉴权，拒绝方拿不到字节）:
  ``GET /api/temp-attachments/<temp_id>/content``。
* 正式附件下载: ``GET /api/materials/<material_no>/attachment``。

HTML 表单入口在 ``/`` 与 ``/cases/<material_no>``，提交到 ``/ui/*``。
"""

from __future__ import annotations

import functools
import html
import json as json_module
import traceback
from typing import Any, Callable, Dict, Optional
from urllib.parse import quote

from bottle import Bottle, redirect, request, response

from .domain import (
    STAGE_CONFIRMED,
    STAGE_TEMPORARY,
    ST_SEALED,
    ST_WITHDRAWN,
    SealError,
    SealFlowService,
    case_to_dict,
    temp_to_dict,
)

__all__ = ["create_app"]


def create_app(
    service: Optional[SealFlowService] = None,
    ttl_seconds: Optional[float] = None,
    clock: Optional[Callable[[], float]] = None,
    storage_dir: Optional[str] = None,
) -> Bottle:
    """创建并返回 Bottle WSGI 应用；可注入测试用服务/时钟。"""
    if service is None:
        import os

        if ttl_seconds is None:
            ttl_seconds = float(os.environ.get("SEALFLOW_TEMP_TTL", "300"))
        if storage_dir is None:
            storage_dir = os.environ.get("SEALFLOW_STORAGE_DIR") or None
        service = SealFlowService(
            ttl_seconds=ttl_seconds, clock=clock, storage_dir=storage_dir
        )
    elif clock is not None or ttl_seconds is not None or storage_dir is not None:
        raise ValueError("传入 service 时不能同时传入时钟/TTL/存储目录参数")

    app = Bottle()
    app.config["sealflow.service"] = service

    # ------------------------------------------------------------------
    # 请求提取工具
    # ------------------------------------------------------------------
    def json_body() -> Optional[Dict[str, Any]]:
        try:
            data = request.json
        except Exception:
            return None
        return data if isinstance(data, dict) else None

    def field(*names: str, default: Any = None) -> Any:
        for name in names:
            value = request.params.get(name)
            if value is not None and str(value).strip() != "":
                return value
        data = json_body()
        if data:
            for name in names:
                value = data.get(name)
                if value is not None and str(value).strip() != "":
                    return value
        return default

    def operator() -> Optional[str]:
        header_value = (
            request.headers.get("X-Operator-Id")
            or request.headers.get("X-Operator")
            or request.headers.get("X-Clerk-Id")
        )
        if header_value and str(header_value).strip():
            return str(header_value).strip()
        value = field(
            "operator", "operator_id", "operatorId",
            "clerk", "clerk_id", "clerkId",
            "handler", "handler_id", "actor",
        )
        if value is None:
            return None
        text = str(value).strip()
        return text or None

    def api_error(handler: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(handler)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                return handler(*args, **kwargs)
            except SealError as exc:
                response.status = exc.status
                return exc.to_dict()
            except Exception:  # noqa: BLE001 - 边界统一兜底，错误细节写 stderr
                traceback.print_exc()
                response.status = 500
                return {
                    "ok": False,
                    "error": "internal_error",
                    "message": "服务器内部错误",
                }

        return wrapper

    def content_disposition(filename: str) -> str:
        ascii_fallback = filename.encode("ascii", "ignore").decode("ascii").strip()
        if not ascii_fallback:
            ascii_fallback = "attachment.bin"
        return (
            "attachment; filename=\"%s\"; filename*=UTF-8''%s"
            % (ascii_fallback.replace("\"", "_"), quote(filename))
        )

    # ------------------------------------------------------------------
    # 自描述索引与健康检查
    # ------------------------------------------------------------------
    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {"ok": True, "service": "sealflow", "status": "running"}

    @app.get("/api")
    @app.get("/api/index")
    def api_index() -> Dict[str, Any]:
        return {
            "service": "sealflow 封存审批两阶段流程",
            "phase_1": {"method": "POST", "path": "/api/materials",
                        "fields": ["material_no", "nominal_owner?", "operator?"]},
            "temp_upload": {"method": "POST", "path": "/api/temp-attachments",
                            "fields": ["file(multipart)", "material_no", "operator?"]},
            "claim": {"method": "POST",
                      "path": "/api/materials/<material_no>/claim",
                      "fields": ["operator"]},
            "phase_2_confirm": {"method": "POST",
                                "path": "/api/materials/<material_no>/confirm",
                                "fields": ["temp_id", "operator"]},
            "withdraw": {"method": "POST",
                         "path": "/api/materials/<material_no>/withdraw",
                         "fields": ["operator", "reason?"]},
            "status": {"method": "GET", "path": "/api/materials/<material_no>"},
            "temp_content": {"method": "GET",
                             "path": "/api/temp-attachments/<temp_id>/content",
                             "auth": "登记接收者/名义所有者/登记经办人/上传者"},
            "formal_content": {"method": "GET",
                                "path": "/api/materials/<material_no>/attachment"},
        }

    # ------------------------------------------------------------------
    # 第一张表单：仅登记材料编号
    # ------------------------------------------------------------------
    @app.post("/api/materials")
    @app.post("/api/cases")
    @api_error
    def register_material() -> Any:
        material_no = field(
            "material_no", "material_number", "material_code",
            "material", "code", "case_no",
        )
        owner = field(
            "nominal_owner", "nominal_owner_name", "owner", "owner_name",
        )
        case = service.register_material(
            material_no=material_no,
            nominal_owner=owner,
            operator=operator(),
        )
        response.status = 201
        return case_to_dict(case)

    @app.get("/api/materials")
    @app.get("/api/cases")
    @api_error
    def list_materials() -> Any:
        return [case_to_dict(case) for case in service.list_cases()]

    @app.get("/api/materials/<material_no>")
    @app.get("/api/cases/<material_no>")
    @api_error
    def get_material(material_no: str) -> Any:
        return case_to_dict(service.get_case(material_no))

    # ------------------------------------------------------------------
    # 并发接手：登记唯一接收者
    # ------------------------------------------------------------------
    @app.post("/api/materials/<material_no>/claim")
    @app.post("/api/cases/<material_no>/claim")
    @app.post("/api/materials/<material_no>/takeover")
    @api_error
    def claim_material(material_no: str) -> Any:
        case = service.claim(material_no, operator())
        return case_to_dict(case)

    # ------------------------------------------------------------------
    # 撤回：确定终态
    # ------------------------------------------------------------------
    @app.post("/api/materials/<material_no>/withdraw")
    @app.post("/api/cases/<material_no>/withdraw")
    @app.post("/api/materials/<material_no>/cancel")
    @api_error
    def withdraw_material(material_no: str) -> Any:
        reason = field("reason", "withdraw_reason", "note")
        case = service.withdraw(material_no, operator(), reason=reason)
        return case_to_dict(case)

    # ------------------------------------------------------------------
    # 临时附件上传（独立暂存步骤，返回不透明临时编号）
    # ------------------------------------------------------------------
    def _upload_temp(material_no: Optional[str]) -> Any:
        upload = (
            request.files.get("file")
            or request.files.get("attachment")
            or request.files.get("upload")
            or request.files.get("temp_file")
        )
        if upload is None:
            from .domain import InvalidRequest

            raise InvalidRequest(
                "请使用 multipart 表单上传附件文件（字段名 file）",
                code="file_required",
            )
        resolved_no = material_no or field(
            "material_no", "material_number", "material_code", "material",
        )
        temp = service.upload_temp(
            material_no=resolved_no,
            # 用原始文件名（保留中文等 Unicode）；safe_filename 会做路径与控制字符收敛，
            # 而存储/索引一律使用 temp_id，文件名绝不作为键。
            filename=getattr(upload, "raw_filename", None) or getattr(upload, "filename", None),
            content=upload.file.read(),
            content_type=getattr(upload, "content_type", None),
            operator=operator(),
        )
        response.status = 201
        return temp_to_dict(temp, service.now())

    @app.post("/api/temp-attachments")
    @app.post("/api/temp")
    @app.post("/api/attachments/temp")
    @api_error
    def upload_temp_collection() -> Any:
        return _upload_temp(None)

    @app.post("/api/materials/<material_no>/temp-attachments")
    @app.post("/api/cases/<material_no>/temp-attachments")
    @api_error
    def upload_temp_for_material(material_no: str) -> Any:
        return _upload_temp(material_no)

    @app.get("/api/temp-attachments/<temp_id>")
    @app.get("/api/attachments/temp/<temp_id>")
    @api_error
    def temp_metadata(temp_id: str) -> Any:
        temp = service.get_temp_metadata(temp_id, operator())
        return temp_to_dict(temp, service.now())

    @app.get("/api/temp-attachments/<temp_id>/content")
    @app.get("/api/temp-attachments/<temp_id>/download")
    @app.get("/api/attachments/temp/<temp_id>/content")
    @app.get("/api/attachments/temp/<temp_id>/download")
    @api_error
    def temp_content(temp_id: str) -> Any:
        temp, blob = service.read_temp_content(temp_id, operator())
        response.content_type = temp.content_type or "application/octet-stream"
        response.headers["Content-Disposition"] = content_disposition(temp.filename)
        response.headers["X-Temp-Id"] = temp.temp_id
        response.headers["Cache-Control"] = "no-store"
        return blob

    # ------------------------------------------------------------------
    # 第二张表单：只引用临时编号，由登记接收者确认
    # ------------------------------------------------------------------
    @app.post("/api/materials/<material_no>/confirm")
    @app.post("/api/cases/<material_no>/confirm")
    @app.post("/api/materials/<material_no>/submit")
    @app.post("/api/materials/<material_no>/resubmit")
    @app.post("/api/cases/<material_no>/submit")
    @api_error
    def confirm_material(material_no: str) -> Any:
        temp_id = field(
            "temp_id", "temp_no", "temp_number", "temporary_id",
            "temp", "temp_attachment_id", "attachment_ref", "reference",
        )
        case = service.confirm_attachment(material_no, temp_id, operator())
        return case_to_dict(case)

    @app.get("/api/materials/<material_no>/attachment")
    @app.get("/api/cases/<material_no>/attachment")
    @app.get("/api/materials/<material_no>/attachment/download")
    @api_error
    def formal_content(material_no: str) -> Any:
        attachment, blob = service.read_formal_attachment(material_no, operator())
        response.content_type = attachment.content_type or "application/octet-stream"
        response.headers["Content-Disposition"] = content_disposition(attachment.filename)
        response.headers["X-Temp-Id"] = attachment.temp_id
        response.headers["Cache-Control"] = "no-store"
        return blob

    # ------------------------------------------------------------------
    # HTML 界面（两张表单 + 状态页）
    # ------------------------------------------------------------------
    def page(title: str, body: str, status_code: int = 200) -> str:
        response.status = status_code
        response.content_type = "text/html; charset=UTF-8"
        return (
            "<!doctype html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            "<title>%s</title><style>"
            "body{font-family:-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;"
            "margin:0;background:#f4f6f8;color:#1f2933}"
            "header{background:#14304a;color:#fff;padding:18px 28px}"
            "main{max-width:980px;margin:24px auto;padding:0 16px}"
            ".card{background:#fff;border:1px solid #d9e0e7;border-radius:10px;"
            "padding:20px 24px;margin:18px 0;box-shadow:0 1px 2px rgba(0,0,0,.04)}"
            "h2{margin-top:0;font-size:19px} h3{font-size:15px;color:#52606d}"
            "label{display:block;font-size:13px;color:#52606d;margin:10px 0 4px}"
            "input[type=text],input[type=file]{width:100%%;box-sizing:border-box;"
            "padding:9px 10px;border:1px solid #bcccdc;border-radius:6px;font-size:14px}"
            "button{margin-top:14px;background:#1d6fa5;color:#fff;border:0;"
            "border-radius:6px;padding:10px 18px;font-size:14px;cursor:pointer}"
            "button.secondary{background:#52606d} button.danger{background:#b03a48}"
            "table{border-collapse:collapse;width:100%%;font-size:14px}"
            "th,td{border:1px solid #d9e0e7;padding:8px 10px;text-align:left;vertical-align:top}"
            "th{background:#f0f4f8;width:160px;color:#334e68}"
            ".badge{display:inline-block;padding:2px 10px;border-radius:999px;"
            "font-size:12px;background:#e4f0f6;color:#1d6fa5}"
            ".badge.sealed{background:#e3f6e8;color:#1e7a3c}"
            ".badge.withdrawn{background:#fde8e8;color:#b03a48}"
            ".badge.claimed{background:#fff3e0;color:#9a6200}"
            ".muted{color:#7b8794;font-size:12px} code{background:#f0f4f8;padding:1px 5px;"
            "border-radius:4px}"
            ".err{background:#fde8e8;border:1px solid #f5b7b1;color:#922b21;"
            "padding:12px 16px;border-radius:8px}"
            "a{color:#1d6fa5}"
            "</style></head><body>"
            "<header><h1 style=\"margin:0;font-size:20px\">封存审批 · 两阶段登记台</h1>"
            "<div class=muted style=\"color:#c7d6e3\">第一张表单登记材料编号，第二张表单引用临时附件</div></header>"
            "<main>%s</main></body></html>"
            % (html.escape(title), body)
        )

    def esc(value: Any) -> str:
        return html.escape("" if value is None else str(value), quote=True)

    def error_page(exc: SealError) -> str:
        body = (
            '<div class="card"><div class="err">'
            "<strong>%s（HTTP %s · %s）</strong><br>%s</div>"
            '<p><a href="/">返回登记台</a></p></div>'
            % (esc(exc.code), exc.status, esc(exc.code), esc(exc.message))
        )
        return page("操作未完成", body, status_code=exc.status)

    def status_badge(status: str) -> str:
        cls = status if status in (ST_SEALED, ST_WITHDRAWN, "claimed") else ""
        return '<span class="badge %s">%s</span>' % (cls, esc(status))

    @app.get("/")
    def home() -> str:
        body = """
        <div class="card">
          <h2>业务流程与绑定规则</h2>
          <p class="muted">系统在服务端维持三方绑定：<b>接收者</b>（并发接手胜出的经办人）、
          <b>名义所有者</b>（第一张表单登记）、<b>附件阶段</b>（无附件 → 临时暂存 → 已确认封存）。
          临时附件按不透明编号 <code>TMP-…</code> 隔离存储，文件名仅作展示。</p>
          <p class="muted">示例虚构经办人：<code>clerk_a</code>（经办人甲）、
          <code>clerk_b</code>（经办人乙）；示例名义所有者：<code>owner_wang</code>。</p>
        </div>

        <div class="card">
          <h2>第一张 Bottle 表单 · 仅登记材料编号</h2>
          <form method="post" action="/ui/register">
            <label>材料编号 material_no（必填）</label>
            <input type="text" name="material_no" placeholder="例如 MAT-2026-001" required>
            <label>名义所有者 nominal_owner（可选）</label>
            <input type="text" name="nominal_owner" placeholder="例如 owner_wang / 王某某">
            <label>登记经办人 operator</label>
            <input type="text" name="operator" value="clerk_a">
            <button type="submit">登记材料（不携带附件）</button>
          </form>
        </div>

        <div class="card">
          <h2>并发接手 · 登记唯一接收者</h2>
          <form method="post" action="/ui/claim">
            <label>材料编号</label>
            <input type="text" name="material_no" placeholder="MAT-2026-001" required>
            <label>接手经办人 operator（两个经办人并发提交时仅一个胜出）</label>
            <input type="text" name="operator" value="clerk_a" required>
            <button type="submit">接手登记</button>
          </form>
        </div>

        <div class="card">
          <h2>临时附件暂存 · 上传后获得临时编号</h2>
          <form method="post" action="/ui/upload" enctype="multipart/form-data">
            <label>材料编号</label>
            <input type="text" name="material_no" placeholder="MAT-2026-001" required>
            <label>上传经办人 operator</label>
            <input type="text" name="operator" value="clerk_a">
            <label>临时附件文件（同名文件也会按 TMP 编号隔离）</label>
            <input type="file" name="file" required>
            <button type="submit">上传为临时附件</button>
          </form>
        </div>

        <div class="card">
          <h2>第二张 Bottle 表单 · 只引用临时附件编号</h2>
          <form method="post" action="/ui/confirm">
            <label>材料编号</label>
            <input type="text" name="material_no" placeholder="MAT-2026-001" required>
            <label>临时附件编号 temp_id（TMP-…）</label>
            <input type="text" name="temp_id" placeholder="TMP-XXXXXXXXXXXXXXXXXXXXXXXX" required>
            <label>续交经办人 operator（只有登记的接手者可确认）</label>
            <input type="text" name="operator" value="clerk_a" required>
            <button type="submit">引用临时编号并确认</button>
          </form>
        </div>

        <div class="card">
          <h2>撤回 · 进入确定终态</h2>
          <form method="post" action="/ui/withdraw">
            <label>材料编号</label>
            <input type="text" name="material_no" placeholder="MAT-2026-001" required>
            <label>撤回经办人 operator（所有者/接收者/登记人）</label>
            <input type="text" name="operator" value="owner_wang" required>
            <label>撤回原因 reason（可选）</label>
            <input type="text" name="reason" placeholder="例如 材料补正">
            <button class="danger" type="submit">撤回材料单</button>
          </form>
        </div>

        <div class="card">
          <h2>查询材料绑定状态</h2>
          <form method="get" action="/cases">
            <label>材料编号</label>
            <input type="text" name="material_no" placeholder="MAT-2026-001" required>
            <button class="secondary" type="submit">查看状态页</button>
          </form>
          <p class="muted">JSON 接口见 <a href="/api">/api</a>，健康检查 <a href="/health">/health</a>。</p>
        </div>
        """
        return page("封存审批登记台", body)

    @app.get("/cases")
    def cases_lookup() -> Any:
        material_no = request.query.get("material_no")
        if not material_no:
            return redirect("/", 303)
        return redirect("/cases/" + quote(str(material_no).strip(), safe=""), 303)

    def render_case_page(case: Any, notice: Optional[str] = None) -> str:
        data = case_to_dict(case)
        att = data["attachment"]
        material = esc(data["material_no"])
        owner = esc(data["nominal_owner"] or "（未登记）")
        registrar = esc(data["created_by"] or "（未知）")
        receiver = esc(data["receiver"] or "（尚未接手）")
        receiver_default = esc(data["receiver"] or "clerk_a")
        withdraw_default = esc(
            data["nominal_owner"] or data["receiver"]
            or data["created_by"] or "clerk_a")
        rows = [
            ("材料编号", material),
            ("名义所有者", owner),
            ("登记经办人", registrar),
            ("登记接收者", receiver),
            ("材料单状态", status_badge(data["status"])),
            ("附件阶段", '<span class="badge">%s</span>' % esc(data["attachment_stage"])),
            ("临时编号", esc(", ".join(data["temp_ids"]) or "（无）")),
            ("正式附件", (
                esc("%s（%s 字节，sha256:%s…）"
                    % (att["filename"], att["size"], att["sha256"][:12]))
                if att else "（尚未确认绑定）")),
            ("撤回信息", esc("%s @ %s" % (data["withdrawn_by"], data["withdrawn_at"]))
             if data["withdrawn_by"] else "（无）"),
        ]
        table = "<table>" + "".join(
            "<tr><th>%s</th><td>%s</td></tr>" % (label, value) for label, value in rows
        ) + "</table>"
        events = "".join(
            "<li><code>%s</code> %s %s</li>"
            % (esc(ev.get("at", "")), esc(ev.get("action", "")),
               esc({k: v for k, v in ev.items()
                   if k not in ("at", "action")}))
            for ev in reversed(data["events"][-12:])
        ) or "<li class=muted>暂无事件</li>"
        notice_html = (
            '<div class="card"><div class="err" style="background:#e3f6e8;'
            'border-color:#9adcb0;color:#1e7a3c">{notice}</div></div>'.format(
                notice=esc(notice))
            if notice else ""
        )
        actions = f'''
        <div class="card"><h2>继续操作</h2>
        <form method="post" action="/ui/claim">
          <input type="hidden" name="material_no" value="{material}">
          <label>接手经办人</label>
          <input type="text" name="operator" value="{receiver_default}">
          <button>并发接手登记</button>
        </form>
        <form method="post" action="/ui/upload" enctype="multipart/form-data">
          <input type="hidden" name="material_no" value="{material}">
          <label>上传经办人</label>
          <input type="text" name="operator" value="{receiver_default}">
          <label>临时附件</label>
          <input type="file" name="file" required>
          <button>上传临时附件</button>
        </form>
        <form method="post" action="/ui/confirm">
          <input type="hidden" name="material_no" value="{material}">
          <label>临时编号 temp_id</label>
          <input type="text" name="temp_id" placeholder="TMP-…" required>
          <label>续交经办人（须为登记接收者）</label>
          <input type="text" name="operator" value="{receiver_default}" required>
          <button>第二张表单：确认附件</button>
        </form>
        <form method="post" action="/ui/withdraw">
          <input type="hidden" name="material_no" value="{material}">
          <label>撤回经办人</label>
          <input type="text" name="operator" value="{withdraw_default}">
          <label>原因</label>
          <input type="text" name="reason">
          <button class="danger">撤回</button>
        </form>
        </div>
        <div class="card"><h2>事件时间线</h2><ul class="muted">{events}</ul></div>
        '''
        body = (
            notice_html
            + f'<div class="card"><h2>材料 {material} 的三方绑定</h2>{table}</div>'
            + actions
        )
        return page("材料状态 " + data["material_no"], body)

    @app.get("/cases/<material_no>")
    def case_page(material_no: str) -> str:
        notice = request.query.get("notice")
        try:
            case = service.get_case(material_no)
        except SealError as exc:
            return error_page(exc)
        return render_case_page(case, notice=notice)

    def ui_redirect(material_no: str, notice: Optional[str] = None) -> Any:
        target = "/cases/" + quote(material_no, safe="")
        if notice:
            target += "?notice=" + quote(notice)
        return redirect(target, 303)

    @app.post("/ui/register")
    def ui_register() -> Any:
        try:
            case = service.register_material(
                request.forms.get("material_no"),
                nominal_owner=request.forms.get("nominal_owner"),
                operator=request.forms.get("operator"),
            )
        except SealError as exc:
            return error_page(exc)
        return ui_redirect(case.material_no, "材料已登记：第一张表单只记录材料编号")

    @app.post("/ui/claim")
    def ui_claim() -> Any:
        try:
            case = service.claim(
                request.forms.get("material_no"), request.forms.get("operator")
            )
        except SealError as exc:
            return error_page(exc)
        return ui_redirect(case.material_no,
                           "接手完成：登记接收者为 %s" % case.receiver)

    @app.post("/ui/upload")
    def ui_upload() -> Any:
        try:
            upload = request.files.get("file")
            if upload is None:
                from .domain import InvalidRequest

                raise InvalidRequest("缺少上传文件 file", code="file_required")
            temp = service.upload_temp(
                request.forms.get("material_no"),
                filename=getattr(upload, "raw_filename", None) or upload.filename,
                content=upload.file.read(),
                content_type=upload.content_type,
                operator=request.forms.get("operator"),
            )
        except SealError as exc:
            return error_page(exc)
        return ui_redirect(
            temp.material_no, "临时附件已暂存，临时编号 %s（请在第二张表单引用）"
            % temp.temp_id)

    @app.post("/ui/confirm")
    def ui_confirm() -> Any:
        try:
            case = service.confirm_attachment(
                request.forms.get("material_no"),
                request.forms.get("temp_id"),
                request.forms.get("operator"),
            )
        except SealError as exc:
            return error_page(exc)
        return ui_redirect(
            case.material_no, "第二张表单确认成功：附件已绑定并封存")
    
    @app.post("/ui/withdraw")
    def ui_withdraw() -> Any:
        try:
            case = service.withdraw(
                request.forms.get("material_no"),
                request.forms.get("operator"),
                reason=request.forms.get("reason"),
            )
        except SealError as exc:
            return error_page(exc)
        return ui_redirect(case.material_no, "材料单已撤回，进入确定终态")

    return app
