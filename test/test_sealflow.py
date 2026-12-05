# -*- coding: utf-8 -*-
# SPDX-License-Identifier: CC0-1.0
# This contribution is dedicated to the public domain (CC0 1.0).
"""封存审批两阶段流程的验收测试。

覆盖任务说明中的全部关键条款:
- 第一张表单只登记材料编号，第二张表单只引用临时编号;
- 接收者 / 名义所有者 / 附件阶段三方绑定在服务端维持且不可被表单改写;
- 并发接手恰好一个赢家，正常续交与撤回都进入确定终态;
- 临时附件 TTL 过期后不可确认/读取，过期替换与同名文件跨材料互不混档;
- 两个虚构经办人续交同一临时编号时只有登记接收者成功;
- 被拒绝的请求不暴露临时内容、不改变附件归属。

测试只用标准库 + 本地 bottle，WSGI 调用在进程内完成；另含一个基于
wsgiref 线程服务器的真实 HTTP 并发用例（沙箱禁止绑定端口时自动跳过）。
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
import threading
import uuid
from http.client import HTTPConnection
from socketserver import ThreadingMixIn
from urllib.parse import urlencode, urlparse
from wsgiref.simple_server import WSGIServer, make_server

import pytest

from sealflow.domain import (
    STAGE_CONFIRMED,
    STAGE_TEMPORARY,
    ST_CLAIMED,
    ST_SEALED,
    ST_WITHDRAWN,
    Conflict,
    Expired,
    Forbidden,
    InvalidRequest,
    NotFound,
    SealError,
    SealFlowService,
    case_to_dict,
)
from sealflow.web import create_app

CRLF = chr(13) + chr(10)


class FakeClock:
    def __init__(self, start=1700000000.0):
        self.value = start

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


class WSGIResponse:
    def __init__(self, status_line, headers, body):
        self.status_code = int(status_line.split(" ", 1)[0])
        self.status_line = status_line
        self.headers = {k.lower(): v for k, v in headers}
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.content = body or b""

    def json(self):
        return json.loads(self.content.decode("utf-8"))

    @property
    def text(self):
        return self.content.decode("utf-8", "replace")


class WSGIClient:
    def __init__(self, app):
        self.app = app

    def request(self, method, path, body=b"", headers=None, query=""):
        env = {
            "REQUEST_METHOD": method.upper(),
            "PATH_INFO": path,
            "QUERY_STRING": query or "",
            "SERVER_NAME": "testserver",
            "SERVER_PORT": "80",
            "wsgi.version": (1, 0),
            "wsgi.url_scheme": "http",
            "wsgi.input": io.BytesIO(body or b""),
            "wsgi.errors": sys.stderr,
            "wsgi.multithread": True,
            "wsgi.multiprocess": False,
            "wsgi.run_once": False,
        }
        for key, value in (headers or {}).items():
            upper = key.upper()
            if upper == "CONTENT-TYPE":
                env["CONTENT_TYPE"] = value
            elif upper == "CONTENT-LENGTH":
                env["CONTENT_LENGTH"] = str(value)
            else:
                env["HTTP_" + upper.replace("-", "_")] = value
        if body is not None and "CONTENT_LENGTH" not in env:
            env["CONTENT_LENGTH"] = str(len(body or b""))
        captured = {}

        def start_response(status, response_headers, exc_info=None):
            captured["status"] = status
            captured["headers"] = response_headers

        result = self.app(env, start_response)
        chunks = []
        try:
            for chunk in result:
                chunks.append(chunk)
        finally:
            close = getattr(result, "close", None)
            if callable(close):
                close()
        return WSGIResponse(captured["status"], captured["headers"], b"".join(chunks))

    def get(self, path, operator=None, query=""):
        headers = {"X-Operator-Id": operator} if operator else {}
        return self.request("GET", path, b"", headers, query=query)

    def post_json(self, path, payload, operator=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if operator:
            headers["X-Operator-Id"] = operator
        return self.request("POST", path, body, headers)

    def post_form(self, path, fields, operator=None):
        clean = {k: str(v) for k, v in fields.items() if v is not None}
        body = urlencode(clean).encode("utf-8")
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if operator:
            headers["X-Operator-Id"] = operator
        return self.request("POST", path, body, headers)

    def upload(self, path, fields, filename, content, field_name="file", operator=None):
        body, content_type = multipart_body(fields, [
            (field_name, filename, content, "application/octet-stream")])
        headers = {"Content-Type": content_type}
        if operator:
            headers["X-Operator-Id"] = operator
        return self.request("POST", path, body, headers)


def multipart_body(fields, files):
    boundary = "----sealflow-" + uuid.uuid4().hex
    delimiter = "--" + boundary
    chunks = []

    def add_text(text):
        chunks.append(text.encode("utf-8"))

    for name, value in fields.items():
        if value is None:
            continue
        add_text(delimiter + CRLF)
        add_text('Content-Disposition: form-data; name="' + name + '"' + CRLF)
        add_text(CRLF)
        add_text(str(value) + CRLF)
    for name, filename, content, content_type in files:
        if isinstance(content, str):
            content = content.encode("utf-8")
        add_text(delimiter + CRLF)
        add_text('Content-Disposition: form-data; name="' + name
                 + '"; filename="' + filename + '"' + CRLF)
        add_text("Content-Type: " + (content_type or "application/octet-stream") + CRLF)
        add_text(CRLF)
        chunks.append(content)
        add_text(CRLF)
    add_text(delimiter + "--" + CRLF)
    return b"".join(chunks), "multipart/form-data; boundary=" + boundary


def http_request(base, method, path, body=None, headers=None):
    parsed = urlparse(base)
    conn = HTTPConnection(parsed.hostname, parsed.port, timeout=15)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        data = response.read()
        return WSGIResponse(
            str(response.status) + " " + response.reason,
            response.getheaders(), data)
    finally:
        conn.close()


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def service(clock):
    return SealFlowService(ttl_seconds=60.0, clock=clock)


@pytest.fixture
def app(service):
    return create_app(service=service)


@pytest.fixture
def client(app):
    return WSGIClient(app)


def seed_two_clerks(service, material="MAT-DUAL-01", owner="owner_wang",
                   winner="clerk_a", loser="clerk_b",
                   filename="封存清单.txt", secret=b"DUAL-SECRET-CONTENT"):
    service.register_material(material, nominal_owner=owner, operator="registrar")
    service.claim(material, winner)
    temp = service.upload_temp(material, filename, secret, operator=winner)
    return temp


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# 领域服务层
# ---------------------------------------------------------------------------

def test_first_form_registers_material_number_only(service):
    case = service.register_material(
        "MAT-1", nominal_owner="owner_wang", operator="clerk_a")
    assert case.status == "registered"
    assert case.nominal_owner == "owner_wang"
    assert case.created_by == "clerk_a"
    assert case.receiver is None
    assert case.attachment_stage == "none"
    assert case.attachment is None
    assert case.temp_ids == []
    data = case_to_dict(case)
    assert data["material_no"] == "MAT-1"
    assert data["terminal"] is False
    with pytest.raises(Conflict) as exc:
        service.register_material("MAT-1")
    assert exc.value.code == "material_exists"
    with pytest.raises(InvalidRequest):
        service.register_material("   ")
    with pytest.raises(Conflict):
        service.register_material("mat-1")
    assert service.get_case("MAT-1").material_no == "MAT-1"


def test_three_way_binding_is_server_side_and_complete(service):
    service.register_material("MAT-BIND", "owner_z", "registrar")
    service.claim("MAT-BIND", "clerk_a")
    temp = service.upload_temp("MAT-BIND", "f.txt", b"abc", operator="clerk_a")
    case = service.confirm_attachment("MAT-BIND", temp.temp_id, "clerk_a")
    assert case.status == ST_SEALED
    assert case.receiver == "clerk_a"
    assert case.nominal_owner == "owner_z"
    assert case.attachment_stage == STAGE_CONFIRMED
    assert case.attachment.filename == "f.txt"
    assert case.attachment.sha256 == sha256(b"abc")


@pytest.mark.parametrize("round_index", range(12))
def test_concurrent_claim_has_exactly_one_winner(service, round_index):
    material = "MAT-RACE-" + str(round_index)
    service.register_material(material, nominal_owner="owner", operator="reg")
    outcomes = []
    barrier = threading.Barrier(2)

    def claim(operator):
        barrier.wait(timeout=5)
        try:
            case = service.claim(material, operator)
            outcomes.append((operator, "won", case.receiver))
        except SealError as exc:
            outcomes.append((operator, exc.code, exc.status))

    threads = [
        threading.Thread(target=claim, args=("clerk_a",)),
        threading.Thread(target=claim, args=("clerk_b",)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5)
        assert not thread.is_alive()
    won = [item for item in outcomes if item[1] == "won"]
    lost = [item for item in outcomes if item[1] == "already_claimed"]
    assert len(won) == 1
    assert len(lost) == 1
    assert lost[0][2] == 409
    final = service.get_case(material)
    assert final.status == ST_CLAIMED
    assert final.receiver == won[0][0]


def test_two_clerks_same_temp_only_registered_receiver_confirms(service):
    temp = seed_two_clerks(service)
    with pytest.raises(Forbidden) as exc:
        service.confirm_attachment("MAT-DUAL-01", temp.temp_id, "clerk_b")
    assert exc.value.status == 403
    assert exc.value.code == "not_registered_receiver"

    case = service.get_case("MAT-DUAL-01")
    assert case.status == ST_CLAIMED
    assert case.receiver == "clerk_a"
    assert case.nominal_owner == "owner_wang"
    assert case.attachment is None
    assert case.attachment_stage == STAGE_TEMPORARY

    stored = service._temps[temp.temp_id]
    assert stored.material_no == "MAT-DUAL-01"
    assert stored.consumed is False
    assert stored.blob == b"DUAL-SECRET-CONTENT"

    with pytest.raises(Forbidden):
        service.read_temp_content(temp.temp_id, "clerk_b")

    sealed = service.confirm_attachment("MAT-DUAL-01", temp.temp_id, "clerk_a")
    assert sealed.status == ST_SEALED
    assert sealed.attachment.sha256 == sha256(b"DUAL-SECRET-CONTENT")
    _attachment, blob = service.read_formal_attachment("MAT-DUAL-01", "clerk_a")
    assert blob == b"DUAL-SECRET-CONTENT"

    with pytest.raises(Forbidden):
        service.confirm_attachment("MAT-DUAL-01", temp.temp_id, "clerk_b")
    replay = service.confirm_attachment("MAT-DUAL-01", temp.temp_id, "clerk_a")
    assert replay.status == ST_SEALED


@pytest.mark.parametrize("round_index", range(12))
def test_concurrent_confirm_race_only_winner_succeeds(service, round_index):
    material = "MAT-CONF-" + str(round_index)
    temp = seed_two_clerks(service, material=material)
    results = []
    barrier = threading.Barrier(2)

    def confirm(operator):
        barrier.wait(timeout=5)
        try:
            service.confirm_attachment(material, temp.temp_id, operator)
            results.append((operator, "ok"))
        except SealError as exc:
            results.append((operator, exc.code))

    threads = [
        threading.Thread(target=confirm, args=("clerk_a",)),
        threading.Thread(target=confirm, args=("clerk_b",)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5)
        assert not thread.is_alive()
    assert dict(results) == {"clerk_a": "ok", "clerk_b": "not_registered_receiver"}
    assert service.get_case(material).status == ST_SEALED


def test_withdraw_is_deterministic_terminal(service):
    service.register_material("MAT-W", "owner_wang", "reg")
    service.claim("MAT-W", "clerk_a")
    temp = service.upload_temp("MAT-W", "x.txt", b"x", operator="clerk_a")

    with pytest.raises(Forbidden):
        service.withdraw("MAT-W", "stranger")
    case = service.withdraw("MAT-W", "owner_wang", reason="材料补正")
    assert case.status == ST_WITHDRAWN
    assert case.withdrawn_by == "owner_wang"

    with pytest.raises(Conflict) as exc:
        service.claim("MAT-W", "clerk_b")
    assert exc.value.code == "case_withdrawn"
    with pytest.raises(Conflict):
        service.confirm_attachment("MAT-W", temp.temp_id, "clerk_a")
    with pytest.raises(Conflict):
        service.upload_temp("MAT-W", "y.txt", b"y")
    with pytest.raises(Conflict) as exc2:
        service.withdraw("MAT-W", "owner_wang")
    assert exc2.value.code == "already_withdrawn"


def test_expired_temp_cannot_confirm_or_read(service, clock):
    service.register_material("MAT-EXP", "owner", "reg")
    service.claim("MAT-EXP", "clerk_a")
    temp = service.upload_temp("MAT-EXP", "old.txt", b"old", operator="clerk_a")
    clock.advance(61)
    assert service._temps[temp.temp_id].is_expired(service.now())
    with pytest.raises(Expired) as exc:
        service.confirm_attachment("MAT-EXP", temp.temp_id, "clerk_a")
    assert exc.value.status == 410
    assert exc.value.code == "attachment_expired"
    with pytest.raises(Expired):
        service.read_temp_content(temp.temp_id, "clerk_a")


def test_expired_replacement_and_same_name_cross_material_isolation(service, clock):
    service.register_material("M1", "owner1", "reg1")
    service.register_material("M2", "owner2", "reg2")
    service.claim("M1", "a1")
    service.claim("M2", "a2")

    old_m1 = service.upload_temp("M1", "同名清单.txt", b"OLD-M1", operator="a1")
    clock.advance(61)
    with pytest.raises(Expired):
        service.confirm_attachment("M1", old_m1.temp_id, "a1")

    replacement_m1 = service.upload_temp(
        "M1", "同名清单.txt", b"NEW-M1-REPLACEMENT", operator="a1")
    same_name_m2 = service.upload_temp(
        "M2", "同名清单.txt", b"OTHER-M2", operator="a2")

    assert replacement_m1.temp_id != old_m1.temp_id
    assert same_name_m2.temp_id not in (old_m1.temp_id, replacement_m1.temp_id)
    assert replacement_m1.filename == same_name_m2.filename == "同名清单.txt"

    with pytest.raises(Conflict) as exc:
        service.confirm_attachment("M1", same_name_m2.temp_id, "a1")
    assert exc.value.code == "temp_material_mismatch"
    with pytest.raises(Conflict):
        service.confirm_attachment("M2", replacement_m1.temp_id, "a2")

    sealed_m1 = service.confirm_attachment("M1", replacement_m1.temp_id, "a1")
    sealed_m2 = service.confirm_attachment("M2", same_name_m2.temp_id, "a2")
    _att_m1, blob_m1 = service.read_formal_attachment("M1", "a1")
    _att_m2, blob_m2 = service.read_formal_attachment("M2", "a2")
    assert blob_m1 == b"NEW-M1-REPLACEMENT"
    assert blob_m2 == b"OTHER-M2"
    assert sealed_m1.attachment.sha256 == sha256(b"NEW-M1-REPLACEMENT")
    assert sealed_m2.attachment.sha256 == sha256(b"OTHER-M2")

    assert service._temps[old_m1.temp_id].blob == b"OLD-M1"
    assert service._temps[replacement_m1.temp_id].blob == b"NEW-M1-REPLACEMENT"
    assert service._temps[same_name_m2.temp_id].blob == b"OTHER-M2"


def test_filename_is_sanitized_but_storage_key_is_temp_id(service):
    service.register_material("M-FN", nominal_owner="o", operator="r")
    first = service.upload_temp("M-FN", "../../../etc/passwd", b"x")
    assert first.filename == "passwd"
    second = service.upload_temp("M-FN", "a/b" + chr(92) + "c.txt", b"y")
    assert "/" not in second.filename
    assert chr(92) not in second.filename
    assert first.temp_id.startswith("TMP-")
    assert first.temp_id != second.temp_id
    assert first.temp_id in service._temps


def test_upload_requires_existing_material(service):
    with pytest.raises(NotFound) as exc:
        service.upload_temp("GHOST", "f.txt", b"x")
    assert exc.value.code == "material_not_found"


# ---------------------------------------------------------------------------
# HTTP / WSGI 层
# ---------------------------------------------------------------------------

def test_http_health_and_chinese_forms(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["ok"] is True

    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    body = response.text
    for term in ("第一张 Bottle 表单", "材料编号", "第二张 Bottle 表单",
                 "临时附件编号", "接收者", "名义所有者", "并发接手", "撤回"):
        assert term in body, term
    assert body.count("<form") >= 5


def test_http_two_phase_happy_path_and_rejected_clerk_no_leak(client):
    secret = "HTTP-SECRET-字节内容-9f3a2b".encode("utf-8")

    response = client.post_json("/api/materials", {
        "material_no": "HTTP-M1",
        "nominal_owner": "owner_wang",
        "operator": "registrar",
    })
    assert response.status_code == 201, response.text
    registered = response.json()
    assert registered["material_no"] == "HTTP-M1"
    assert registered["status"] == "registered"
    assert registered["attachment_stage"] == "none"
    assert registered["attachment"] is None

    response = client.get("/api/materials/HTTP-M1")
    assert response.status_code == 200
    assert response.json()["nominal_owner"] == "owner_wang"

    response = client.post_form("/api/materials/HTTP-M1/claim", {"operator": "clerk_a"})
    assert response.status_code == 200, response.text
    assert response.json()["receiver"] == "clerk_a"

    response = client.upload(
        "/api/temp-attachments",
        {"material_no": "HTTP-M1", "operator": "clerk_a"},
        "封存清单.txt", secret)
    assert response.status_code == 201, response.text
    temp = response.json()
    temp_id = temp["temp_id"]
    assert temp_id.startswith("TMP-")
    assert temp["filename"] == "封存清单.txt"
    assert temp["size"] == len(secret)

    response = client.post_json(
        "/api/materials/HTTP-M1/confirm",
        {"temp_id": temp_id, "operator": "clerk_b"})
    assert response.status_code == 403
    error = response.json()
    assert error["error"] == "not_registered_receiver"
    assert "HTTP-SECRET" not in response.text
    assert "9f3a2b" not in response.text

    response = client.get("/api/temp-attachments/" + temp_id + "/content",
                          operator="clerk_b")
    assert response.status_code == 403
    assert b"HTTP-SECRET" not in response.content

    response = client.get("/api/temp-attachments/" + temp_id, operator="clerk_b")
    assert response.status_code == 403

    status = client.get("/api/materials/HTTP-M1").json()
    assert status["receiver"] == "clerk_a"
    assert status["nominal_owner"] == "owner_wang"
    assert status["status"] == ST_CLAIMED
    assert status["attachment"] is None

    response = client.post_json(
        "/api/materials/HTTP-M1/confirm",
        {"temp_id": temp_id, "operator": "clerk_a",
         "receiver": "clerk_b", "nominal_owner": "HACKER"})
    assert response.status_code == 200, response.text
    done = response.json()
    assert done["status"] == ST_SEALED
    assert done["receiver"] == "clerk_a"
    assert done["nominal_owner"] == "owner_wang"
    assert done["attachment"]["filename"] == "封存清单.txt"

    response = client.get("/api/materials/HTTP-M1/attachment", operator="clerk_a")
    assert response.status_code == 200
    assert response.content == secret
    assert "attachment" in response.headers["content-disposition"]

    response = client.get("/api/materials/HTTP-M1/attachment", operator="clerk_b")
    assert response.status_code == 403

    response = client.get("/api/temp-attachments/" + temp_id + "/content",
                          operator="clerk_a")
    assert response.status_code == 200
    assert response.content == secret


def test_http_expiry_replacement_isolated_over_wsgi():
    clock = FakeClock()
    local_service = SealFlowService(ttl_seconds=1.0, clock=clock)
    local_client = WSGIClient(create_app(service=local_service))

    response = local_client.post_json("/api/materials", {
        "material_no": "EXP-1", "nominal_owner": "o", "operator": "r"})
    assert response.status_code == 201
    assert local_client.post_form(
        "/api/materials/EXP-1/claim", {"operator": "a"}).status_code == 200

    response = local_client.upload(
        "/api/temp-attachments", {"material_no": "EXP-1", "operator": "a"},
        "same.txt", b"OLD-CONTENT")
    old_id = response.json()["temp_id"]

    clock.advance(1.1)
    response = local_client.post_form(
        "/api/materials/EXP-1/confirm",
        {"temp_id": old_id, "operator": "a"})
    assert response.status_code == 410
    assert response.json()["error"] == "attachment_expired"
    assert local_client.get(
        "/api/temp-attachments/" + old_id + "/content", operator="a").status_code == 410

    response = local_client.upload(
        "/api/temp-attachments", {"material_no": "EXP-1", "operator": "a"},
        "same.txt", b"NEW-CONTENT")
    new_id = response.json()["temp_id"]
    assert new_id != old_id

    response = local_client.post_form(
        "/api/materials/EXP-1/confirm",
        {"temp_id": new_id, "operator": "a"})
    assert response.status_code == 200, response.text
    assert response.json()["status"] == ST_SEALED
    response = local_client.get("/api/materials/EXP-1/attachment", operator="a")
    assert response.status_code == 200
    assert response.content == b"NEW-CONTENT"


def test_http_concurrent_claim_race_through_wsgi(client):
    assert client.post_json(
        "/api/materials", {"material_no": "RACE-HTTP", "operator": "reg"}
    ).status_code == 201
    outcomes = []
    barrier = threading.Barrier(2)

    def hit(operator):
        barrier.wait(timeout=5)
        response = client.post_form(
            "/api/materials/RACE-HTTP/claim", {"operator": operator})
        outcomes.append((operator, response.status_code, response.json().get("error")))

    threads = [
        threading.Thread(target=hit, args=("clerk_a",)),
        threading.Thread(target=hit, args=("clerk_b",)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(5)
        assert not thread.is_alive()
    by_operator = {op: code for op, code, _ in outcomes}
    assert sorted(by_operator.values()) == [200, 409]
    winner = next(op for op, code in by_operator.items() if code == 200)
    assert client.get("/api/materials/RACE-HTTP").json()["receiver"] == winner
    loser = next(op for op, code in by_operator.items() if code == 409)
    loser_error = next(err for op, code, err in outcomes if op == loser)
    assert loser_error == "already_claimed"


def test_http_ui_forms_redirect_status_and_withdraw(client):
    response = client.post_form("/ui/register", {
        "material_no": "UI-1",
        "nominal_owner": "owner_wang",
        "operator": "clerk_a",
    })
    assert response.status_code == 303
    location_path = urlparse(response.headers["location"]).path
    assert location_path.startswith("/cases/UI-1")

    page = client.request("GET", location_path)
    assert page.status_code == 200
    assert "UI-1" in page.text and "owner_wang" in page.text
    assert "三方绑定" in page.text

    setup = seed_two_clerks(client.app.config["sealflow.service"], material="UI-DUAL")
    response = client.post_form("/ui/confirm", {
        "material_no": "UI-DUAL",
        "temp_id": setup.temp_id,
        "operator": "clerk_b",
    })
    assert response.status_code == 403
    assert "not_registered_receiver" in response.text

    response = client.post_form("/ui/withdraw", {
        "material_no": "UI-1",
        "operator": "owner_wang",
        "reason": "材料补正",
    })
    assert response.status_code == 303
    page = client.get("/cases/UI-1")
    assert page.status_code == 200
    assert ST_WITHDRAWN in page.text

    response = client.post_form(
        "/api/materials/UI-1/claim", {"operator": "clerk_b"})
    assert response.status_code == 409
    assert response.json()["error"] == "case_withdrawn"


def test_api_index_and_root_app_entry():
    import app as root_app

    assert callable(root_app.app)
    assert root_app.application is root_app.app
    root_client = WSGIClient(root_app.app)
    assert root_client.get("/health").json()["ok"] is True
    index = root_client.get("/api").json()
    assert "phase_1" in index and "phase_2_confirm" in index


# ---------------------------------------------------------------------------
# 真实线程 WSGI 服务器上的端到端并发冒烟（沙箱禁端口时跳过）
# ---------------------------------------------------------------------------

class ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


@pytest.fixture
def live_server():
    live_service = SealFlowService(ttl_seconds=300.0)
    live_app = create_app(service=live_service)
    try:
        httpd = make_server("127.0.0.1", 0, live_app,
                           server_class=ThreadingWSGIServer)
    except OSError as exc:  # 某些沙箱禁止绑定监听端口
        pytest.skip("无法绑定本地 WSGI 端口: %r" % exc)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:%d" % port
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(5)


def test_live_server_two_clerk_concurrent_confirm(live_server):
    base = live_server

    response = http_request(base, "POST", "/api/materials",
                            json.dumps({"material_no": "LIVE-1",
                                        "nominal_owner": "owner",
                                        "operator": "reg"}).encode("utf-8"),
                            {"Content-Type": "application/json"})
    assert response.status_code == 201, response.text

    response = http_request(base, "POST", "/api/materials/LIVE-1/claim",
                             form_body({"operator": "clerk_a"}),
                             {"Content-Type": "application/x-www-form-urlencoded"})
    assert response.status_code == 200, response.text

    body, content_type = multipart_body(
        {"material_no": "LIVE-1", "operator": "clerk_a"},
        [("file", "live.txt", b"LIVE-SECRET-BYTES", "text/plain")])
    response = http_request(base, "POST", "/api/temp-attachments", body,
                            {"Content-Type": content_type})
    assert response.status_code == 201, response.text
    temp_id = response.json()["temp_id"]

    outcomes = []
    barrier = threading.Barrier(2)

    def confirm(operator):
        barrier.wait(timeout=10)
        payload = json.dumps({"temp_id": temp_id, "operator": operator}).encode("utf-8")
        result = http_request(base, "POST", "/api/materials/LIVE-1/confirm",
                              payload, {"Content-Type": "application/json"})
        outcomes.append((operator, result.status_code))

    threads = [
        threading.Thread(target=confirm, args=("clerk_a",)),
        threading.Thread(target=confirm, args=("clerk_b",)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(15)
        assert not thread.is_alive()
    assert dict(outcomes) == {"clerk_a": 200, "clerk_b": 403}

    response = http_request(
        base, "GET", "/api/temp-attachments/" + temp_id + "/content",
        headers={"X-Operator-Id": "clerk_b"})
    assert response.status_code == 403
    assert b"LIVE-SECRET-BYTES" not in response.content

    response = http_request(base, "GET", "/api/materials/LIVE-1/attachment",
                             headers={"X-Operator-Id": "clerk_a"})
    assert response.status_code == 200
    assert response.content == b"LIVE-SECRET-BYTES"
