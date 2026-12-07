from __future__ import annotations

from starlette.diagnostics import CLEARANCE_SCOPE_KEY, DiagnosticClearance
from starlette.middleware.errors import ServerErrorMiddleware
from starlette.testclient import TestClient
from starlette.types import ASGIApp, Receive, Scope, Send
from tests.types import TestClientFactory


class IdentityMiddleware:
    """
    In-process identity: caps the diagnostic clearance for the request.
    """

    def __init__(self, app: ASGIApp, clearance: DiagnosticClearance) -> None:
        self.app = app
        self.clearance = clearance

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            scope[CLEARANCE_SCOPE_KEY] = self.clearance
        await self.app(scope, receive, send)


def fault() -> Exception:
    return ExceptionGroup(
        "pipeline failed",
        [RuntimeError("database connection refused"), KeyError("tenant-config")],
    )


def make_client(test_client_factory: TestClientFactory, clearance: DiagnosticClearance | None) -> TestClient:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        raise fault()

    wrapped: ASGIApp = ServerErrorMiddleware(app, diagnostics=True, project_tag="billing")
    if clearance is not None:
        wrapped = IdentityMiddleware(wrapped, clearance)
    return test_client_factory(wrapped, raise_server_exceptions=False)


def test_on_duty_view(test_client_factory: TestClientFactory) -> None:
    client = make_client(test_client_factory, DiagnosticClearance.ON_DUTY)
    response = client.get("/")
    assert response.status_code == 500
    assert "Please retry the request" in response.text
    assert "reference" in response.text
    assert "billing" not in response.text
    assert "database connection refused" not in response.text
    assert "tenant-config" not in response.text
    assert "Traceback" not in response.text


def test_supervisor_view(test_client_factory: TestClientFactory) -> None:
    client = make_client(test_client_factory, DiagnosticClearance.SUPERVISOR)
    response = client.get("/")
    assert response.status_code == 500
    assert "Please retry the request" in response.text
    assert "Owning project: billing" in response.text
    assert "database connection refused" not in response.text
    assert "tenant-config" not in response.text
    assert "Traceback" not in response.text


def test_investigator_view(test_client_factory: TestClientFactory) -> None:
    client = make_client(test_client_factory, DiagnosticClearance.INVESTIGATOR)
    response = client.get("/")
    assert response.status_code == 500
    assert "Please retry the request" in response.text
    assert "Owning project: billing" in response.text
    assert "ExceptionGroup: pipeline failed" in response.text
    assert "RuntimeError: database connection refused" in response.text
    assert "tenant-config" in response.text
    assert "Traceback" in response.text


def test_investigator_html_view(test_client_factory: TestClientFactory) -> None:
    client = make_client(test_client_factory, DiagnosticClearance.INVESTIGATOR)
    response = client.get("/", headers={"Accept": "text/html, */*"})
    assert response.status_code == 500
    assert response.headers["content-type"].startswith("text/html")
    assert "ExceptionGroup" in response.text
    assert "database connection refused" in response.text
    assert "Owning project: <b>billing</b>" in response.text


def test_default_clearance_is_on_duty(test_client_factory: TestClientFactory) -> None:
    client = make_client(test_client_factory, None)
    response = client.get("/")
    assert response.status_code == 500
    assert "Please retry the request" in response.text
    assert "billing" not in response.text
    assert "database connection refused" not in response.text


def test_invalid_clearance_is_on_duty(test_client_factory: TestClientFactory) -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        raise fault()

    async def invalid_identity(scope: Scope, receive: Receive, send: Send) -> None:
        scope[CLEARANCE_SCOPE_KEY] = "root"
        await wrapped(scope, receive, send)

    wrapped: ASGIApp = ServerErrorMiddleware(app, diagnostics=True, project_tag="billing")
    client = test_client_factory(invalid_identity, raise_server_exceptions=False)
    response = client.get("/")
    assert response.status_code == 500
    assert "Please retry the request" in response.text
    assert "billing" not in response.text
    assert "database connection refused" not in response.text


def test_reused_exception_degrades(test_client_factory: TestClientFactory) -> None:
    exc = fault()

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        raise exc

    wrapped: ASGIApp = ServerErrorMiddleware(app, diagnostics=True, project_tag="billing")
    wrapped = IdentityMiddleware(wrapped, DiagnosticClearance.INVESTIGATOR)
    client = test_client_factory(wrapped, raise_server_exceptions=False)

    first = client.get("/")
    assert first.status_code == 500
    assert "database connection refused" in first.text

    second = client.get("/")
    assert second.status_code == 500
    assert "Please retry the request" in second.text
    assert "billing" not in second.text
    assert "database connection refused" not in second.text
    assert "tenant-config" not in second.text
    assert "Traceback" not in second.text
