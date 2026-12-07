from __future__ import annotations

import dataclasses
import enum
import html
import traceback
import uuid
from collections.abc import Iterator

from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, Response
from starlette.types import Receive, Scope, Send

CLEARANCE_SCOPE_KEY = "diagnostic.clearance"

_REUSED_MARKER = "__starlette_diagnostic_rendered__"

STYLES = """
p {
    color: #211c1c;
}
.diagnostic-container {
    border: 1px solid #038BB8;
    padding: 12px;
}
.diagnostic-traceback {
    font-family: monospace;
    font-size: small;
    background-color: #E4F4FD;
    padding: 10px;
    overflow-x: auto;
}
"""

TEMPLATE = """
<html>
    <head>
        <style type='text/css'>
            {styles}
        </style>
        <title>Starlette Diagnostics</title>
    </head>
    <body>
        <h1>500 Server Error</h1>
        <div class="diagnostic-container">{content}</div>
    </body>
</html>
"""


class DiagnosticClearance(enum.IntEnum):
    """
    Authorization cap for diagnostic rendering.

    The clearance attached to a request scope caps how much diagnostic
    information the error handling layer may expose for a server error:

    * `ON_DUTY`: retry guidance and the correlation ID only.
    * `SUPERVISOR`: additionally the tag of the owning project.
    * `INVESTIGATOR`: full error details, including exception group
      members and the traceback.
    """

    ON_DUTY = 10
    SUPERVISOR = 20
    INVESTIGATOR = 30


def clearance_from_scope(scope: Scope) -> DiagnosticClearance:
    raw = scope.get(CLEARANCE_SCOPE_KEY, DiagnosticClearance.ON_DUTY)
    try:
        return DiagnosticClearance(raw)
    except (TypeError, ValueError):
        return DiagnosticClearance.ON_DUTY


def _iter_group_leaves(exc: BaseException) -> Iterator[BaseException]:
    if isinstance(exc, BaseExceptionGroup):
        for sub in exc.exceptions:
            yield from _iter_group_leaves(sub)
    else:
        yield exc


@dataclasses.dataclass
class DiagnosticReport:
    """
    Diagnostic information collected for a single server error.

    Merges the application error type, local information from exception
    group members, and an internal error correlation ID. The report itself
    is clearance-agnostic: the visible view is decided when the response
    is sent.
    """

    exc: Exception
    error_type: str
    message: str
    group_details: list[str]
    correlation_id: str
    project_tag: str
    traceback_text: str

    @classmethod
    def from_exception(cls, exc: Exception, project_tag: str | None = None) -> DiagnosticReport:
        group_details: list[str] = []
        if isinstance(exc, BaseExceptionGroup):
            group_details = [f"{type(leaf).__name__}: {leaf}" for leaf in _iter_group_leaves(exc)]
        return cls(
            exc=exc,
            error_type=type(exc).__name__,
            message=str(exc),
            group_details=group_details,
            correlation_id=uuid.uuid4().hex,
            project_tag=project_tag or "unassigned",
            traceback_text="".join(traceback.format_exception(type(exc), exc, exc.__traceback__)),
        )


def render_plain_text(report: DiagnosticReport, clearance: DiagnosticClearance) -> str:
    lines = [
        "Service temporarily unavailable.",
        "Please retry the request. If the problem persists, contact the incident response team "
        f"and quote reference {report.correlation_id}.",
    ]
    if clearance >= DiagnosticClearance.SUPERVISOR:
        lines.append(f"Owning project: {report.project_tag}")
    if clearance >= DiagnosticClearance.INVESTIGATOR:
        lines.append(f"Error: {report.error_type}: {report.message}")
        if report.group_details:
            lines.append("Exception group members:")
            lines.extend(f"  - {detail}" for detail in report.group_details)
        lines.extend(["", report.traceback_text])
    return "\n".join(lines)


def render_html(report: DiagnosticReport, clearance: DiagnosticClearance) -> str:
    parts = [
        "<h2>Service temporarily unavailable</h2>",
        "<p>Please retry the request. If the problem persists, contact the incident response team "
        f"and quote reference <code>{html.escape(report.correlation_id)}</code>.</p>",
    ]
    if clearance >= DiagnosticClearance.SUPERVISOR:
        parts.append(f"<p>Owning project: <b>{html.escape(report.project_tag)}</b></p>")
    if clearance >= DiagnosticClearance.INVESTIGATOR:
        parts.append(f"<h3>{html.escape(report.error_type)}: {html.escape(report.message)}</h3>")
        if report.group_details:
            items = "".join(f"<li>{html.escape(detail)}</li>" for detail in report.group_details)
            parts.append(f"<p>Exception group members:</p><ul>{items}</ul>")
        parts.append(f'<pre class="diagnostic-traceback">{html.escape(report.traceback_text)}</pre>')
    return TEMPLATE.format(styles=STYLES, content="".join(parts))


class DiagnosticResponse(Response):
    """
    A 500 response that renders a diagnostic view at the response boundary.

    The authorization cap is verified when the response is sent, not when
    the exception is handled, so the view always matches the clearance of
    the request being completed. Exception instances that were already
    rendered for a previous request are degraded to the on-duty view,
    since reused instances may carry stale state across requests.
    """

    def __init__(self, report: DiagnosticReport, status_code: int = 500) -> None:
        super().__init__(content=b"", status_code=status_code)
        self.report = report

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        clearance = clearance_from_scope(scope)
        if getattr(self.report.exc, _REUSED_MARKER, False):
            clearance = min(clearance, DiagnosticClearance.ON_DUTY)
        setattr(self.report.exc, _REUSED_MARKER, True)

        request = Request(scope)
        accept = request.headers.get("accept", "")
        if "text/html" in accept:
            response: Response = HTMLResponse(render_html(self.report, clearance), status_code=self.status_code)
        else:
            response = PlainTextResponse(render_plain_text(self.report, clearance), status_code=self.status_code)
        await response(scope, receive, send)
