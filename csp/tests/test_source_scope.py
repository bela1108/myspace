from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING

from django.http import HttpResponse, StreamingHttpResponse
from django.test import RequestFactory
from django.test.utils import override_settings

from csp.constants import HEADER, HEADER_REPORT_ONLY, SELF
from csp.contrib.source_scope import SourceScopeCSPMiddleware, csp_source_scope
from csp.decorators import csp_replace

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponseBase

APPROVED_CHART = "https://charts.example.com/approved.js"
PREVIEW_ONLY_CHART = "https://charts.example.com/preview.js"
UNAPPROVED_CHART = "https://charts.example.com/unapproved.js"
CHART_DIRECTIVES = {
    "img-src": [APPROVED_CHART, PREVIEW_ONLY_CHART],
}
APPROVED_SOURCES = (APPROVED_CHART,)

rf = RequestFactory()
middleware = SourceScopeCSPMiddleware(lambda request: HttpResponse())


class PublishFailed(Exception):
    pass


def render_report(request: HttpRequest) -> HttpResponse:
    return HttpResponse("report")


def stream_report(request: HttpRequest) -> StreamingHttpResponse:
    return StreamingHttpResponse(iter((b"report", b" chunk")))


def fail_publish(request: HttpRequest) -> HttpResponse:
    raise PublishFailed("publishing failed")


@csp_source_scope(directives=CHART_DIRECTIVES, approved_sources=APPROVED_SOURCES, preview=True)
def preview_report(request: HttpRequest) -> HttpResponse:
    return render_report(request)


@csp_source_scope(directives=CHART_DIRECTIVES, approved_sources=APPROVED_SOURCES)
def publish_report(request: HttpRequest) -> StreamingHttpResponse:
    return stream_report(request)


@csp_source_scope(directives=CHART_DIRECTIVES, approved_sources=APPROVED_SOURCES)
def failed_publish_report(request: HttpRequest) -> HttpResponse:
    return fail_publish(request)


def render_view(view: object, request: HttpRequest) -> HttpResponseBase:
    try:
        rendered = view(request)
    except PublishFailed:
        rendered = HttpResponse("publish failed", status=500)
        assert not hasattr(rendered, "_csp_source_scope")
    return middleware.process_response(request, rendered)


def policy_sources(policy: str, directive: str) -> set[str]:
    directive_policy = next(part for part in policy.split("; ") if part.startswith(f"{directive} "))
    return set(directive_policy.removeprefix(f"{directive} ").split(" "))


def assert_sources_are_approved(policy: str, sources: Iterable[str] = APPROVED_SOURCES) -> None:
    allowed_sources = policy_sources(policy, "img-src")
    assert allowed_sources == {SELF, *sources}
    assert PREVIEW_ONLY_CHART not in allowed_sources
    assert UNAPPROVED_CHART not in allowed_sources


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {
            "default-src": [SELF],
            "img-src": [SELF, UNAPPROVED_CHART],
        }
    }
)
def test_preview_allows_preview_only_source() -> None:
    request = rf.get("/reports/preview/")
    rendered = render_view(preview_report, request)

    preview_sources = policy_sources(rendered[HEADER], "img-src")
    assert preview_sources == {SELF, UNAPPROVED_CHART, APPROVED_CHART, PREVIEW_ONLY_CHART}


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {
            "default-src": [SELF],
            "img-src": [SELF, UNAPPROVED_CHART],
        }
    }
)
def test_publish_only_allows_approved_sources_in_streaming_header() -> None:
    request = rf.get("/reports/publish/")
    rendered = render_view(publish_report, request)

    assert isinstance(rendered, StreamingHttpResponse)
    assert_sources_are_approved(rendered[HEADER])
    assert rendered.streaming_content is not None
    assert b"".join(rendered.streaming_content) == b"report chunk"


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {
            "default-src": [SELF],
            "img-src": [SELF, UNAPPROVED_CHART],
        }
    }
)
def test_failed_publish_keeps_formal_policy_when_exception_is_rerun() -> None:
    request = rf.get("/reports/publish-failed/")
    rendered = render_view(failed_publish_report, request)

    assert rendered.status_code == 500
    assert_sources_are_approved(rendered[HEADER])
    assert not hasattr(rendered, "_csp_source_scope")
    assert getattr(request, "_csp_source_scope").preview is False


@override_settings(
    CONTENT_SECURITY_POLICY={"DIRECTIVES": {"default-src": [SELF]}},
    CONTENT_SECURITY_POLICY_REPORT_ONLY={"DIRECTIVES": {"default-src": [SELF], "img-src": [UNAPPROVED_CHART]}},
)
def test_report_only_uses_same_source_scope_rule() -> None:
    request = rf.get("/reports/publish/")
    rendered = render_view(publish_report, request)

    enforced_sources = policy_sources(rendered[HEADER], "img-src")
    assert enforced_sources == {APPROVED_CHART}
    report_only_sources = policy_sources(rendered[HEADER_REPORT_ONLY], "img-src")
    assert report_only_sources == enforced_sources
    assert PREVIEW_ONLY_CHART not in report_only_sources
    assert UNAPPROVED_CHART not in report_only_sources


@override_settings(CONTENT_SECURITY_POLICY={"DIRECTIVES": {"default-src": [SELF]}})
def test_formal_policy_filters_replaced_sources() -> None:
    @csp_source_scope(directives=CHART_DIRECTIVES, approved_sources=APPROVED_SOURCES)
    @csp_replace({"img-src": [SELF, UNAPPROVED_CHART, PREVIEW_ONLY_CHART, APPROVED_CHART]})
    def replaced_publish_report(request: HttpRequest) -> HttpResponse:
        return render_report(request)

    request = rf.get("/reports/publish/replaced/")
    rendered = render_view(replaced_publish_report, request)

    assert_sources_are_approved(rendered[HEADER])


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {
            "default-src": [SELF],
            "img-src": [SELF, UNAPPROVED_CHART],
            "connect-src": [UNAPPROVED_CHART],
        }
    }
)
def test_formal_policy_only_filters_scoped_directives() -> None:
    request = rf.get("/reports/publish/scoped/")
    rendered = render_view(publish_report, request)

    assert_sources_are_approved(rendered[HEADER])
    assert policy_sources(rendered[HEADER], "connect-src") == {UNAPPROVED_CHART}
