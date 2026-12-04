from __future__ import annotations

import logging

from django.core.cache import cache
from django.http import HttpRequest, HttpResponse, StreamingHttpResponse
from django.template import Context, Template
from django.template.exceptions import TemplateSyntaxError
from django.test import Client, RequestFactory
from django.test.utils import override_settings
from django.urls import path

import pytest

from csp.checks import check_fragment_policy_config
from csp.constants import HEADER
from csp.fragments import (
    FragmentPermissionDenied,
    FragmentRegistry,
    load_fragment_policy,
    normalize_allowed_sources,
    register_fragment_requirement,
    source_is_approved,
)
from csp.middleware import CSPMiddleware

rf = RequestFactory()

APPROVED_ORIGIN = "http://127.0.0.1:8000"
APPROVED_INTERNAL = "https://scripts.internal.example.com"
CACHED_FRAGMENT = "internal-cached-widget"
DYNAMIC_FRAGMENT = "partner-dynamic-widget"
CACHED_SOURCE = f"{APPROVED_ORIGIN}/static/internal-a.js"
DISPUTED_SOURCE = "http://localhost:8000/static/partner-b.js"

FRAGMENT_PAGE_TEMPLATE = """
{% load csp cache %}
{% cache 300 csp-fragment-conflict-page %}
{% csp_fragment name="internal-cached-widget" directive="script-src" sources="http://127.0.0.1:8000/static/internal-a.js" cached=True %}
<script src="http://127.0.0.1:8000/static/internal-a.js"></script>
{% endcache %}
{% fragment name="partner-dynamic-widget" directive="script-src" sources="http://localhost:8000/static/partner-b.js" %}
<script src="http://localhost:8000/static/partner-b.js"></script>
"""


def _middleware() -> CSPMiddleware:
    return CSPMiddleware(lambda request: HttpResponse())


def _parse_csp(header: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in header.split(";"):
        part = part.strip()
        if not part:
            continue
        name, *values = part.split()
        directives[name] = values
    return directives


def _fragment_policy_settings(*, mode: str | None = None, extra_allowed: list[str] | None = None) -> dict[str, object]:
    allowed = [APPROVED_ORIGIN, APPROVED_INTERNAL, *(extra_allowed or [])]
    fragment_policy: dict[str, object] = {"ALLOWED_SOURCES": allowed}
    if mode is not None:
        fragment_policy["ON_VIOLATION"] = mode
    return {
        "CONTENT_SECURITY_POLICY": {
            "DIRECTIVES": {"default-src": ["'self'"]},
            "FRAGMENT_POLICY": fragment_policy,
        }
    }


def _raising_view(request: HttpRequest) -> HttpResponse:
    raise RuntimeError("fragment test view failure")


def _stream_view(request: HttpRequest) -> StreamingHttpResponse:
    registry = getattr(request, "_csp_fragment_registry", None)
    if registry is not None:
        registry.register("stream-client-fragment", f"{APPROVED_ORIGIN}/static/stream.js")
    return StreamingHttpResponse(iter([b"chunk-1", b"chunk-2"]))


def _strict_fragment_view(request: HttpRequest) -> HttpResponse:
    registry = getattr(request, "_csp_fragment_registry", None)
    if registry is not None:
        registry.register("chain-rogue-fragment", DISPUTED_SOURCE)
    return HttpResponse("ok")


urlpatterns = [
    path("raise/", _raising_view),
    path("stream/", _stream_view),
    path("strict-frag/", _strict_fragment_view),
]


def test_registry_records_requirements_with_fragment_provenance() -> None:
    registry = FragmentRegistry()
    requirement = registry.register(
        CACHED_FRAGMENT,
        [CACHED_SOURCE],
        directive="script-src",
        cached=True,
        location="templates/fragments/widget.html:4",
    )
    # Re-registering the same requirement is idempotent.
    registry.add(requirement)
    assert len(registry) == 1
    assert registry.requirements[0].fragment == CACHED_FRAGMENT
    assert registry.requirements[0].cached is True
    assert registry.for_fragment(CACHED_FRAGMENT)[0].location == "templates/fragments/widget.html:4"

    report = registry.check(normalize_allowed_sources([APPROVED_ORIGIN]))
    assert report.ok is True
    assert report.approved_update() == {"script-src": [CACHED_SOURCE]}


@pytest.mark.parametrize(
    ("source", "allowed", "expected"),
    [
        (CACHED_SOURCE, [APPROVED_ORIGIN], True),
        (f"{APPROVED_ORIGIN}/any/path.js", [APPROVED_ORIGIN], True),
        (DISPUTED_SOURCE, [APPROVED_ORIGIN], False),
        ("http://127.0.0.1:9000/static/x.js", [APPROVED_ORIGIN], False),
        ("https://scripts.internal.example.com/app.js", [APPROVED_INTERNAL], True),
        ("https://scripts.internal.example.com.evil.com/x.js", [APPROVED_INTERNAL], False),
        ("https://cdn.internal.example.com/static/a.js", ["https://*.internal.example.com"], True),
        ("https://internal.example.com/static-evil/x.js", ["https://internal.example.com/static/"], False),
        ("https://internal.example.com/static/a.js", ["https://internal.example.com/static/"], True),
        ("'self'", ["'self'"], True),
        ("'unsafe-inline'", [APPROVED_ORIGIN], False),
    ],
)
def test_allowlist_matching_semantics(source: str, allowed: list[str], expected: bool) -> None:
    allowed_map = normalize_allowed_sources({"script-src": allowed})
    assert source_is_approved(source, allowed_map, "script-src") is expected


@override_settings(**_fragment_policy_settings())
def test_two_conflicting_local_fragments_disputed_source_kept_out_of_header(caplog: pytest.LogCaptureFixture) -> None:
    cache.clear()
    request = rf.get("/page/")
    middleware = _middleware()
    middleware.process_request(request)

    rendered = Template(FRAGMENT_PAGE_TEMPLATE).render(Context({"request": request}))
    assert "internal-a.js" in rendered
    assert "partner-b.js" in rendered

    response = HttpResponse(rendered)
    with caplog.at_level(logging.WARNING, logger="csp.fragments"):
        output = middleware.process_response(request, response)

    header = output[HEADER]
    directives = _parse_csp(header)
    assert CACHED_SOURCE in directives["script-src"]
    assert DISPUTED_SOURCE not in header
    assert "localhost:8000" not in header

    report = output._csp_fragment_report
    assert report is request._csp_fragment_report
    assert report.has_disputes is True
    assert len(report.disputed) == 1
    finding = report.disputed[0]
    assert finding.fragment == DYNAMIC_FRAGMENT
    assert finding.source == DISPUTED_SOURCE
    assert finding.directive == "script-src"
    assert report.findings_for(DYNAMIC_FRAGMENT) == [finding]
    assert report.findings_for(CACHED_FRAGMENT) == []
    assert {item.fragment for item in report.requirements} == {CACHED_FRAGMENT, DYNAMIC_FRAGMENT}

    diagnostics = report.diagnostics()
    assert DYNAMIC_FRAGMENT in diagnostics
    assert DISPUTED_SOURCE in diagnostics
    assert CACHED_FRAGMENT not in diagnostics.split("disputed source(s)")[1]

    log_records = [record.getMessage() for record in caplog.records if record.name == "csp.fragments"]
    assert any(DYNAMIC_FRAGMENT in message and DISPUTED_SOURCE in message for message in log_records)

    serialized = report.to_dict()
    assert serialized["disputed"][0]["fragment"] == DYNAMIC_FRAGMENT
    assert serialized["approved"]["script-src"] == [CACHED_SOURCE]


@override_settings(**_fragment_policy_settings(mode="raise"))
def test_strict_mode_raises_distinguishable_denial_before_header_is_published() -> None:
    request = rf.get("/strict/")
    middleware = _middleware()
    middleware.process_request(request)
    register_fragment_requirement(request, DYNAMIC_FRAGMENT, DISPUTED_SOURCE)

    response = HttpResponse()
    with pytest.raises(FragmentPermissionDenied) as exc_info:
        middleware.process_response(request, response)

    assert exc_info.value.report.disputed[0].fragment == DYNAMIC_FRAGMENT
    assert HEADER not in response

    # The middleware's exception hook records the attribution for predictable handling.
    assert middleware.process_exception(request, exc_info.value) is None
    assert request._csp_fragment_report is exc_info.value.report


@override_settings(CSP_FRAGMENT_ALLOWED_SOURCES=[APPROVED_ORIGIN], CSP_FRAGMENT_ON_VIOLATION="raise")
def test_top_level_settings_aliases_drive_strict_check() -> None:
    config = load_fragment_policy()
    assert config.allowed == {"*": (APPROVED_ORIGIN,)}
    assert config.on_violation == "raise"

    request = rf.get("/top-level/")
    middleware = _middleware()
    middleware.process_request(request)
    register_fragment_requirement(request, "alias-fragment", "http://evil.local/x.js")
    with pytest.raises(FragmentPermissionDenied):
        middleware.process_response(request, HttpResponse())


@override_settings(CONTENT_SECURITY_POLICY={"DIRECTIVES": {"default-src": ["'self'"]}})
def test_no_fragment_requirements_keeps_original_policy_behavior() -> None:
    request = rf.get("/plain/")
    middleware = _middleware()
    middleware.process_request(request)
    response = HttpResponse()
    output = middleware.process_response(request, response)
    assert output[HEADER] == "default-src 'self'"
    assert output._csp_fragment_report.ok is True
    assert output._csp_fragment_report.approved_update() == {}


@override_settings(**_fragment_policy_settings())
def test_streaming_response_keeps_approved_sources_and_stream_intact() -> None:
    request = rf.get("/streaming/")
    middleware = _middleware()
    middleware.process_request(request)
    register_fragment_requirement(request, "stream-fragment", f"{APPROVED_ORIGIN}/static/stream.js")
    response = StreamingHttpResponse(iter([b"hello ", b"stream"]))

    output = middleware.process_response(request, response)
    assert f"{APPROVED_ORIGIN}/static/stream.js" in output[HEADER]
    assert b"".join(output.streaming_content) == b"hello stream"


@override_settings(**_fragment_policy_settings())
def test_streaming_response_can_carry_requirements_on_the_response_object() -> None:
    request = rf.get("/streaming-late/")
    middleware = _middleware()
    middleware.process_request(request)
    response = StreamingHttpResponse(iter([b"ok"]))
    response._csp_fragment_requirements = [{"fragment": "response-bound-fragment", "sources": [f"{APPROVED_ORIGIN}/static/late.js"]}]

    output = middleware.process_response(request, response)
    assert f"{APPROVED_ORIGIN}/static/late.js" in output[HEADER]
    assert output._csp_fragment_report.findings_for("response-bound-fragment") == []


@override_settings(
    ROOT_URLCONF="csp.tests.test_fragments",
    MIDDLEWARE=["csp.middleware.CSPMiddleware"],
    **_fragment_policy_settings(),
)
def test_view_exception_has_predictable_response_and_diagnostics(caplog: pytest.LogCaptureFixture) -> None:
    client = Client(raise_request_exception=False)
    with caplog.at_level(logging.WARNING):
        response = client.get("/raise/")

    assert response.status_code == 500
    # The converted error response still flows through CSP process_response and
    # publishes the base policy; the fragment gate does not mask the exception.
    assert HEADER in response
    assert b"RuntimeError" not in response.content


@override_settings(
    ROOT_URLCONF="csp.tests.test_fragments",
    MIDDLEWARE=["csp.middleware.CSPMiddleware"],
    **_fragment_policy_settings(mode="raise"),
)
def test_strict_denial_through_middleware_chain_returns_500_and_logs_fragment(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = Client(raise_request_exception=False)
    with caplog.at_level(logging.WARNING):
        response = client.get("/strict-frag/")

    # The strict denial is raised before the header is published and converted
    # by Django's middleware exception handling into a predictable 500.
    assert response.status_code == 500
    assert HEADER not in response
    messages = [record.getMessage() for record in caplog.records]
    assert any("chain-rogue-fragment" in message and DISPUTED_SOURCE in message for message in messages)


@override_settings(CONTENT_SECURITY_POLICY={"DIRECTIVES": {"default-src": ["'self'"]}})
def test_cached_fragment_policy_channel_still_judged_by_current_policy() -> None:
    # Declarations contributed through the existing response policy channel
    # (for example via @csp_update on the view that renders a cached fragment)
    # keep flowing through build_policy and are not rerouted by the registry gate.
    request = rf.get("/cached-policy/")
    middleware = _middleware()
    middleware.process_request(request)
    response = HttpResponse()
    response._csp_update = {"script-src": [f"{APPROVED_ORIGIN}/static/cached-policy.js"]}

    output = middleware.process_response(request, response)
    assert f"{APPROVED_ORIGIN}/static/cached-policy.js" in output[HEADER]
    assert output._csp_fragment_report.disputed == []


def test_csp_fragment_tag_registers_and_renders_empty() -> None:
    request = rf.get("/tag/")
    middleware = _middleware()
    middleware.process_request(request)
    template = Template(
        "{% load csp %}{% csp_fragment name='tag-fragment' directive='script-src' sources='http://127.0.0.1:8000/static/tag.js' cached=True %}"
    )
    rendered = template.render(Context({"request": request}))
    assert rendered == ""
    registry = request._csp_fragment_registry
    assert len(registry) == 1
    requirement = registry.requirements[0]
    assert requirement.fragment == "tag-fragment"
    assert requirement.sources == (f"{APPROVED_ORIGIN}/static/tag.js",)
    assert requirement.cached is True
    # String templates report the synthetic ``<unknown source>`` origin plus line;
    # file-based templates carry the real template path for diagnostics.
    assert requirement.location == "<unknown source>:1"

    # The short ``fragment`` tag name is registered as an alias.
    template_alias = Template("{% load csp %}{% fragment name='alias-fragment' sources='http://127.0.0.1:8000/static/alias.js' %}")
    template_alias.render(Context({"request": request}))
    assert {item.fragment for item in registry.requirements} == {"tag-fragment", "alias-fragment"}


def test_csp_fragment_tag_requires_name() -> None:
    with pytest.raises(TemplateSyntaxError):
        Template("{% load csp %}{% csp_fragment sources='http://127.0.0.1:8000/x.js' %}")


@override_settings(
    CONTENT_SECURITY_POLICY={"FRAGMENT_POLICY": {"ON_VIOLATION": "not-a-mode"}},
)
def test_system_check_flags_invalid_fragment_mode() -> None:
    errors = check_fragment_policy_config(None)
    assert len(errors) == 1
    assert errors[0].id == "csp.E003"
    assert "ON_VIOLATION" in errors[0].msg


@override_settings(CSP_FRAGMENT_ON_VIOLATION="raise", CSP_FRAGMENT_ALLOWED_SOURCES=[APPROVED_ORIGIN])
def test_system_check_passes_for_valid_fragment_config() -> None:
    assert check_fragment_policy_config(None) == []


def test_package_level_public_api() -> None:
    import csp

    assert csp.FragmentRegistry is FragmentRegistry
    assert callable(csp.register_fragment_requirement)


def test_compatibility_module_and_template_library_aliases() -> None:
    from csp.fragment_registry import FragmentRegistry as AliasRegistry
    from csp.fragment_registry import register_fragment as alias_register

    assert AliasRegistry is FragmentRegistry
    assert callable(alias_register)

    request = rf.get("/alias-library/")
    middleware = _middleware()
    middleware.process_request(request)
    template = Template("{% load fragments %}{% csp_fragment name='alias-library-fragment' sources='http://127.0.0.1:8000/static/alias-lib.js' %}")
    assert template.render(Context({"request": request})) == ""
    registry = request._csp_fragment_registry
    assert registry.requirements[0].fragment == "alias-library-fragment"
    assert registry.requirements[0].sources == (f"{APPROVED_ORIGIN}/static/alias-lib.js",)
