from __future__ import annotations

from http.client import INTERNAL_SERVER_ERROR

from django.http import HttpRequest
from django.http import HttpResponse
from django.test import RequestFactory
from django.test.utils import override_settings

from csp.constants import HEADER, HEADER_REPORT_ONLY, NONCE, SELF
from csp.contrib.rate_limiting import RateLimitedCSPMiddleware
from csp.decorators import csp, csp_exempt, csp_replace, csp_update
from csp.explain import DirectiveStatus, HeaderState, Layer, explain_policy
from csp.middleware import CSPMiddleware

rf = RequestFactory()
mw = CSPMiddleware(lambda request: HttpResponse())

SCRIPT_SOURCES = [SELF, "https://cdn.example.com/scripts/"]
EXPECTED_SCRIPT = "'self' https://cdn.example.com/scripts/"

INHERIT_SETTINGS = {
    "DIRECTIVES": {
        "default-src": SCRIPT_SOURCES,
    }
}

DIRECT_SETTINGS = {
    "DIRECTIVES": {
        "default-src": SCRIPT_SOURCES,
        "script-src": SCRIPT_SOURCES,
    }
}


@csp({"script-src": SCRIPT_SOURCES})
def view_specific_view(request: HttpRequest) -> HttpResponse:
    return HttpResponse("view-specific directive")


def inherited_view(request: HttpRequest) -> HttpResponse:
    return HttpResponse("default-src inheritance")


@csp_update({"img-src": ["https://images.example.com/"]})
def settings_directive_view(request: HttpRequest) -> HttpResponse:
    return HttpResponse("settings directive")


def test_view_specific_directive_is_traced_to_decorator() -> None:
    with override_settings(CONTENT_SECURITY_POLICY=INHERIT_SETTINGS):
        request = rf.get("/view-specific/")
        response = view_specific_view(request)

        explanation = explain_policy(request, response)
        script = explanation.explain_directive("script-src")

    assert explanation.header_state is HeaderState.WRITTEN
    assert script.status is DirectiveStatus.PRESENT
    assert script.effective_value == EXPECTED_SCRIPT
    assert script.fallback_chain == ()
    assert [item.layer for item in script.evidence] == [Layer.VIEW_CONFIG]
    assert script.evidence[0].source == "@csp"
    assert explanation.rebuilt_header == f"script-src {EXPECTED_SCRIPT}"


def test_inherited_directive_is_traced_through_default_src() -> None:
    with override_settings(CONTENT_SECURITY_POLICY=INHERIT_SETTINGS):
        request = rf.get("/inherited/")
        response = inherited_view(request)

        explanation = explain_policy(request, response)
        script = explanation.explain_directive("script-src")

    assert script.status is DirectiveStatus.PRESENT
    assert script.effective_value == EXPECTED_SCRIPT
    assert script.fallback_chain == ("default-src",)
    assert script.evidence == []
    assert len(script.children) == 1
    default_source = script.children[0]
    assert default_source.directive == "default-src"
    assert default_source.status is DirectiveStatus.PRESENT
    assert default_source.effective_value == EXPECTED_SCRIPT
    assert [item.layer for item in default_source.evidence] == [Layer.SETTINGS]
    assert explanation.rebuilt_header == f"default-src {EXPECTED_SCRIPT}"


def test_settings_directive_is_traced_to_django_settings() -> None:
    with override_settings(CONTENT_SECURITY_POLICY=DIRECT_SETTINGS):
        request = rf.get("/settings-directive/")
        response = settings_directive_view(request)

        explanation = explain_policy(request, response)
        script = explanation.explain_directive("script-src")

    assert script.status is DirectiveStatus.PRESENT
    assert script.effective_value == EXPECTED_SCRIPT
    assert script.fallback_chain == ()
    assert [item.layer for item in script.evidence] == [Layer.SETTINGS]
    assert script.evidence[0].source == "settings.CONTENT_SECURITY_POLICY[DIRECTIVES]"
    assert f"img-src https://images.example.com/" in explanation.rebuilt_header


def test_three_views_share_effective_script_sources_but_differ_in_reason_tree() -> None:
    with override_settings(CONTENT_SECURITY_POLICY=INHERIT_SETTINGS):
        view_specific = explain_policy(rf.get("/a/"), view_specific_view(rf.get("/a/")))
        inherited = explain_policy(rf.get("/b/"), inherited_view(rf.get("/b/")))

    with override_settings(CONTENT_SECURITY_POLICY=DIRECT_SETTINGS):
        settings_directive = explain_policy(rf.get("/c/"), settings_directive_view(rf.get("/c/")))

    values = {
        item.explain_directive("script-src").effective_value
        for item in (view_specific, inherited, settings_directive)
    }
    assert values == {EXPECTED_SCRIPT}

    assert view_specific.explain_directive("script-src").evidence[0].layer is Layer.VIEW_CONFIG
    inherited_script = inherited.explain_directive("script-src")
    assert inherited_script.evidence == []
    assert inherited_script.children[0].evidence[0].layer is Layer.SETTINGS
    assert settings_directive.explain_directive("script-src").evidence[0].layer is Layer.SETTINGS


def test_view_config_keeps_settings_evidence_while_winning() -> None:
    @csp({"script-src": ["https://view.example/"]})
    def overridden_view(request: HttpRequest) -> HttpResponse:
        return HttpResponse()

    settings = {
        "DIRECTIVES": {
            "default-src": [SELF],
            "script-src": ["https://settings.example/"],
        }
    }
    with override_settings(CONTENT_SECURITY_POLICY=settings):
        explanation = explain_policy(rf.get("/overridden/"), overridden_view(rf.get("/overridden/")))

    script = explanation.explain_directive("script-src")
    assert script.effective_value == "https://view.example/"
    assert [item.layer for item in script.evidence] == [Layer.SETTINGS, Layer.VIEW_CONFIG]


def test_update_keeps_settings_and_records_appended_sources() -> None:
    @csp_update({"script-src": ["https://extra.example/"]})
    def updated_view(request: HttpRequest) -> HttpResponse:
        return HttpResponse()

    with override_settings(CONTENT_SECURITY_POLICY={"DIRECTIVES": {"script-src": [SELF]}}):
        explanation = explain_policy(rf.get("/updated/"), updated_view(rf.get("/updated/")))

    script = explanation.explain_directive("script-src")
    assert script.effective_value == "'self' https://extra.example/"
    assert [item.layer for item in script.evidence] == [Layer.SETTINGS, Layer.VIEW_UPDATE]


def test_rebuilt_header_matches_middleware_written_header() -> None:
    with override_settings(CONTENT_SECURITY_POLICY=INHERIT_SETTINGS):
        request = rf.get("/middleware/")
        response = inherited_view(request)
        explanation = explain_policy(request, response)

        mw.process_response(request, response)

    assert response[HEADER] == explanation.rebuilt_header


def test_non_inheriting_directive_is_not_applicable() -> None:
    with override_settings(CONTENT_SECURITY_POLICY=INHERIT_SETTINGS):
        explanation = explain_policy(rf.get("/"), HttpResponse())
        frame_ancestors = explanation.explain_directive("frame-ancestors")

    assert frame_ancestors.status is DirectiveStatus.NOT_APPLICABLE
    assert frame_ancestors.fallback_chain == ()
    assert frame_ancestors.evidence == []


def test_inheriting_directive_with_empty_chain_is_missing_evidence() -> None:
    with override_settings(CONTENT_SECURITY_POLICY={"DIRECTIVES": {"default-src": None}}):
        explanation = explain_policy(rf.get("/"), HttpResponse())
        image = explanation.explain_directive("img-src")

    assert image.status is DirectiveStatus.MISSING_EVIDENCE
    assert image.fallback_chain == ("default-src",)
    assert image.children[0].status is DirectiveStatus.UNCONFIGURED
    assert image.children[0].evidence[0].value is None
    assert "explicitly removed" in image.children[0].evidence[0].render()


def test_missing_setting_is_empty_policy_and_missing_evidence() -> None:
    with override_settings(CONTENT_SECURITY_POLICY=None):
        explanation = explain_policy(rf.get("/"), HttpResponse())

    assert explanation.header_state is HeaderState.EMPTY_POLICY
    assert explanation.rebuilt_header == ""
    assert explanation.explain_directive("img-src").status is DirectiveStatus.MISSING_EVIDENCE
    assert explanation.explain_directive("frame-ancestors").status is DirectiveStatus.NOT_APPLICABLE


def test_exempt_response_is_reported_offline() -> None:
    @csp_exempt()
    def exempt_view(request: HttpRequest) -> HttpResponse:
        return HttpResponse()

    with override_settings(CONTENT_SECURITY_POLICY=INHERIT_SETTINGS):
        explanation = explain_policy(rf.get("/exempt/"), exempt_view(rf.get("/exempt/")))

    assert explanation.header_state is HeaderState.EXEMPT
    assert explanation.observed_header is None
    assert explanation.rebuilt_header == f"default-src {EXPECTED_SCRIPT}"


def test_excluded_path_is_reported_offline() -> None:
    settings = {"EXCLUDE_URL_PREFIXES": ["/excluded/"], "DIRECTIVES": INHERIT_SETTINGS["DIRECTIVES"]}
    with override_settings(CONTENT_SECURITY_POLICY=settings):
        explanation = explain_policy(rf.get("/excluded/page/"), HttpResponse())

    assert explanation.header_state is HeaderState.EXCLUDED_PATH


def test_preexisting_header_is_not_claimed_as_rebuilt() -> None:
    response = HttpResponse()
    response[HEADER] = "default-src https://manual.example.com/"
    with override_settings(CONTENT_SECURITY_POLICY=INHERIT_SETTINGS):
        explanation = explain_policy(rf.get("/"), response)

    assert explanation.header_state is HeaderState.PREEXISTING
    assert explanation.observed_header == "default-src https://manual.example.com/"
    assert explanation.rebuilt_header == f"default-src {EXPECTED_SCRIPT}"


@override_settings(DEBUG=True, CONTENT_SECURITY_POLICY=INHERIT_SETTINGS)
def test_debug_error_response_is_reported_offline() -> None:
    response = HttpResponse(status=INTERNAL_SERVER_ERROR)
    explanation = explain_policy(rf.get("/error/"), response)

    assert explanation.header_state is HeaderState.DEBUG_RESPONSE


def test_replace_none_is_traced_as_explicit_removal() -> None:
    @csp_replace({"default-src": None})
    def removed_default_view(request: HttpRequest) -> HttpResponse:
        return HttpResponse()

    with override_settings(CONTENT_SECURITY_POLICY=INHERIT_SETTINGS):
        explanation = explain_policy(rf.get("/removed/"), removed_default_view(rf.get("/removed/")))
        script = explanation.explain_directive("script-src")

    assert script.status is DirectiveStatus.MISSING_EVIDENCE
    assert script.children[0].status is DirectiveStatus.UNCONFIGURED
    assert script.children[0].evidence[-1].layer is Layer.VIEW_REPLACE
    assert script.children[0].evidence[-1].value is None


def test_render_contains_status_and_evidence() -> None:
    with override_settings(CONTENT_SECURITY_POLICY=INHERIT_SETTINGS):
        rendered = explain_policy(rf.get("/"), inherited_view(rf.get("/"))).render()

    assert "Content-Security-Policy: written" in rendered
    assert "script-src:" in rendered
    assert "default-src:" in rendered
    assert "settings.CONTENT_SECURITY_POLICY[DIRECTIVES]" in rendered


def test_report_only_explanation_uses_report_only_setting_and_attributes() -> None:
    @csp({"script-src": SCRIPT_SOURCES}, REPORT_ONLY=True)
    def report_only_view(request: HttpRequest) -> HttpResponse:
        return HttpResponse()

    with override_settings(
        CONTENT_SECURITY_POLICY=None,
        CONTENT_SECURITY_POLICY_REPORT_ONLY={"DIRECTIVES": {"default-src": [SELF]}},
    ):
        explanation = explain_policy(rf.get("/report-only/"), report_only_view(rf.get("/report-only/")), report_only=True)

    assert explanation.header_name == HEADER_REPORT_ONLY
    assert explanation.setting_name == "CONTENT_SECURITY_POLICY_REPORT_ONLY"
    script = explanation.explain_directive("script-src")
    assert script.status is DirectiveStatus.PRESENT
    assert script.evidence[0].source == "@csp(REPORT_ONLY=True)"


def test_custom_middleware_is_used_for_rebuilding() -> None:
    limited_middleware = RateLimitedCSPMiddleware(lambda request: HttpResponse())
    settings = {
        "DIRECTIVES": {"default-src": [SELF], "report-uri": ["/reports/"]},
        "REPORT_PERCENTAGE": 0,
    }
    with override_settings(CONTENT_SECURITY_POLICY=settings):
        explanation = explain_policy(rf.get("/rate-limited/"), HttpResponse(), middleware=limited_middleware)

    assert "report-uri" not in explanation.rebuilt_header
    assert explanation.explain_directive("report-uri").status is DirectiveStatus.NOT_APPLICABLE


def test_request_nonce_is_rebuilt_into_effective_directive() -> None:
    @csp_update({"script-src": [NONCE]})
    def nonced_view(request: HttpRequest) -> HttpResponse:
        return HttpResponse()

    with override_settings(CONTENT_SECURITY_POLICY={"DIRECTIVES": {"script-src": [SELF]}}):
        request = rf.get("/nonced/")
        mw.process_request(request)
        nonce = str(getattr(request, "csp_nonce"))
        explanation = explain_policy(request, nonced_view(request))

    script = explanation.explain_directive("script-src")
    assert script.effective_value == f"'self' 'nonce-{nonce}'"
    assert f"'nonce-{nonce}'" in explanation.rebuilt_header


def test_unknown_directive_present_in_rebuilt_policy_is_explained() -> None:
    @csp({"experimental-future-directive": ["https://future.example/"]})
    def future_view(request: HttpRequest) -> HttpResponse:
        return HttpResponse()

    explanation = explain_policy(rf.get("/future/"), future_view(rf.get("/future/")))
    future = explanation.explain_directive("experimental-future-directive")

    assert future.status is DirectiveStatus.PRESENT
    assert future.effective_value == "https://future.example/"
    assert future.evidence[0].layer is Layer.VIEW_CONFIG
