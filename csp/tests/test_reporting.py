from __future__ import annotations

from django.http import HttpResponse, HttpResponseNotFound, HttpResponseServerError
from django.test import RequestFactory
from django.test.utils import override_settings

import pytest

from csp.checks import check_report_groups
from csp.constants import HEADER, HEADER_REPORT_ONLY, HEADER_REPORT_TO
from csp.contrib.rate_limiting import RateLimitedCSPMiddleware
from csp.decorators import csp_report_group, csp_report_purpose
from csp.middleware import CSPMiddleware
from csp.reporting import (
    AUDIENCE_EXTERNAL,
    AUDIENCE_INTERNAL,
    AUDIENCE_PUBLIC,
    coerce_report_groups,
    constrain_csp_report_directives,
    find_duplicate_group_names,
    infer_audience,
    load_report_policy_config,
    normalize_audience,
    select_report_group,
    validate_report_groups,
)

rf = RequestFactory()

SECURITY_URI = "https://security.internal.example/csp-report"
SECURITY_ENDPOINT = "https://security.internal.example/reporting"
VENDOR_URI = "https://vendor.example.com/csp-report"
VENDOR_ENDPOINT = "https://vendor.example.com/ingest"
ROGUE_URI = "https://vendor.example.com/misdirected"
ROGUE_ENDPOINT = "https://vendor.example.com/rogue"
APPROVED_PUBLIC_URI = "/csp-approved/"

# The prepared fixture: an internal security group, an external outsourced duty
# desk group (minimal information) and one misdirected named group that reuses
# the security group's name (a duplicate-name endpoint group pointing at the
# external vendor).
REPORT_GROUPS = [
    {
        "name": "csp-security",
        "purpose": "internal",
        "report-uri": SECURITY_URI,
        "endpoints": [{"url": SECURITY_ENDPOINT}],
        "max_age": 86400,
    },
    {
        "name": "csp-vendor",
        "purpose": "external",
        "report-uri": VENDOR_URI,
        "endpoints": [{"url": VENDOR_ENDPOINT}],
    },
    {
        "name": "csp-security",
        "purpose": "external",
        "report-uri": ROGUE_URI,
        "endpoints": [{"url": ROGUE_ENDPOINT}],
    },
]

REPORT_POLICY = {
    "DIRECTIVES": {
        "default-src": ["'self'"],
        "report-uri": APPROVED_PUBLIC_URI,
    },
    "REPORT_GROUPS": REPORT_GROUPS,
    "REPORT_AUDIENCE_PREFIXES": {"/internal/": "internal"},
}


def _directive(header: str, name: str) -> list[str]:
    for chunk in header.split(";"):
        tokens = chunk.strip().split()
        if tokens and tokens[0] == name:
            return tokens[1:]
    return []


def _middleware() -> CSPMiddleware:
    return CSPMiddleware(lambda request: HttpResponse())


def test_normalize_audience_accepts_domain_vocabulary() -> None:
    assert normalize_audience("security") == AUDIENCE_INTERNAL
    assert normalize_audience("安全班") == AUDIENCE_INTERNAL
    assert normalize_audience("restricted") == AUDIENCE_INTERNAL
    assert normalize_audience("vendor") == AUDIENCE_EXTERNAL
    assert normalize_audience("外协值班台") == AUDIENCE_EXTERNAL
    assert normalize_audience("public") == AUDIENCE_PUBLIC
    assert normalize_audience("ordinary") == AUDIENCE_PUBLIC
    assert normalize_audience("unknown-purpose") is None
    assert normalize_audience(None) is None


def test_infer_audience_from_embedded_vocabulary() -> None:
    assert infer_audience("csp-security") == AUDIENCE_INTERNAL
    assert infer_audience("csp-vendor-desk") == AUDIENCE_EXTERNAL
    assert infer_audience("安全班报告组") == AUDIENCE_INTERNAL
    assert infer_audience("totally-unknown") is None


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {"default-src": ["'self'"]},
        # Mapping keyed by purpose with no explicit ``purpose`` inside each entry.
        "REPORT_GROUPS": {
            "security": {"report-uri": SECURITY_URI, "endpoints": [{"url": SECURITY_ENDPOINT}]},
            "vendor": {"report-uri": VENDOR_URI},
        },
        "REPORT_AUDIENCE_PREFIXES": {"/restricted/": "security"},
    }
)
def test_mapping_schema_keyed_by_purpose_routes_correctly() -> None:
    config = load_report_policy_config()
    by_purpose = {group.purpose: group for group in config.groups}
    assert set(by_purpose) == {AUDIENCE_INTERNAL, AUDIENCE_EXTERNAL}

    request = rf.get("/restricted/page")
    middleware = _middleware()
    middleware.process_request(request)
    response = HttpResponse()
    middleware.process_response(request, response)

    assert _directive(response[HEADER], "report-uri") == [SECURITY_URI]
    assert "vendor.example.com" not in response[HEADER]
    assert SECURITY_ENDPOINT in response[HEADER_REPORT_TO]


def test_coerce_groups_accepts_list_and_mapping() -> None:
    groups = coerce_report_groups(REPORT_GROUPS)
    assert [group.name for group in groups] == ["csp-security", "csp-vendor", "csp-security"]
    assert groups[0].report_uris == (SECURITY_URI,)
    assert groups[0].endpoints[0].url == SECURITY_ENDPOINT
    assert groups[0].group_name == "csp-security"

    mapping_groups = coerce_report_groups({"security": {"purpose": "internal", "report-uri": SECURITY_URI}})
    assert len(mapping_groups) == 1
    assert mapping_groups[0].name == "security"
    assert mapping_groups[0].purpose == AUDIENCE_INTERNAL


def test_duplicate_names_and_misdirection_are_identified() -> None:
    groups = coerce_report_groups(REPORT_GROUPS)
    duplicates = find_duplicate_group_names(groups)
    assert set(duplicates) == {"csp-security"}
    assert len(duplicates["csp-security"]) == 2

    issues = validate_report_groups(groups)
    codes = {issue.code for issue in issues}
    assert "duplicate-group-name" in codes
    assert "misdirected-group" in codes
    duplicate = next(issue for issue in issues if issue.code == "duplicate-group-name")
    assert "csp-security" in duplicate.message
    assert ROGUE_URI in duplicate.message
    misdirected = next(issue for issue in issues if issue.code == "misdirected-group")
    assert "csp-security" in misdirected.message
    assert VENDOR_ENDPOINT in misdirected.message or ROGUE_ENDPOINT in misdirected.message


def test_clean_groups_have_no_issues() -> None:
    clean = [
        {"name": "csp-security", "purpose": "internal", "report-uri": SECURITY_URI},
        {"name": "csp-vendor", "purpose": "external", "report-uri": VENDOR_URI},
    ]
    assert validate_report_groups(coerce_report_groups(clean)) == []


@override_settings(CONTENT_SECURITY_POLICY=REPORT_POLICY)
def test_check_report_groups_reports_duplicate_e003() -> None:
    errors = check_report_groups(None)
    assert len(errors) == 2
    assert all(error.id == "csp.E003" for error in errors)
    messages = "\n".join(error.msg for error in errors)
    assert "Duplicate CSP report endpoint group name 'csp-security'" in messages
    assert "misdirected" in messages


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {"default-src": ["'self'"]},
        "REPORT_GROUPS": [
            {"name": "csp-security", "purpose": "internal", "report-uri": SECURITY_URI},
            {"name": "csp-vendor", "purpose": "external", "report-uri": VENDOR_URI},
        ],
    }
)
def test_check_report_groups_clean_passes() -> None:
    assert check_report_groups(None) == []


@override_settings(CONTENT_SECURITY_POLICY=REPORT_POLICY)
def test_restricted_page_real_header_points_only_to_security() -> None:
    request = rf.get("/internal/cases/42")
    middleware = _middleware()
    middleware.process_request(request)
    response = HttpResponse()
    middleware.process_response(request, response)

    csp_header = response[HEADER]
    assert _directive(csp_header, "report-uri") == [SECURITY_URI]
    assert _directive(csp_header, "report-to") == ["csp-security"]
    assert SECURITY_URI in csp_header
    # The external desk and the misdirected duplicate must never reach a restricted page.
    assert "vendor.example.com" not in csp_header
    assert ROGUE_URI not in csp_header

    report_to_header = response[HEADER_REPORT_TO]
    assert '"group":"csp-security"' in report_to_header
    assert SECURITY_ENDPOINT in report_to_header
    assert "vendor.example.com" not in report_to_header
    assert ROGUE_ENDPOINT not in report_to_header


@override_settings(CONTENT_SECURITY_POLICY=REPORT_POLICY)
def test_public_page_keeps_approved_ordinary_address() -> None:
    request = rf.get("/public/landing")
    middleware = _middleware()
    middleware.process_request(request)
    response = HttpResponse()
    middleware.process_response(request, response)

    csp_header = response[HEADER]
    assert _directive(csp_header, "report-uri") == [APPROVED_PUBLIC_URI]
    assert SECURITY_URI not in csp_header
    assert VENDOR_URI not in csp_header
    # No purpose group is forced for the public audience, so no Report-To group is emitted.
    assert HEADER_REPORT_TO not in response


@override_settings(CONTENT_SECURITY_POLICY=REPORT_POLICY)
def test_explicit_audience_marker_routes_to_security_on_public_path() -> None:
    request = rf.get("/")
    middleware = _middleware()
    middleware.process_request(request)
    response = HttpResponse()
    response._csp_report_audience = "internal"
    middleware.process_response(request, response)

    csp_header = response[HEADER]
    assert _directive(csp_header, "report-uri") == [SECURITY_URI]
    assert _directive(csp_header, "report-to") == ["csp-security"]
    assert "vendor.example.com" not in csp_header


@override_settings(CONTENT_SECURITY_POLICY=REPORT_POLICY)
def test_explicit_group_marker_routes_to_external_desk() -> None:
    request = rf.get("/")
    middleware = _middleware()
    middleware.process_request(request)
    response = HttpResponse()
    response._csp_report_group = "csp-vendor"
    middleware.process_response(request, response)

    csp_header = response[HEADER]
    assert _directive(csp_header, "report-uri") == [VENDOR_URI]
    assert _directive(csp_header, "report-to") == ["csp-vendor"]
    assert SECURITY_URI not in csp_header
    assert response[HEADER_REPORT_TO].count("csp-vendor") == 1
    assert VENDOR_ENDPOINT in response[HEADER_REPORT_TO]


@override_settings(CONTENT_SECURITY_POLICY=REPORT_POLICY)
def test_duplicate_name_runtime_selection_prefers_audience_match() -> None:
    config = load_report_policy_config()
    selected = select_report_group(config.groups, audience=AUDIENCE_INTERNAL, group_name="csp-security")
    assert selected is not None
    assert selected.purpose == AUDIENCE_INTERNAL
    assert selected.report_uris == (SECURITY_URI,)

    # Even without an explicit audience filter, a duplicate name fails safe to the
    # internal security definition rather than the misdirected external duplicate.
    safe_selection = select_report_group(config.groups, group_name="csp-security")
    assert safe_selection is not None
    assert safe_selection.purpose == AUDIENCE_INTERNAL
    assert safe_selection.report_uris == (SECURITY_URI,)


@override_settings(CONTENT_SECURITY_POLICY=REPORT_POLICY)
def test_proxy_wrapped_header_is_reconciled_to_audience() -> None:
    def proxy_wrapped(request: object) -> HttpResponse:
        response = HttpResponse("proxied body")
        # A proxy/upstream wrapper attached a stale, misdirected report destination.
        response[HEADER] = "default-src 'self'; report-uri https://vendor.example.com/leak; report-to csp-security"
        return response

    middleware = CSPMiddleware(proxy_wrapped)
    request = rf.get("/internal/case/7")
    response = middleware(request)

    csp_header = response[HEADER]
    assert _directive(csp_header, "report-uri") == [SECURITY_URI]
    assert _directive(csp_header, "report-to") == ["csp-security"]
    assert "vendor.example.com" not in csp_header
    assert SECURITY_ENDPOINT in response[HEADER_REPORT_TO]


@override_settings(CONTENT_SECURITY_POLICY=REPORT_POLICY)
@pytest.mark.parametrize("error_response", [HttpResponseNotFound, HttpResponseServerError])
def test_error_page_on_restricted_path_keeps_security_destination(error_response: type) -> None:
    request = rf.get("/internal/missing-page")
    middleware = _middleware()
    middleware.process_request(request)
    response = error_response("error page")
    middleware.process_response(request, response)

    csp_header = response[HEADER]
    assert _directive(csp_header, "report-uri") == [SECURITY_URI]
    assert "vendor.example.com" not in csp_header


@override_settings(
    CONTENT_SECURITY_POLICY=REPORT_POLICY,
    CONTENT_SECURITY_POLICY_REPORT_ONLY={
        "DIRECTIVES": {"default-src": ["'self'"]},
        "REPORT_GROUPS": [
            {"name": "csp-vendor-ro", "purpose": "external", "report-uri": VENDOR_URI},
        ],
        "REPORT_DEFAULT_AUDIENCE": "external",
    },
)
def test_enforce_and_report_only_each_use_their_own_purpose_groups() -> None:
    request = rf.get("/internal/cases/1")
    middleware = _middleware()
    middleware.process_request(request)
    response = HttpResponse()
    middleware.process_response(request, response)

    assert _directive(response[HEADER], "report-uri") == [SECURITY_URI]
    assert "vendor.example.com" not in response[HEADER]
    assert _directive(response[HEADER_REPORT_ONLY], "report-uri") == [VENDOR_URI]
    assert _directive(response[HEADER_REPORT_ONLY], "report-to") == ["csp-vendor-ro"]


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {"default-src": ["'self'"], "report-uri": "/csp-report/"},
    }
)
def test_without_report_groups_behaves_like_legacy() -> None:
    request = rf.get("/")
    middleware = _middleware()
    middleware.process_request(request)
    response = HttpResponse()
    middleware.process_response(request, response)

    assert response[HEADER] == "default-src 'self'; report-uri /csp-report/"
    assert HEADER_REPORT_TO not in response


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {"default-src": ["'self"]},
        "REPORT_GROUPS": [
            {"name": "csp-security", "purpose": "internal", "report-uri": SECURITY_URI},
        ],
        "REPORT_AUDIENCE_PREFIXES": {"/internal/": "internal"},
        "REPORT_PERCENTAGE": 0,
    }
)
def test_rate_limited_reports_are_not_resurrected_by_constraint() -> None:
    request = rf.get("/internal/case/1")
    middleware = RateLimitedCSPMiddleware(lambda request: HttpResponse())
    middleware.process_request(request)
    response = HttpResponse()
    middleware.process_response(request, response)

    assert _directive(response[HEADER], "report-uri") == []
    assert _directive(response[HEADER], "report-to") == []


def test_constrain_csp_report_directives_collapses_stale_values() -> None:
    group = coerce_report_groups([{"name": "csp-security", "purpose": "internal", "report-uri": SECURITY_URI}])[0]
    original = "default-src 'self'; report-uri https://stale.example/one; report-uri https://stale.example/two; report-to old-group; img-src 'self'"
    constrained = constrain_csp_report_directives(original, group)
    assert _directive(constrained, "report-uri") == [SECURITY_URI]
    assert _directive(constrained, "report-to") == ["csp-security"]
    assert "stale.example" not in constrained
    assert "default-src 'self'" in constrained
    assert "img-src 'self'" in constrained


@override_settings(CONTENT_SECURITY_POLICY=REPORT_POLICY)
def test_csp_report_purpose_decorator_marks_view_response() -> None:
    @csp_report_purpose(AUDIENCE_INTERNAL)
    def restricted_view(request: object) -> HttpResponse:
        return HttpResponse("restricted")

    middleware = CSPMiddleware(restricted_view)
    request = rf.get("/some/decorated/page")
    response = middleware(request)

    assert _directive(response[HEADER], "report-uri") == [SECURITY_URI]
    assert "vendor.example.com" not in response[HEADER]


@override_settings(CONTENT_SECURITY_POLICY=REPORT_POLICY)
def test_csp_report_group_decorator_selects_named_group() -> None:
    @csp_report_group("csp-vendor")
    def vendor_view(request: object) -> HttpResponse:
        return HttpResponse("vendor")

    middleware = CSPMiddleware(vendor_view)
    request = rf.get("/some/vendor/page")
    response = middleware(request)

    assert _directive(response[HEADER], "report-uri") == [VENDOR_URI]
    assert _directive(response[HEADER], "report-to") == ["csp-vendor"]


def test_csp_report_purpose_requires_argument() -> None:
    with pytest.raises(RuntimeError):
        csp_report_purpose()


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {"default-src": ["'self'"]},
        "REPORT_GROUPS": [
            {
                "name": "csp-security",
                "purpose": "internal",
                "report-uri": SECURITY_URI,
                "prefixes": ["/internal-cases/"],
            },
        ],
    }
)
def test_group_declared_prefixes_route_matching_paths() -> None:
    request = rf.get("/internal-cases/9")
    middleware = _middleware()
    middleware.process_request(request)
    response = HttpResponse()
    middleware.process_response(request, response)

    assert _directive(response[HEADER], "report-uri") == [SECURITY_URI]
    assert _directive(response[HEADER], "report-to") == ["csp-security"]


@override_settings(
    CONTENT_SECURITY_POLICY={"DIRECTIVES": {"default-src": ["'self'"]}},
    CSP_REPORT_GROUPS=[
        {"name": "csp-security", "purpose": "internal", "report-uri": SECURITY_URI},
    ],
    CSP_REPORT_AUDIENCE_PREFIXES={"/secret/": "internal"},
)
def test_global_report_group_settings_fallback() -> None:
    config = load_report_policy_config()
    assert [group.name for group in config.groups] == ["csp-security"]
    assert config.audience_prefixes == (("/secret/", "internal"),)

    request = rf.get("/secret/top-secret")
    middleware = _middleware()
    middleware.process_request(request)
    response = HttpResponse()
    middleware.process_response(request, response)

    assert _directive(response[HEADER], "report-uri") == [SECURITY_URI]


@override_settings(CONTENT_SECURITY_POLICY=REPORT_POLICY)
def test_report_to_header_replaces_misdirected_same_named_group() -> None:
    def proxy_with_report_to(request: object) -> HttpResponse:
        response = HttpResponse("proxied")
        response[HEADER] = "default-src 'self'; report-to csp-security"
        # Proxy emitted a Report-To group with the security name but vendor endpoints.
        response[HEADER_REPORT_TO] = '{"group":"csp-security","endpoints":[{"url":"' + ROGUE_ENDPOINT + '"}]}'
        return response

    middleware = CSPMiddleware(proxy_with_report_to)
    request = rf.get("/internal/case/9")
    response = middleware(request)

    report_to = response[HEADER_REPORT_TO]
    assert SECURITY_ENDPOINT in report_to
    assert ROGUE_ENDPOINT not in report_to
    assert report_to.count('"group":"csp-security"') == 1


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {"default-src": ["'self'"]},
        "REPORT_GROUPS": [
            {"name": "csp-security", "purpose": "internal", "report-uri": SECURITY_URI, "endpoints": [{"url": SECURITY_ENDPOINT}]},
        ],
        "REPORT_AUDIENCE_PREFIXES": {"/internal/": "internal"},
    },
    CONTENT_SECURITY_POLICY_REPORT_ONLY={
        "DIRECTIVES": {"default-src": ["'self'"]},
        "REPORT_GROUPS": [
            {"name": "csp-vendor", "purpose": "external", "report-uri": VENDOR_URI, "endpoints": [{"url": VENDOR_ENDPOINT}]},
        ],
        "REPORT_DEFAULT_AUDIENCE": "external",
    },
)
def test_report_to_header_merges_enforce_and_report_only_groups() -> None:
    request = rf.get("/internal/case/1")
    middleware = _middleware()
    middleware.process_request(request)
    response = HttpResponse()
    middleware.process_response(request, response)

    report_to = response[HEADER_REPORT_TO]
    assert '"group":"csp-security"' in report_to
    assert '"group":"csp-vendor"' in report_to
    assert SECURITY_ENDPOINT in report_to
    assert VENDOR_ENDPOINT in report_to
