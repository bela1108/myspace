from dataclasses import dataclass
from typing import Callable

from django.http import HttpRequest, HttpResponse, HttpResponseBase
from django.test import RequestFactory
from django.test.utils import override_settings

from csp.constants import HEADER, HEADER_REPORT_ONLY, SELF
from csp.contrib.rate_limiting import RateLimitedCSPMiddleware
from csp.decorators import csp, csp_exempt, csp_replace, csp_update
from csp.middleware import CSPMiddleware

OLD_REPORT_ENDPOINT = "/csp-report/"
NEW_REPORT_ENDPOINT = "/reports/csp/"

rf = RequestFactory()
middleware = CSPMiddleware(lambda request: HttpResponse())
rate_limited_middleware = RateLimitedCSPMiddleware(lambda request: HttpResponse())

SWITCHED_SETTINGS = {
    "CONTENT_SECURITY_POLICY": {
        "DIRECTIVES": {
            "default-src": [SELF],
            "report-uri": [NEW_REPORT_ENDPOINT],
        }
    },
    "CONTENT_SECURITY_POLICY_REPORT_ONLY": {
        "DIRECTIVES": {
            "default-src": [SELF],
            "report-uri": [NEW_REPORT_ENDPOINT],
        }
    },
}


@dataclass(frozen=True)
class RouteAudit:
    path: str
    view: str
    enforce_header: str | None
    report_only_header: str | None
    blocking_entries: tuple[str, ...]


def plain_view(request: HttpRequest) -> HttpResponseBase:
    return HttpResponse()


@csp_update({"report-uri": OLD_REPORT_ENDPOINT})
def enforce_update_view(request: HttpRequest) -> HttpResponseBase:
    return HttpResponse()


@csp_replace({"report-uri": None})
def enforce_replace_view(request: HttpRequest) -> HttpResponseBase:
    return HttpResponse()


@csp({"default-src": [SELF], "report-uri": OLD_REPORT_ENDPOINT})
def enforce_override_view(request: HttpRequest) -> HttpResponseBase:
    return HttpResponse()


@csp_update({"report-uri": OLD_REPORT_ENDPOINT}, REPORT_ONLY=True)
def report_only_update_view(request: HttpRequest) -> HttpResponseBase:
    return HttpResponse()


@csp_exempt()
def exempt_view(request: HttpRequest) -> HttpResponseBase:
    return HttpResponse()


def manual_header_view(request: HttpRequest) -> HttpResponseBase:
    response = HttpResponse()
    response[HEADER] = f"default-src 'self'; report-uri {OLD_REPORT_ENDPOINT}"
    return response


ROUTES = (
    ("/shop/", plain_view),
    ("/shop/enforce-update/", enforce_update_view),
    ("/shop/enforce-replace/", enforce_replace_view),
    ("/shop/enforce-override/", enforce_override_view),
    ("/shop/report-only-update/", report_only_update_view),
    ("/shop/exempt/", exempt_view),
    ("/shop/manual-header/", manual_header_view),
)
View = Callable[[HttpRequest], HttpResponseBase]


def policy_directives(header_value: str | None) -> dict[str, str]:
    if not header_value:
        return {}

    directives = {}
    for policy_part in header_value.split("; "):
        directive, _, value = policy_part.partition(" ")
        directives[directive] = value
    return directives


def has_legacy_report_entry(header_value: str | None) -> bool:
    report_uri = policy_directives(header_value).get("report-uri")
    return bool(report_uri and OLD_REPORT_ENDPOINT in report_uri.split())


def route_override_entry(view: View, response: HttpResponseBase, header_name: str) -> str | None:
    if header_name == HEADER:
        if getattr(response, "_csp_config", None) is not None:
            return f"view {view.__name__}: @csp(...)"
        if getattr(response, "_csp_update", None) is not None:
            return f"view {view.__name__}: @csp_update(...)"
        if getattr(response, "_csp_replace", None) is not None:
            return f"view {view.__name__}: @csp_replace(...)"

    if header_name == HEADER_REPORT_ONLY:
        if getattr(response, "_csp_config_ro", None) is not None:
            return f"view {view.__name__}: @csp(..., REPORT_ONLY=True)"
        if getattr(response, "_csp_update_ro", None) is not None:
            return f"view {view.__name__}: @csp_update(..., REPORT_ONLY=True)"
        if getattr(response, "_csp_replace_ro", None) is not None:
            return f"view {view.__name__}: @csp_replace(..., REPORT_ONLY=True)"

    return None


def responsible_entry(view: View, response: HttpResponseBase, header_name: str) -> str:
    override_entry = route_override_entry(view, response, header_name)
    if override_entry:
        return override_entry
    exempt_attr = "_csp_exempt_ro" if header_name == HEADER_REPORT_ONLY else "_csp_exempt"
    if header_name in response and not getattr(response, exempt_attr, False):
        return f"view {view.__name__}: manual {header_name} response header"

    return (
        "settings CONTENT_SECURITY_POLICY[DIRECTIVES][report-uri]"
        if header_name == HEADER
        else "settings CONTENT_SECURITY_POLICY_REPORT_ONLY[DIRECTIVES][report-uri]"
    )


def audit_routes() -> tuple[RouteAudit, ...]:
    audits = []
    for path, view in ROUTES:
        request = rf.get(path)
        response = view(request)
        middleware.process_response(request, response)

        blocking_entries = []
        for header_name in (HEADER, HEADER_REPORT_ONLY):
            header_value = response.headers.get(header_name)
            if has_legacy_report_entry(header_value):
                blocking_entries.append(responsible_entry(view, response, header_name))

        audits.append(
            RouteAudit(
                path=path,
                view=view.__name__,
                enforce_header=response.headers.get(HEADER),
                report_only_header=response.headers.get(HEADER_REPORT_ONLY),
                blocking_entries=tuple(blocking_entries),
            )
        )

    return tuple(audits)


@override_settings(**SWITCHED_SETTINGS)
def test_switched_routes_emit_serialized_policies_without_legacy_inheritance() -> None:
    audits = {audit.path: audit for audit in audit_routes()}

    assert audits["/shop/"].enforce_header == (
        f"default-src 'self'; report-uri {NEW_REPORT_ENDPOINT}"
    )
    assert audits["/shop/"].report_only_header == (
        f"default-src 'self'; report-uri {NEW_REPORT_ENDPOINT}"
    )
    assert audits["/shop/"].blocking_entries == ()


@override_settings(**SWITCHED_SETTINGS)
def test_enforce_and_report_only_legacy_responses_are_separated() -> None:
    audits = {audit.path: audit for audit in audit_routes()}

    assert audits["/shop/enforce-update/"].enforce_header == (
        f"default-src 'self'; report-uri {NEW_REPORT_ENDPOINT} {OLD_REPORT_ENDPOINT}"
    )
    assert OLD_REPORT_ENDPOINT not in audits["/shop/enforce-update/"].report_only_header
    assert audits["/shop/enforce-update/"].blocking_entries == (
        "view enforce_update_view: @csp_update(...)",
    )

    assert OLD_REPORT_ENDPOINT not in audits["/shop/report-only-update/"].enforce_header
    assert audits["/shop/report-only-update/"].report_only_header == (
        f"default-src 'self'; report-uri {NEW_REPORT_ENDPOINT} {OLD_REPORT_ENDPOINT}"
    )
    assert audits["/shop/report-only-update/"].blocking_entries == (
        "view report_only_update_view: @csp_update(..., REPORT_ONLY=True)",
    )


@override_settings(**SWITCHED_SETTINGS)
def test_explicit_replace_clears_legacy_endpoint_in_enforced_policy() -> None:
    audits = {audit.path: audit for audit in audit_routes()}

    assert audits["/shop/enforce-replace/"].enforce_header == "default-src 'self'"
    assert audits["/shop/enforce-replace/"].report_only_header == (
        f"default-src 'self'; report-uri {NEW_REPORT_ENDPOINT}"
    )
    assert audits["/shop/enforce-replace/"].blocking_entries == ()


@override_settings(**SWITCHED_SETTINGS)
def test_full_enforced_policy_override_blocks_at_specific_view_entry() -> None:
    audits = {audit.path: audit for audit in audit_routes()}

    assert audits["/shop/enforce-override/"].enforce_header == (
        f"default-src 'self'; report-uri {OLD_REPORT_ENDPOINT}"
    )
    assert OLD_REPORT_ENDPOINT not in audits["/shop/enforce-override/"].report_only_header
    assert audits["/shop/enforce-override/"].blocking_entries == (
        "view enforce_override_view: @csp(...)",
    )


@override_settings(**SWITCHED_SETTINGS)
def test_delivery_blocking_list_points_only_to_responsible_entries() -> None:
    blocking_list = {
        audit.path: audit.blocking_entries
        for audit in audit_routes()
        if audit.blocking_entries
    }

    assert blocking_list == {
        "/shop/enforce-update/": ("view enforce_update_view: @csp_update(...)",),
        "/shop/enforce-override/": ("view enforce_override_view: @csp(...)",),
        "/shop/report-only-update/": (
            "view report_only_update_view: @csp_update(..., REPORT_ONLY=True)",
        ),
        "/shop/manual-header/": (
            "view manual_header_view: manual Content-Security-Policy response header",
        ),
    }


@override_settings(**SWITCHED_SETTINGS)
def test_exempt_and_manual_header_routes_are_audited_from_serialized_responses() -> None:
    audits = {audit.path: audit for audit in audit_routes()}

    assert audits["/shop/exempt/"].enforce_header is None
    assert audits["/shop/exempt/"].blocking_entries == ()
    assert audits["/shop/manual-header/"].enforce_header == (
        f"default-src 'self'; report-uri {OLD_REPORT_ENDPOINT}"
    )
    assert audits["/shop/manual-header/"].blocking_entries == (
        "view manual_header_view: manual Content-Security-Policy response header",
    )


@override_settings(
    CONTENT_SECURITY_POLICY={
        "REPORT_PERCENTAGE": 0,
        "DIRECTIVES": {
            "default-src": [SELF],
            "report-uri": [OLD_REPORT_ENDPOINT],
        },
    },
    CONTENT_SECURITY_POLICY_REPORT_ONLY=None,
)
def test_rate_limited_zero_percent_responses_do_not_declare_legacy_endpoint() -> None:
    request = rf.get("/shop/")
    response = plain_view(request)
    rate_limited_middleware.process_response(request, response)

    assert response[HEADER] == "default-src 'self'"
    assert HEADER_REPORT_ONLY not in response
