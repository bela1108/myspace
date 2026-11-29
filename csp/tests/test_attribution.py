from __future__ import annotations

import logging
from functools import wraps
from typing import Any

from django.http import HttpRequest, HttpResponse, HttpResponseServerError
from django.test import Client, RequestFactory
from django.test.utils import override_settings
from django.urls import path

from csp.attribution import (
    COMMITTED_BY_ATTR,
    REQUEST_STATE_ATTR,
    allowed_categories,
    categorize_response,
    enforce_response_attribution,
)
from csp.constants import HEADER
from csp.decorators import csp_update
from csp.middleware import CSPMiddleware

CDN = "cdn.example.com"
TEMP_CONFIG = {"script-src": ["'self'", CDN]}


def get_response(request: HttpRequest) -> HttpResponse:
    return HttpResponse()


client = Client()
mw = CSPMiddleware(get_response)
rf = RequestFactory()


def plain_page(request: HttpRequest) -> HttpResponse:
    return HttpResponse("plain")


@csp_update(TEMP_CONFIG)
def review_page(request: HttpRequest) -> HttpResponse:
    return HttpResponse("review")


def exception_wrapper(f: Any) -> Any:
    """Stand-in for the shared exception wrapper layer."""

    @wraps(f)
    def _wrapped(request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        try:
            return f(request, *args, **kwargs)
        except RuntimeError:
            return HttpResponseServerError("custom error")

    return _wrapped


@csp_update(TEMP_CONFIG)
@exception_wrapper
def wrapped_review(request: HttpRequest) -> HttpResponse:
    raise RuntimeError("boom")


urlpatterns = [
    path("plain/", plain_page),
    path("review/", review_page),
    path("wrapped/", wrapped_review),
]

#: Settings needed to exercise the middleware through a real Django request.
USE_CSP_MIDDLEWARE = {
    "ROOT_URLCONF": __name__,
    "MIDDLEWARE": ["csp.middleware.CSPMiddleware"],
}


def test_categorize_response() -> None:
    assert categorize_response(HttpResponse()) == "normal"
    assert categorize_response(HttpResponseServerError()) == "error"
    response = HttpResponse()
    setattr(response, "_csp_exception_response", True)
    assert categorize_response(response) == "error"


def test_allowed_categories_specific_scope_beats_wildcard() -> None:
    policy = {"myapp.views.review": ["normal"], "*": ["normal", "error"]}
    assert allowed_categories(policy, ["myapp.views.review"]) == {"normal"}
    assert allowed_categories(policy, ["myapp.views.other"]) == {"normal", "error"}
    assert allowed_categories({"myapp.views.review": ["normal"]}, ["other"]) is None


def test_decorator_records_committer() -> None:
    @csp_update(TEMP_CONFIG)
    def view(request: HttpRequest) -> HttpResponse:
        return HttpResponse()

    response = view(rf.get("/"))
    assert getattr(response, COMMITTED_BY_ATTR) == {"_csp_update": f"{__name__}.{view.__qualname__}"}


@override_settings(**USE_CSP_MIDDLEWARE, CSP_RESPONSE_ATTRIBUTION={"*": ["normal"]})
def test_normal_request_keeps_temporary_config(caplog: Any) -> None:
    with caplog.at_level(logging.DEBUG, logger="csp.attribution"):
        response = client.get("/review/")
    assert response.status_code == 200
    assert CDN in response[HEADER]
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]
    # The effective policy is reported at the middleware commit point.
    assert any("keeping temporary config" in r.getMessage() for r in caplog.records)


@override_settings(**USE_CSP_MIDDLEWARE, CSP_RESPONSE_ATTRIBUTION={"*": ["normal"]})
def test_error_response_strips_temporary_config_with_diagnostic(caplog: Any) -> None:
    with caplog.at_level(logging.WARNING, logger="csp.attribution"):
        response = client.get("/wrapped/")
    assert response.status_code == 500
    assert HEADER in response
    assert CDN not in response[HEADER]
    warnings = [r for r in caplog.records if r.name == "csp.attribution" and r.levelno >= logging.WARNING]
    assert len(warnings) == 1
    message = warnings[0].getMessage()
    assert "_csp_update" in message
    # The diagnostic names who actually committed the declaration.
    assert "wrapped_review" in message
    assert "error" in message


@override_settings(**USE_CSP_MIDDLEWARE)
def test_check_is_opt_in() -> None:
    response = client.get("/wrapped/")
    assert response.status_code == 500
    assert CDN in response[HEADER]


@override_settings(**USE_CSP_MIDDLEWARE)
def test_revocation_takes_effect_on_next_request() -> None:
    with override_settings(CSP_RESPONSE_ATTRIBUTION={"*": ["normal", "error"]}):
        assert CDN in client.get("/wrapped/")[HEADER]
    # Revoking the rule needs no template reload or restart.
    with override_settings(CSP_RESPONSE_ATTRIBUTION={"*": ["normal"]}):
        assert CDN not in client.get("/wrapped/")[HEADER]


@override_settings(**USE_CSP_MIDDLEWARE, CSP_RESPONSE_ATTRIBUTION={"*": ["normal"]})
def test_exception_exit_does_not_carry_config_into_next_request() -> None:
    assert client.get("/wrapped/").status_code == 500
    response = client.get("/plain/")
    assert response.status_code == 200
    assert CDN not in response[HEADER]


@override_settings(
    **USE_CSP_MIDDLEWARE,
    CSP_RESPONSE_ATTRIBUTION={"csp.tests.test_attribution.wrapped_review": ["normal"]},
)
def test_registered_view_scope_is_matched() -> None:
    assert CDN not in client.get("/wrapped/")[HEADER]
    # Views without a registered rule are not restricted.
    assert CDN in client.get("/review/")[HEADER]


def test_request_state_is_scoped_and_cleaned_up() -> None:
    request = rf.get("/review/")
    response = HttpResponse()
    setattr(response, "_csp_update", TEMP_CONFIG)
    with override_settings(CSP_RESPONSE_ATTRIBUTION={"*": ["normal"]}):
        enforce_response_attribution(request, response)
    assert not hasattr(request, REQUEST_STATE_ATTR)
    assert getattr(response, "_csp_update") == TEMP_CONFIG


def test_middleware_strips_misapplied_config_on_error_response() -> None:
    request = rf.get("/wrapped/")
    response = HttpResponseServerError()
    setattr(response, "_csp_update", TEMP_CONFIG)
    setattr(response, COMMITTED_BY_ATTR, {"_csp_update": "csp.tests.test_attribution.wrapped_review"})
    with override_settings(CSP_RESPONSE_ATTRIBUTION={"*": ["normal"]}):
        mw.process_response(request, response)
    assert HEADER in response
    assert CDN not in response[HEADER]
