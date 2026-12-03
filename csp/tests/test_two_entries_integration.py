"""Integration tests for the two CSP middleware entries.

These tests send real requests through the Django test client and the full
middleware/URL pipeline. Two entries are exercised separately:

* ``normal``   -> :class:`csp.middleware.CSPMiddleware` (the ordinary entry,
  configured by ``CONTENT_SECURITY_POLICY``).
* ``readonly`` -> :class:`csp.middleware.CSPReadOnlyMiddleware` (the public
  read-only entry, which inherits the normal base and applies a bounded
  tightening).

An inner error-handling middleware replaces the 5xx response with a brand new
``HttpResponse``, mirroring the application hand-off described in the task.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager

from django.http import (
    HttpRequest,
    HttpResponse,
    HttpResponseBase,
    HttpResponseNotModified,
    HttpResponsePermanentRedirect,
    HttpResponseRedirect,
    HttpResponseServerError,
)
from django.test import Client, RequestFactory
from django.test.utils import override_settings
from django.urls import path

import pytest

from csp.constants import HEADER, NONE, SELF
from csp.middleware import CSPMiddleware, CSPReadOnlyMiddleware

# The policy handed to the ordinary entry for this integration app.
INTEGRATION_POLICY = {
    "DIRECTIVES": {
        "default-src": [SELF],
        "script-src": [SELF, "https://normal-cdn.example"],
        "img-src": [SELF, "data:"],
        "connect-src": ["https://api.normal.example"],
    }
}

# Minimum tokens the normal entry must retain from the configured base.
NORMAL_MINIMUM: dict[str, set[str]] = {
    "default-src": {SELF},
    "script-src": {SELF, "https://normal-cdn.example"},
    "img-src": {SELF, "data:"},
    "connect-src": {"https://api.normal.example"},
}

# Extra restrictions the public read-only entry adds on top of the inherited base.
READONLY_GUARDS: dict[str, set[str]] = {
    "object-src": {NONE},
    "base-uri": {SELF},
    "form-action": {SELF},
    "frame-ancestors": {SELF},
}

ENTRY_MIDDLEWARES = {
    "normal": "csp.middleware.CSPMiddleware",
    "readonly": "csp.middleware.CSPReadOnlyMiddleware",
}


class InnerErrorReplacementMiddleware:
    """Inner error handling that replaces an error response with a fresh one.

    This sits *inside* the CSP entry (later in ``MIDDLEWARE``) so the CSP
    middleware's ``process_response`` runs last and stamps the replacement
    response actually returned to the client.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponseBase]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponseBase:
        response = self.get_response(request)
        if response.status_code >= 500:
            replacement = HttpResponse("replaced-error-body", status=response.status_code)
            replacement["X-Inner-Handler"] = "response-replaced"
            return replacement
        return response


def normal_view(request: HttpRequest) -> HttpResponse:
    return HttpResponse("normal-response")


def redirect_view(request: HttpRequest) -> HttpResponseRedirect:
    return HttpResponseRedirect("/normal/")


def permanent_redirect_view(request: HttpRequest) -> HttpResponsePermanentRedirect:
    return HttpResponsePermanentRedirect("/normal/")


def not_modified_view(request: HttpRequest) -> HttpResponseNotModified:
    return HttpResponseNotModified()


def replaced_error_view(request: HttpRequest) -> HttpResponseServerError:
    response = HttpResponseServerError("original-error-body")
    # The original error response carries a per-response marker. The inner
    # error handler discards this object and returns a new response, so the
    # marker must not survive onto the response the CSP entry stamps.
    setattr(response, "_csp_update", {"script-src": ["https://discarded-marker.example"]})
    return response


def marked_view(request: HttpRequest) -> HttpResponse:
    marker = request.GET.get("marker", "default")
    response = HttpResponse(f"marked-{marker}")
    setattr(response, "_csp_update", {"img-src": [f"https://marker-{marker}.example"]})
    return response


urlpatterns = [
    path("normal/", normal_view),
    path("redirect/", redirect_view),
    path("redirect-permanent/", permanent_redirect_view),
    path("not-modified/", not_modified_view),
    path("replaced-error/", replaced_error_view),
    path("marked/", marked_view),
]


INNER_REPLACER_PATH = f"{__name__}.InnerErrorReplacementMiddleware"


def parse_csp(header_value: str) -> dict[str, set[str]]:
    """Parse a CSP header into ``{directive: {source tokens}}``."""
    policy: dict[str, set[str]] = {}
    for directive in header_value.split(";"):
        tokens = directive.strip().split()
        if tokens:
            policy[tokens[0]] = set(tokens[1:])
    return policy


@contextmanager
def entry_client(entry: str) -> Iterator[Client]:
    """Yield a test client wired through exactly one of the two CSP entries."""
    with override_settings(
        DEBUG=False,
        ALLOWED_HOSTS=["testserver", "localhost"],
        ROOT_URLCONF=__name__,
        MIDDLEWARE=[ENTRY_MIDDLEWARES[entry], INNER_REPLACER_PATH],
        CONTENT_SECURITY_POLICY=INTEGRATION_POLICY,
        CONTENT_SECURITY_POLICY_REPORT_ONLY=None,
    ):
        yield Client()


def get_csp(client: Client, path: str) -> tuple[HttpResponse, dict[str, set[str]]]:
    response = client.get(path)
    assert HEADER in response, f"{path} is missing the CSP header"
    return response, parse_csp(response[HEADER])


def assert_policy_contains(policy: dict[str, set[str]], expected: dict[str, set[str]]) -> None:
    for directive, tokens in expected.items():
        assert directive in policy, f"missing directive {directive!r} in {policy!r}"
        assert tokens <= policy[directive], f"{directive}: expected {tokens}, got {policy[directive]}"


@pytest.mark.parametrize("entry", ["normal", "readonly"])
def test_each_entry_sends_csp_for_normal_error_redirect_and_304(entry: str) -> None:
    with entry_client(entry) as client:
        normal_response, baseline_policy = get_csp(client, "/normal/")
        assert normal_response.status_code == 200
        assert normal_response.content == b"normal-response"

        redirect_response, redirect_policy = get_csp(client, "/redirect/")
        assert redirect_response.status_code == 302
        assert redirect_response["Location"] == "/normal/"
        assert redirect_policy == baseline_policy

        permanent_response, permanent_policy = get_csp(client, "/redirect-permanent/")
        assert permanent_response.status_code == 301
        assert permanent_response["Location"] == "/normal/"
        assert permanent_policy == baseline_policy

        not_modified_response, not_modified_policy = get_csp(client, "/not-modified/")
        assert not_modified_response.status_code == 304
        assert not_modified_policy == baseline_policy

        error_response, error_policy = get_csp(client, "/replaced-error/")
        assert error_response.status_code == 500
        # The inner error handler replaced the original Response.
        assert error_response["X-Inner-Handler"] == "response-replaced"
        assert error_response.content == b"replaced-error-body"
        # The replacement is a fresh response with no per-response markers;
        # both entries still stamp their base policy on it.
        assert "https://discarded-marker.example" not in error_response[HEADER]
        assert error_policy == baseline_policy


def test_normal_entry_retains_its_configured_minimum() -> None:
    with entry_client("normal") as client:
        _, policy = get_csp(client, "/normal/")
        assert_policy_contains(policy, NORMAL_MINIMUM)
        # The ordinary entry uses the configured base verbatim: it does not
        # apply the read-only entry's extra hardening directives.
        assert "object-src" not in policy
        assert "base-uri" not in policy
        assert "form-action" not in policy
        assert "frame-ancestors" not in policy

        # The same minimum is retained on the replaced error, redirect and 304.
        for path in ("/replaced-error/", "/redirect/", "/not-modified/"):
            _, response_policy = get_csp(client, path)
            assert_policy_contains(response_policy, NORMAL_MINIMUM)


def test_readonly_entry_retains_inherited_minimum_and_adds_limited_tightening() -> None:
    with entry_client("readonly") as client:
        _, policy = get_csp(client, "/normal/")
        # Explicit inheritance: every source allowed by the normal base survives.
        assert_policy_contains(policy, NORMAL_MINIMUM)
        # Bounded tightening adds only the curated read-only guards.
        assert_policy_contains(policy, READONLY_GUARDS)

        for path in ("/replaced-error/", "/redirect/", "/not-modified/"):
            _, response_policy = get_csp(client, path)
            assert_policy_contains(response_policy, NORMAL_MINIMUM)
            assert_policy_contains(response_policy, READONLY_GUARDS)


@pytest.mark.parametrize("entry", ["normal", "readonly"])
def test_reused_client_isolates_temporary_markers_across_requests(entry: str) -> None:
    # One Client keeps one handler chain and therefore reuses the same
    # middleware instances across the three requests.
    with entry_client(entry) as client:
        first, first_policy = get_csp(client, "/marked/?marker=alpha")
        second, second_policy = get_csp(client, "/marked/?marker=beta")
        third, third_policy = get_csp(client, "/marked/?marker=alpha")

        assert first.status_code == 200
        assert "https://marker-alpha.example" in first_policy["img-src"]
        assert "https://marker-beta.example" not in first_policy["img-src"]

        assert "https://marker-beta.example" in second_policy["img-src"]
        assert "https://marker-alpha.example" not in second_policy["img-src"]

        assert "https://marker-alpha.example" in third_policy["img-src"]
        assert "https://marker-beta.example" not in third_policy["img-src"]

        assert first[HEADER] == third[HEADER]


@pytest.mark.parametrize("middleware_cls", [CSPMiddleware, CSPReadOnlyMiddleware])
def test_reused_middleware_instance_keeps_markers_per_request(middleware_cls: type[CSPMiddleware]) -> None:
    rf = RequestFactory()

    def empty_get_response(request: HttpRequest) -> HttpResponse:
        return HttpResponse()

    shared_middleware = middleware_cls(empty_get_response)

    request_a = rf.get("/a/")
    shared_middleware.process_request(request_a)
    response_a = HttpResponse()
    setattr(response_a, "_csp_update", {"img-src": ["https://marker-a.example"]})
    shared_middleware.process_response(request_a, response_a)

    request_b = rf.get("/b/")
    shared_middleware.process_request(request_b)
    response_b = HttpResponse()
    setattr(response_b, "_csp_update", {"img-src": ["https://marker-b.example"]})
    shared_middleware.process_response(request_b, response_b)

    assert "https://marker-a.example" in response_a[HEADER]
    assert "https://marker-b.example" not in response_a[HEADER]
    assert "https://marker-b.example" in response_b[HEADER]
    assert "https://marker-a.example" not in response_b[HEADER]

    # No request-scoped marker storage is retained on the shared instance.
    assert not hasattr(shared_middleware, "_current_request")
    assert not hasattr(shared_middleware, "_temporary_markers")
