from collections.abc import Iterator

from django.http import (
    HttpResponse,
    HttpResponseNotModified,
    HttpResponseNotFound,
    HttpResponseServerError,
    JsonResponse,
    StreamingHttpResponse,
)
from django.template import Context, Engine, Template, engines
from django.test import RequestFactory
from django.test.utils import override_settings

import pytest

from csp.constants import HEADER, HEADER_REPORT_ONLY, SELF
from csp.exceptions import CSPNonceError
from csp.middleware import CheckableLazyObject, CSPMiddleware
from csp.tests.failing_template import TemplateRenderError
from csp.tests.utils import response

mw = CSPMiddleware(response())
rf = RequestFactory()


def test_checkable_lazy_object() -> None:
    def generate_value() -> str:
        return "generated"

    lazy = CheckableLazyObject(generate_value)

    # Before wrapped object is initiated, lazy is falsy
    assert bool(lazy) is False

    # After str(lazy) calls generate_value, lazy is truthy
    assert str(lazy) == "generated"
    assert bool(lazy) is True


def test_add_header() -> None:
    request = rf.get("/")
    response = HttpResponse()
    mw.process_response(request, response)
    assert HEADER in response


@override_settings(
    CONTENT_SECURITY_POLICY={"DIRECTIVES": {"default-src": ["example.com"]}},
    CONTENT_SECURITY_POLICY_REPORT_ONLY={"DIRECTIVES": {"default-src": [SELF]}},
)
def test_both_headers() -> None:
    request = rf.get("/")
    response = HttpResponse()
    mw.process_response(request, response)
    assert HEADER in response
    assert HEADER_REPORT_ONLY in response


@override_settings(
    CONTENT_SECURITY_POLICY={"DIRECTIVES": {"default-src": {"example.com"}}},
    CONTENT_SECURITY_POLICY_REPORT_ONLY={"DIRECTIVES": {"default-src": {SELF}}},
)
def test_directives_configured_as_sets() -> None:
    request = rf.get("/")
    response = HttpResponse()
    mw.process_response(request, response)
    assert HEADER in response
    assert HEADER_REPORT_ONLY in response


def test_exempt() -> None:
    request = rf.get("/")
    response = HttpResponse()
    setattr(response, "_csp_exempt", True)
    mw.process_response(request, response)
    assert HEADER not in response


@override_settings(CONTENT_SECURITY_POLICY={"EXCLUDE_URL_PREFIXES": ["/inlines-r-us"]})
def test_exclude() -> None:
    request = rf.get("/inlines-r-us/foo")
    response = HttpResponse()
    mw.process_response(request, response)
    assert HEADER not in response


@override_settings(
    CONTENT_SECURITY_POLICY=None,
    CONTENT_SECURITY_POLICY_REPORT_ONLY={"DIRECTIVES": {"default-src": [SELF]}},
)
def test_report_only() -> None:
    request = rf.get("/")
    response = HttpResponse()
    mw.process_response(request, response)
    assert HEADER not in response
    assert HEADER_REPORT_ONLY in response
    assert response[HEADER_REPORT_ONLY] == "default-src 'self'"


def test_dont_replace() -> None:
    request = rf.get("/")
    response = HttpResponse()
    response[HEADER] = "default-src example.com"
    mw.process_response(request, response)
    assert response[HEADER] == "default-src example.com"


def test_use_config() -> None:
    request = rf.get("/")
    response = HttpResponse()
    setattr(response, "_csp_config", {"default-src": ["example.com"]})
    mw.process_response(request, response)
    assert response[HEADER] == "default-src example.com"


def test_use_update() -> None:
    request = rf.get("/")
    response = HttpResponse()
    setattr(response, "_csp_update", {"default-src": ["example.com"]})
    mw.process_response(request, response)
    assert response[HEADER] == "default-src 'self' example.com"


@override_settings(CONTENT_SECURITY_POLICY={"DIRECTIVES": {"img-src": ["foo.com"]}})
def test_use_replace() -> None:
    request = rf.get("/")
    response = HttpResponse()
    setattr(response, "_csp_replace", {"img-src": ["bar.com"]})
    mw.process_response(request, response)
    policy_list = sorted(response[HEADER].split("; "))
    assert policy_list == ["default-src 'self'", "img-src bar.com"]


@override_settings(DEBUG=True)
def test_debug_errors_exempt() -> None:
    request = rf.get("/")
    response = HttpResponseServerError()
    mw.process_response(request, response)
    assert HEADER not in response


@override_settings(DEBUG=True)
def test_debug_notfound_exempt() -> None:
    request = rf.get("/")
    response = HttpResponseNotFound()
    mw.process_response(request, response)
    assert HEADER not in response


def test_nonce_created_when_accessed() -> None:
    request = rf.get("/")
    mw.process_request(request)
    nonce = str(getattr(request, "csp_nonce"))
    response = HttpResponse()
    mw.process_response(request, response)
    assert nonce in response[HEADER]
    assert response[HEADER] == f"default-src 'self' 'nonce-{nonce}'"


def test_nonce_is_false_before_access_and_true_after() -> None:
    request = rf.get("/")
    mw.process_request(request)
    assert bool(getattr(request, "csp_nonce")) is False
    nonce = str(getattr(request, "csp_nonce"))
    assert bool(getattr(request, "csp_nonce")) is True

    response = HttpResponse()
    mw.process_response(request, response)
    assert bool(getattr(request, "csp_nonce")) is True
    assert getattr(request, "csp_nonce") == nonce


def test_nonce_conditional_in_django_template() -> None:
    """An unset nonce is Falsy in a template context"""

    template = Template(
        """
        {% if request.csp_nonce %}
          The CSP nonce is {{ request.csp_nonce }}.
        {% else %}
          The CSP nonce is not set.
        {% endif %}
    """
    )
    request = rf.get("/")
    context = Context({"request": request})

    mw.process_request(request)
    rendered_unset = template.render(context).strip()
    assert rendered_unset == "The CSP nonce is not set."

    nonce = str(getattr(request, "csp_nonce"))
    rendered_set = template.render(context).strip()
    assert rendered_set == f"The CSP nonce is {nonce}."


def test_nonce_usage_in_django_template() -> None:
    """Reading a nonce in a template context generates the nonce"""

    template = Template("The CSP nonce is {{ request.csp_nonce }}.")
    request = rf.get("/")
    context = Context({"request": request})

    mw.process_request(request)
    nonce = getattr(request, "csp_nonce", None)
    assert bool(nonce) is False
    rendered = template.render(context)
    assert bool(nonce) is True
    assert rendered == f"The CSP nonce is {nonce}."


def test_nonce_conditional_in_jinja2_template() -> None:
    """An unset nonce is Falsy in a template context"""

    template = engines["jinja2"].from_string(
        """
        {% if request.csp_nonce %}
          The CSP nonce is {{ request.csp_nonce }}.
        {% else %}
          The CSP nonce is not set.
        {% endif %}
    """
    )
    request = rf.get("/")
    context = {"request": request}

    mw.process_request(request)
    rendered_unset = template.render(context).strip()
    assert rendered_unset == "The CSP nonce is not set."

    nonce = str(getattr(request, "csp_nonce"))
    rendered_set = template.render(context).strip()
    assert rendered_set == f"The CSP nonce is {nonce}."


def test_nonce_usage_in_jinja2_template() -> None:
    """Reading a nonce in a template context generates the nonce"""

    template = engines["jinja2"].from_string("The CSP nonce is {{ request.csp_nonce }}.")
    request = rf.get("/")
    context = {"request": request}

    mw.process_request(request)
    nonce = getattr(request, "csp_nonce", None)
    assert bool(nonce) is False
    rendered = template.render(context)
    assert bool(nonce) is True
    assert rendered == f"The CSP nonce is {nonce}."


def test_no_nonce_when_not_accessed() -> None:
    request = rf.get("/")
    mw.process_request(request)
    response = HttpResponse()
    mw.process_response(request, response)
    assert "nonce-" not in response[HEADER]
    assert response[HEADER] == "default-src 'self'"


def test_nonce_regenerated_on_new_request() -> None:
    request1 = rf.get("/")
    request2 = rf.get("/")
    mw.process_request(request1)
    mw.process_request(request2)
    nonce1 = str(getattr(request1, "csp_nonce"))
    nonce2 = str(getattr(request2, "csp_nonce"))
    assert nonce1 != nonce2

    response1 = HttpResponse()
    response2 = HttpResponse()
    mw.process_response(request1, response1)
    mw.process_response(request2, response2)
    assert nonce1 not in response2[HEADER]
    assert nonce2 not in response1[HEADER]


def test_no_nonce_access_after_middleware_is_attribute_error() -> None:
    # Test `CSPNonceError` is raised when accessing an unset nonce after the response has been processed.
    request = rf.get("/")
    mw.process_request(request)
    mw.process_response(request, HttpResponse())
    assert bool(getattr(request, "csp_nonce", True)) is False
    with pytest.raises(CSPNonceError):
        str(getattr(request, "csp_nonce"))


def test_set_nonce_access_after_middleware_is_ok() -> None:
    # Test accessing a set nonce after the response has been processed is OK.
    request = rf.get("/")
    mw.process_request(request)
    nonce = str(getattr(request, "csp_nonce"))
    mw.process_response(request, HttpResponse())
    assert bool(getattr(request, "csp_nonce", False)) is True
    assert str(getattr(request, "csp_nonce")) == nonce


def aborting_engine() -> Engine:
    # A standalone engine whose `abort_rendering` tag always raises while rendering,
    # so nonce allocation around an aborted render can be observed without views.
    return Engine(libraries={"failing_template": "csp.tests.failing_template"})


class TestNonceLifecycle:
    """Regression tests for when a nonce is (and is not) allocated to a request."""

    def test_streaming_response_does_not_allocate_nonce(self) -> None:
        # A generator-backed response never renders a body through the middleware,
        # so a nonce that was not touched must not be allocated.
        def body() -> Iterator[bytes]:
            yield b"chunk-1"
            yield b"chunk-2"

        request = rf.get("/health/")
        mw.process_request(request)
        streaming_response = StreamingHttpResponse(body())

        processed = mw.process_response(request, streaming_response)

        assert getattr(request, "_csp_nonce", None) is None
        assert "nonce-" not in processed[HEADER]
        assert bool(getattr(request, "csp_nonce", True)) is False
        with pytest.raises(CSPNonceError):
            str(getattr(request, "csp_nonce"))
        # The middleware must not consume the streaming stand-in for the response body.
        assert b"".join(streaming_response.streaming_content) == b"chunk-1chunk-2"

    def test_streaming_response_keeps_existing_nonce_for_its_request(self) -> None:
        # Once a value exists it belongs to the current request, including generators.
        request = rf.get("/")
        mw.process_request(request)
        nonce = str(getattr(request, "csp_nonce"))

        processed = mw.process_response(request, StreamingHttpResponse(iter([b"body"])))

        assert f"nonce-{nonce}" in processed[HEADER]
        assert bool(getattr(request, "csp_nonce")) is True
        assert str(getattr(request, "csp_nonce")) == nonce

    def test_json_health_response_does_not_allocate_nonce(self) -> None:
        # A read-only JSON health response needs no body nonce and must not create one.
        request = rf.get("/health/")
        mw.process_request(request)
        json_response = JsonResponse({"status": "ok"})

        processed = mw.process_response(request, json_response)

        assert json_response.content == b'{"status": "ok"}'
        assert getattr(request, "_csp_nonce", None) is None
        assert "nonce-" not in processed[HEADER]
        with pytest.raises(CSPNonceError):
            str(getattr(request, "csp_nonce"))

    def test_bodyless_response_does_not_allocate_nonce(self) -> None:
        # A 304 Not Modified response carries no body, so it cannot bypass nonce rules.
        request = rf.get("/")
        mw.process_request(request)

        processed = mw.process_response(request, HttpResponseNotModified())

        assert getattr(request, "_csp_nonce", None) is None
        assert "nonce-" not in processed[HEADER]
        with pytest.raises(CSPNonceError):
            str(getattr(request, "csp_nonce"))

    def test_bodyless_response_keeps_existing_nonce_for_its_request(self) -> None:
        request = rf.get("/")
        mw.process_request(request)
        nonce = str(getattr(request, "csp_nonce"))

        processed = mw.process_response(request, HttpResponseNotModified())

        assert f"nonce-{nonce}" in processed[HEADER]
        assert str(getattr(request, "csp_nonce")) == nonce

    def test_aborted_render_before_nonce_access_does_not_allocate_nonce(self) -> None:
        # Rendering aborts before the nonce is read: no value must ever be created,
        # and post-response diagnostics cannot conjure one.
        engine = aborting_engine()
        request = rf.get("/")
        mw.process_request(request)
        template = engine.from_string("{% load failing_template %}{% abort_rendering %}{{ request.csp_nonce }}")

        with pytest.raises(TemplateRenderError):
            template.render(Context({"request": request}))

        assert getattr(request, "_csp_nonce", None) is None
        processed = mw.process_response(request, HttpResponse())
        assert "nonce-" not in processed[HEADER]
        with pytest.raises(CSPNonceError):
            str(getattr(request, "csp_nonce"))

    def test_aborted_render_after_nonce_access_keeps_value_for_its_request(self) -> None:
        # Rendering aborts after the nonce was read: the successful allocation is kept
        # by this request and written into its own header.
        engine = aborting_engine()
        request = rf.get("/")
        mw.process_request(request)
        template = engine.from_string("{{ request.csp_nonce }}{% load failing_template %}{% abort_rendering %}")

        with pytest.raises(TemplateRenderError):
            template.render(Context({"request": request}))

        nonce = str(getattr(request, "csp_nonce"))
        processed = mw.process_response(request, HttpResponse())
        assert processed[HEADER] == f"default-src 'self' 'nonce-{nonce}'"
        assert str(getattr(request, "csp_nonce")) == nonce

    def test_response_retry_without_nonce_does_not_allocate_nonce(self) -> None:
        # Re-running response processing must not become a side channel that creates a nonce.
        request = rf.get("/")
        mw.process_request(request)

        first = mw.process_response(request, HttpResponse())
        second = mw.process_response(request, HttpResponse())

        assert getattr(request, "_csp_nonce", None) is None
        assert "nonce-" not in first[HEADER]
        assert "nonce-" not in second[HEADER]
        with pytest.raises(CSPNonceError):
            str(getattr(request, "csp_nonce"))

    def test_response_retry_with_nonce_keeps_value_for_its_request(self) -> None:
        request = rf.get("/")
        mw.process_request(request)
        nonce = str(getattr(request, "csp_nonce"))

        first = mw.process_response(request, HttpResponse())
        second = mw.process_response(request, HttpResponse())

        assert f"nonce-{nonce}" in first[HEADER]
        assert second[HEADER] == first[HEADER]
        assert str(getattr(request, "csp_nonce")) == nonce

    def test_failed_request_cannot_observe_another_request_nonce_in_diagnostics(self) -> None:
        # A successful template consumes only its own request's nonce; a separate request
        # whose render aborts before reading a nonce can neither allocate nor observe it.
        engine = aborting_engine()

        successful_request = rf.get("/")
        mw.process_request(successful_request)
        successful_nonce = str(getattr(successful_request, "csp_nonce"))
        successful_response = mw.process_response(successful_request, HttpResponse())
        assert f"nonce-{successful_nonce}" in successful_response[HEADER]

        failed_request = rf.get("/")
        mw.process_request(failed_request)
        with pytest.raises(TemplateRenderError):
            engine.from_string("{% load failing_template %}{% abort_rendering %}").render(
                Context({"request": failed_request})
            )
        failed_response = mw.process_response(failed_request, HttpResponse())

        assert getattr(failed_request, "_csp_nonce", None) is None
        assert successful_nonce not in failed_response[HEADER]
        assert "nonce-" not in failed_response[HEADER]
        with pytest.raises(CSPNonceError):
            str(getattr(failed_request, "csp_nonce"))
