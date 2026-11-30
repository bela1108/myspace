from __future__ import annotations

import hashlib

from django.http import HttpResponse
from django.template import Context, Engine
from django.test import RequestFactory
from django.test.utils import override_settings

import pytest

from csp.constants import HEADER
from csp.integrity import (
    ScriptIntegrityChecker,
    TemplateRegistration,
    build_check,
    check,
    integrity_matches,
    response_check,
    sri_digest,
)
from csp.middleware import CSPMiddleware

APP_SRC = "https://cdn.example/app.js"
WIDGET_SRC = "https://cdn.example/widget.js"
APP_BYTES = b"reviewed app bundle"
WIDGET_BYTES = b"reviewed widget bundle"
POLICY = "script-src https://cdn.example; require-sri-for script"

DIGESTS = {
    APP_SRC: sri_digest(APP_BYTES),
    WIDGET_SRC: sri_digest(WIDGET_BYTES),
}


def script_tag(src: str, integrity: str | None = None) -> str:
    integrity_attr = f' integrity="{integrity}"' if integrity else ""
    return f'<script src="{src}"{integrity_attr}></script>'


def make_registry(*, base: str | None = None, head: str | None = None, body: str | None = None) -> dict[str, str]:
    return {
        "base.html": base or '{% include "head.html" %}\n{% include "body.html" %}',
        "head.html": head or script_tag(APP_SRC, DIGESTS[APP_SRC]),
        "body.html": body or script_tag(WIDGET_SRC, DIGESTS[WIDGET_SRC]),
    }


def engine_for(templates: dict[str, str]) -> Engine:
    return Engine(
        loaders=[("django.template.loaders.locmem.Loader", templates)],
        libraries={"csp": "csp.templatetags.csp"},
    )


def render(engine: Engine, name: str, request=None) -> str:
    return engine.get_template(name).render(Context({"request": request} if request is not None else {}))


def response_with_policy(body: str, policy: str = POLICY) -> HttpResponse:
    response = HttpResponse(body)
    response[HEADER] = policy
    return response


def test_short_templates_bind_the_rendered_scripts_to_policy_and_sri() -> None:
    registry = make_registry()
    engine = engine_for(registry)
    request = RequestFactory().get("/")
    rendered = render(engine, "base.html", request)
    fragments = [("head.html", render(engine, "head.html")), ("body.html", render(engine, "body.html"))]

    report = check(
        response_with_policy(rendered),
        registry,
        DIGESTS,
        POLICY,
        fragments=fragments,
        require_policy_header=True,
    )

    assert report.ok, report.summary()
    assert len(report) == 0


def test_replaced_fragment_reports_build_location_and_response_position() -> None:
    registry = make_registry(head=script_tag(APP_SRC))
    engine = engine_for(registry)
    request = RequestFactory().get("/")
    rendered = render(engine, "base.html", request)
    fragments = [("head.html", render(engine, "head.html")), ("body.html", render(engine, "body.html"))]

    build_report = build_check(registry, DIGESTS, POLICY)
    assert [(problem.code, problem.template, problem.position) for problem in build_report] == [("missing-integrity", "head.html", 1)]

    report = check(
        response_with_policy(rendered),
        registry,
        DIGESTS,
        POLICY,
        fragments=fragments,
    )
    response_problems = [problem for problem in report if problem.phase == "response"]
    assert len(response_problems) == 1
    problem = response_problems[0]
    assert (problem.code, problem.template, problem.position, problem.src) == (
        "missing-integrity",
        "head.html",
        1,
        APP_SRC,
    )
    assert problem.line >= 1


def test_reordered_fragments_report_the_actual_missing_position() -> None:
    base = '{% include "body.html" %}\n{% include "head.html" %}'
    registry = make_registry(base=base, head=script_tag(APP_SRC, sri_digest(b"tampered")))
    engine = engine_for(registry)
    request = RequestFactory().get("/")
    rendered = render(engine, "base.html", request)
    fragments = [("body.html", render(engine, "body.html")), ("head.html", render(engine, "head.html"))]

    build_report = build_check(registry, DIGESTS, POLICY)
    assert [(problem.code, problem.template, problem.position) for problem in build_report] == [("integrity-mismatch", "head.html", 1)]

    report = response_check(response_with_policy(rendered), DIGESTS, POLICY, fragments=fragments)
    assert len(report) == 1
    problem = report.problems[0]
    assert (problem.code, problem.template, problem.position) == ("integrity-mismatch", "head.html", 2)


def test_reordering_clean_fragments_keeps_the_binding() -> None:
    base = '{% include "body.html" %}\n{% include "head.html" %}'
    registry = make_registry(base=base)
    engine = engine_for(registry)
    request = RequestFactory().get("/")
    rendered = render(engine, "base.html", request)
    fragments = [("body.html", render(engine, "body.html")), ("head.html", render(engine, "head.html"))]

    assert response_check(response_with_policy(rendered), DIGESTS, POLICY, fragments=fragments).ok


def test_unregistered_replacement_include_is_reported_in_the_build_check() -> None:
    registry = make_registry(base='{% include "head-v2.html" %}\n{% include "body.html" %}')

    report = build_check(registry, DIGESTS, POLICY)

    assert len(report) == 1
    problem = report.problems[0]
    assert (problem.code, problem.template, problem.line) == ("unregistered-include", "base.html", 1)


def test_django_script_tag_is_recognized_at_build_and_response_time() -> None:
    registry = make_registry(head=('{% load csp %}{% script src="' + APP_SRC + '" integrity="' + DIGESTS[APP_SRC] + '" %}{% endscript %}'))
    engine = engine_for(registry)
    middleware = CSPMiddleware(lambda request: HttpResponse())
    request = RequestFactory().get("/")
    middleware.process_request(request)
    rendered = render(engine, "base.html", request)
    fragments = [("head.html", render(engine, "head.html", request)), ("body.html", render(engine, "body.html"))]

    assert build_check(registry, DIGESTS, POLICY).ok
    assert response_check(response_with_policy(rendered), DIGESTS, POLICY, fragments=fragments).ok


def test_stronger_bad_digest_cannot_be_masked_by_a_weaker_good_one() -> None:
    good_sha256 = sri_digest(APP_BYTES, "sha256")
    bad_sha384 = sri_digest(b"different bytes", "sha384")
    integrity = f"{bad_sha384} {good_sha256}"

    assert not integrity_matches(integrity, good_sha256)
    assert not integrity_matches(f"prefix-{good_sha256}", good_sha256)

    registry = {"head.html": script_tag(APP_SRC, integrity)}
    report = build_check(registry, {APP_SRC: good_sha256}, POLICY)
    assert [(problem.code, problem.template) for problem in report] == [("integrity-mismatch", "head.html")]


def test_response_header_policy_can_be_checked_without_an_explicit_policy() -> None:
    body = script_tag(APP_SRC, DIGESTS[APP_SRC])

    assert response_check(response_with_policy(body), DIGESTS, require_policy_header=True).ok

    denied = response_with_policy(body, "script-src 'self'; require-sri-for script")
    report = response_check(denied, DIGESTS)
    assert [problem.code for problem in report] == ["policy-denied"]


@override_settings(
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {
            "script-src": ["https://cdn.example"],
            "require-sri-for": ["script"],
        }
    }
)
def test_middleware_generated_policy_drives_the_response_check() -> None:
    body = script_tag(APP_SRC, DIGESTS[APP_SRC])
    request = RequestFactory().get("/")
    middleware = CSPMiddleware(lambda request: HttpResponse())
    middleware.process_request(request)
    response = HttpResponse(body)
    middleware.process_response(request, response)

    assert HEADER in response
    assert response_check(response, DIGESTS).ok


def test_inline_script_text_is_not_mistaken_for_a_rendered_external_script() -> None:
    body = f'<script>const sample = "<script src=\\"{APP_SRC}\\"></script>";</script>'

    assert response_check(body, DIGESTS, POLICY).ok


def test_response_policy_mismatch_and_missing_header_are_explicit() -> None:
    body = script_tag(APP_SRC, DIGESTS[APP_SRC])

    mismatch = response_check(
        response_with_policy(body, "script-src https://other.example; require-sri-for script"),
        DIGESTS,
        POLICY,
    )
    assert [problem.code for problem in mismatch] == ["policy-mismatch"]

    missing = response_check(HttpResponse(body), DIGESTS, POLICY, require_policy_header=True)
    assert [problem.code for problem in missing] == ["policy-missing"]


def test_raw_digest_bytes_and_class_based_checker_are_supported() -> None:
    registry = make_registry()
    raw_digests = {
        APP_SRC: hashlib.sha384(APP_BYTES).digest(),
        WIDGET_SRC: hashlib.sha384(WIDGET_BYTES).digest(),
    }
    engine = engine_for(registry)
    rendered = render(engine, "base.html")
    fragments = [("head.html", render(engine, "head.html")), ("body.html", render(engine, "body.html"))]

    checker = ScriptIntegrityChecker(registry, raw_digests, POLICY)
    assert checker.build_check().ok
    assert checker.response_check(response_with_policy(rendered), fragments=fragments).ok


def test_registration_policy_overrides_the_global_policy() -> None:
    registry = {
        "head.html": TemplateRegistration(
            script_tag(APP_SRC, DIGESTS[APP_SRC]),
            policy="script-src https://cdn.example",
        )
    }

    assert build_check(registry, DIGESTS, "script-src 'self'").ok


@pytest.mark.parametrize(
    ("source", "url", "expected"),
    [
        ("https://cdn.example", "https://cdn.example/app.js", True),
        ("https://*.example", "https://cdn.example/app.js", True),
        ("https://*.example", "https://example/app.js", False),
        ("https:", "https://cdn.example/app.js", True),
        ("'self'", "/static/app.js", True),
        ("'self'", "https://cdn.example/app.js", False),
        ("https://cdn.example/static/", "https://cdn.example/static/app.js", True),
        ("https://cdn.example/static/app.js", "https://cdn.example/static/other.js", False),
    ],
)
def test_source_matching_is_conservative(source: str, url: str, expected: bool) -> None:
    from csp.integrity import _source_allows

    assert _source_allows(source, url, None) is expected
