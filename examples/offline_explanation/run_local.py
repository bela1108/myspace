from __future__ import annotations

import os
import sys

import django

REPOSITORY_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPOSITORY_ROOT not in sys.path:
    sys.path.insert(0, REPOSITORY_ROOT)

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "examples.offline_explanation.settings")
django.setup()

from collections.abc import Callable

from django.http import HttpRequest, HttpResponse, HttpResponseBase
from django.test import RequestFactory, override_settings
from django.test.utils import setup_test_environment, teardown_test_environment

from csp.constants import HEADER
from csp.decorators import csp_replace
from csp.explain import DirectiveStatus, PolicyExplanation, explain_policy
from csp.middleware import CSPMiddleware

from examples.offline_explanation.settings import CONTENT_SECURITY_POLICY_WITH_SCRIPT_SRC
from examples.offline_explanation.views import (
    inherited_page,
    missing_evidence_page,
    settings_page,
    view_specific_page,
)


def _show(
    title: str,
    request_factory: RequestFactory,
    middleware: CSPMiddleware,
    view: Callable[[HttpRequest], HttpResponseBase],
    path: str,
) -> PolicyExplanation:
    request = request_factory.get(path)
    response = view(request)
    middleware.process_response(request, response)
    explanation = explain_policy(request, response)
    print(f"\n=== {title} ===")
    print(f"response header : {response[HEADER]}")
    print(explanation.explain_directive("script-src").render_tree())
    return explanation


def main() -> None:
    setup_test_environment()
    request_factory = RequestFactory()
    middleware = CSPMiddleware(lambda request: HttpResponse())
    try:
        view_specific = _show(
            "1. page-specific directive", request_factory, middleware, view_specific_page, "/page-specific/"
        )
        inherited = _show(
            "2. default-src inheritance", request_factory, middleware, inherited_page, "/inherited/"
        )
        with override_settings(CONTENT_SECURITY_POLICY=CONTENT_SECURITY_POLICY_WITH_SCRIPT_SRC):
            settings_directive = _show(
                "3. Django settings directive",
                request_factory,
                middleware,
                settings_page,
                "/settings-directive/",
            )
        values = {
            item.explain_directive("script-src").effective_value
            for item in (view_specific, inherited, settings_directive)
        }
        print(f"\nShared effective script-src: {sorted(values)}")
        with override_settings(CONTENT_SECURITY_POLICY={"DIRECTIVES": {"default-src": None}}):
            request = request_factory.get("/missing/")
            explanation = explain_policy(request, missing_evidence_page(request))
            print("\n=== status distinction ===")
            print(explanation.explain_directive("img-src").render_tree())
            print(explanation.explain_directive("frame-ancestors").render_tree())

            @csp_replace({"default-src": None})
            def explicitly_removed_view(view_request: HttpRequest) -> HttpResponseBase:
                return HttpResponse()

            removed = explain_policy(request, explicitly_removed_view(request))
            assert removed.explain_directive("img-src").status is DirectiveStatus.MISSING_EVIDENCE
            print("explicit csp_replace(None) stays missing_evidence, not not_applicable")
    finally:
        teardown_test_environment()


if __name__ == "__main__":
    main()
