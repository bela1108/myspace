from __future__ import annotations

from django.http import HttpRequest, HttpResponse

from csp.decorators import csp, csp_update

from examples.offline_explanation.settings import SCRIPT_SOURCES


@csp({"script-src": SCRIPT_SOURCES})
def view_specific_page(request: HttpRequest) -> HttpResponse:
    """Page-specific directive wins; settings are not consulted for script-src."""

    return HttpResponse("page-specific @csp directive")


def inherited_page(request: HttpRequest) -> HttpResponse:
    """No script-src anywhere on the view; browsers inherit default-src."""

    return HttpResponse("default-src inheritance")


@csp_update({"img-src": ["https://images.example.com/"]})
def settings_page(request: HttpRequest) -> HttpResponse:
    """script-src comes from Django settings; the decorator only touches img-src."""

    return HttpResponse("settings-level script-src")


def missing_evidence_page(request: HttpRequest) -> HttpResponse:
    """Used by run_local.py to show missing_evidence versus not_applicable."""

    return HttpResponse("evidence gap")
