from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any, Mapping

from django.conf import settings
from django.urls import Resolver404, resolve

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponseBase

logger = logging.getLogger("csp.attribution")

CATEGORY_NORMAL = "normal"
CATEGORY_ERROR = "error"

WILDCARD_SCOPE = "*"

#: Response attributes that carry temporary, per-view CSP config.
TEMPORARY_CONFIG_ATTRS = (
    "_csp_config",
    "_csp_update",
    "_csp_replace",
    "_csp_config_ro",
    "_csp_update_ro",
    "_csp_replace_ro",
)

#: Response attribute recording which view committed each temporary config.
COMMITTED_BY_ATTR = "_csp_committed_by"

#: Request attribute used for per-request attribution state.
REQUEST_STATE_ATTR = "_csp_attribution_state"


def categorize_response(response: HttpResponseBase) -> str:
    """Classify a response as a normal render or an error response."""
    if getattr(response, "_csp_exception_response", False):
        return CATEGORY_ERROR
    status_code = getattr(response, "status_code", 200) or 200
    return CATEGORY_ERROR if status_code >= 400 else CATEGORY_NORMAL


def get_registered_policy() -> Mapping[str, Any]:
    """Read the attribution registry fresh on every call.

    The registry is deliberately not cached: revoking or relaxing a rule must
    take effect on the very next request, without waiting for template
    reloads or process restarts.
    """
    return getattr(settings, "CSP_RESPONSE_ATTRIBUTION", None) or {}


def view_scopes(request: HttpRequest) -> list[str]:
    """Return the scope keys identifying the view that handled this request."""
    match = getattr(request, "resolver_match", None)
    if match is None:
        urlconf = getattr(settings, "ROOT_URLCONF", None)
        if not urlconf:
            return []
        try:
            match = resolve(request.path_info, urlconf=urlconf)
        except Resolver404:
            return []
    scopes = []
    func = getattr(match, "func", None)
    view_class = getattr(func, "view_class", None)
    if view_class is not None:
        scopes.append(f"{view_class.__module__}.{view_class.__qualname__}")
    if func is not None:
        scopes.append(f"{func.__module__}.{func.__qualname__}")
    view_name = getattr(match, "view_name", None)
    if view_name:
        scopes.append(view_name)
    return list(dict.fromkeys(scopes))


def allowed_categories(policy: Mapping[str, Any], scopes: list[str]) -> set[str] | None:
    """Look up the categories a view scope may attach temporary config to.

    Returns None when no rule is registered for the view, meaning the
    response is not restricted.
    """
    for scope in scopes:
        if scope in policy:
            return set(policy[scope])
    if WILDCARD_SCOPE in policy:
        return set(policy[WILDCARD_SCOPE])
    return None


def temporary_config_on(response: HttpResponseBase) -> list[str]:
    """Return the temporary config attributes currently set on a response."""
    return [attr for attr in TEMPORARY_CONFIG_ATTRS if getattr(response, attr, None) is not None]


def enforce_response_attribution(request: HttpRequest, response: HttpResponseBase) -> None:
    """Reconcile temporary per-view CSP config with the registered policy.

    Called once by CSPMiddleware at the response commit point. When a view's
    temporary config reaches a response category it was not registered for
    (typically an error response produced by an exception wrapper), the
    config is stripped and a diagnostic is logged identifying who committed
    the declaration.
    """
    try:
        policy = get_registered_policy()
        if not policy:
            # The check is opt-in; no registry means no enforcement.
            return
        committed = temporary_config_on(response)
        if not committed:
            return
        category = categorize_response(response)
        scopes = view_scopes(request)
        allowed = allowed_categories(policy, scopes)
        setattr(
            request,
            REQUEST_STATE_ATTR,
            {
                "category": category,
                "scopes": scopes,
                "allowed": sorted(allowed) if allowed is not None else None,
            },
        )
        if allowed is None or category in allowed:
            logger.debug(
                "CSP response attribution: keeping temporary config %s on %s response for %r "
                "(view scopes=%s, registered allows=%s).",
                committed,
                category,
                request.path_info,
                scopes,
                sorted(allowed) if allowed is not None else "unregistered",
            )
            return
        committed_by = getattr(response, COMMITTED_BY_ATTR, None) or {}
        for attr in committed:
            setattr(response, attr, None)
        logger.warning(
            "CSP response attribution: stripped temporary config %s from %s response for %r "
            "(status=%s). Committed by: %s. View scopes: %s. Registered policy allows: %s. "
            "Adjust CSP_RESPONSE_ATTRIBUTION or move the declaration off the error path.",
            committed,
            category,
            request.path_info,
            getattr(response, "status_code", "?"),
            {attr: committed_by.get(attr, "unknown (set directly on the response)") for attr in committed},
            scopes,
            sorted(allowed),
        )
    finally:
        # Per-request attribution state must never leak into the next request,
        # including when the view exited via an exception.
        if hasattr(request, REQUEST_STATE_ATTR):
            delattr(request, REQUEST_STATE_ATTR)
