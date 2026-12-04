from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from functools import wraps
from typing import TYPE_CHECKING, Any, Callable

from csp.exceptions import CSPExemptionIssuanceError
from csp.exemptions import (
    TARGET_ENFORCED,
    TARGET_REPORT_ONLY,
    ExemptionGrant,
    grant_from_dict,
)

if TYPE_CHECKING:
    from django.http import HttpResponseBase

    # A generic Django view function
    _VIEW_T = Callable[..., HttpResponseBase]
    _VIEW_DECORATOR_T = Callable[[_VIEW_T], _VIEW_T]


def csp_exempt(REPORT_ONLY: bool | None = None) -> _VIEW_DECORATOR_T:
    if callable(REPORT_ONLY):
        raise RuntimeError(
            "Incompatible `csp_exempt` decorator usage. This decorator now requires arguments, "
            "even if none are passed. Change bare decorator usage (@csp_exempt) to parameterized "
            "decorator usage (@csp_exempt()). See the django-csp 4.0 migration guide for more "
            "information."
        )

    def decorator(f: _VIEW_T) -> _VIEW_T:
        @wraps(f)
        def _wrapped(*a: Any, **kw: Any) -> HttpResponseBase:
            resp = f(*a, **kw)
            if REPORT_ONLY:
                setattr(resp, "_csp_exempt_ro", True)
            else:
                setattr(resp, "_csp_exempt", True)
            return resp

        return _wrapped

    return decorator


# Error message for deprecated decorator arguments.
DECORATOR_DEPRECATION_ERROR = (
    "Incompatible `{fname}` decorator arguments. This decorator now takes a single dict argument. "
    "See the django-csp 4.0 migration guide for more information."
)


def csp_update(config: dict[str, Any] | None = None, REPORT_ONLY: bool = False, **kwargs: Any) -> _VIEW_DECORATOR_T:
    if config is None and kwargs:
        raise RuntimeError(DECORATOR_DEPRECATION_ERROR.format(fname="csp_update"))

    def decorator(f: _VIEW_T) -> _VIEW_T:
        @wraps(f)
        def _wrapped(*a: Any, **kw: Any) -> HttpResponseBase:
            resp = f(*a, **kw)
            if REPORT_ONLY:
                setattr(resp, "_csp_update_ro", config)
            else:
                setattr(resp, "_csp_update", config)
            return resp

        return _wrapped

    return decorator


def csp_replace(config: dict[str, Any] | None = None, REPORT_ONLY: bool = False, **kwargs: Any) -> _VIEW_DECORATOR_T:
    if config is None and kwargs:
        raise RuntimeError(DECORATOR_DEPRECATION_ERROR.format(fname="csp_replace"))

    def decorator(f: _VIEW_T) -> _VIEW_T:
        @wraps(f)
        def _wrapped(*a: Any, **kw: Any) -> HttpResponseBase:
            resp = f(*a, **kw)
            if REPORT_ONLY:
                setattr(resp, "_csp_replace_ro", config)
            else:
                setattr(resp, "_csp_replace", config)
            return resp

        return _wrapped

    return decorator


def csp(config: dict[str, Any] | None = None, REPORT_ONLY: bool = False, **kwargs: Any) -> _VIEW_DECORATOR_T:
    if config is None and kwargs:
        raise RuntimeError(DECORATOR_DEPRECATION_ERROR.format(fname="csp"))

    if config is None:
        processed_config: dict[str, list[Any]] = {}
    else:
        processed_config = {k: [v] if isinstance(v, str) else v for k, v in config.items()}

    def decorator(f: _VIEW_T) -> _VIEW_T:
        @wraps(f)
        def _wrapped(*a: Any, **kw: Any) -> HttpResponseBase:
            resp = f(*a, **kw)
            if REPORT_ONLY:
                setattr(resp, "_csp_config_ro", processed_config)
            else:
                setattr(resp, "_csp_config", processed_config)
            return resp

        return _wrapped

    return decorator


def csp_exemption(
    grant: ExemptionGrant | dict[str, Any] | None = None,
    *,
    id: str | None = None,  # noqa: A002 - grant/ticket identifier in the public keyword API
    valid_from: Any = None,
    valid_until: Any = None,
    reason: str = "",
    paths: str | Sequence[str] | None = None,
    ticket: str = "",
    issued_by: str = "",
    target: str | None = None,
    REPORT_ONLY: bool = False,
) -> _VIEW_DECORATOR_T:
    """Declare a short-lived, state-machine-backed CSP exemption on a view.

    The grant is evaluated by CSPMiddleware against the shared exemption state
    machine at request time (with the injectable clock). While the window is
    ACTIVE the CSP header for this response is withheld and the decision is
    recorded with its reason; before valid_from and at/after valid_until the
    normal policy is applied again, so protection recovers automatically.

    The grant can be supplied as a pre-built ExemptionGrant, as a mapping (same
    keys as the EXEMPTIONS settings entries), or via the keyword arguments below.
    paths defaults to an empty tuple, which scopes the grant to the decorated
    view itself; pass absolute segment-aware prefixes (e.g. ["/support/callback/"])
    to also cover sub-paths.

    Use REPORT_ONLY=True to attach the grant to the report-only policy channel.
    The plain csp_exempt() decorator remains supported for unconditional,
    permanent exemptions.
    """
    if grant is not None and not isinstance(grant, (ExemptionGrant, dict)):
        raise RuntimeError(
            "Incompatible csp_exemption decorator usage. This decorator must be "
            "parameterized, e.g. @csp_exemption(id=..., valid_from=..., "
            "valid_until=..., reason=...). See the django-csp exemption documentation."
        )

    channel_target = TARGET_REPORT_ONLY if REPORT_ONLY else TARGET_ENFORCED

    if isinstance(grant, ExemptionGrant):
        prepared_grant = grant
        if REPORT_ONLY or target is not None:
            prepared_grant = replace(prepared_grant, target=target or channel_target)
    elif isinstance(grant, dict):
        prepared_grant = grant_from_dict(grant, source="decorator", target=channel_target)
    else:
        if id is None or valid_from is None or valid_until is None or not reason:
            raise CSPExemptionIssuanceError(
                "csp_exemption() requires id, valid_from, valid_until and a non-empty reason, or a pre-built ExemptionGrant / grant mapping."
            )
        if paths is None:
            path_scope: tuple[str, ...] = ()
        elif isinstance(paths, str):
            path_scope = (paths,)
        else:
            path_scope = tuple(paths)
        prepared_grant = ExemptionGrant(
            id=id,
            valid_from=valid_from,
            valid_until=valid_until,
            reason=reason,
            paths=path_scope,
            ticket=ticket,
            issued_by=issued_by,
            target=target or channel_target,
            source="decorator",
        )

    def decorator(f: _VIEW_T) -> _VIEW_T:
        @wraps(f)
        def _wrapped(*a: Any, **kw: Any) -> HttpResponseBase:
            resp = f(*a, **kw)
            if REPORT_ONLY:
                setattr(resp, "_csp_exemption_ro", prepared_grant)
            else:
                setattr(resp, "_csp_exemption", prepared_grant)
            return resp

        return _wrapped

    return decorator
