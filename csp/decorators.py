from __future__ import annotations

from functools import wraps
from typing import TYPE_CHECKING, Any, Callable

from csp.leases import Lease
from csp.middleware import CSP_LEASES_ATTR

if TYPE_CHECKING:
    from django.http import HttpResponseBase

    # A generic Django view function
    _VIEW_T = Callable[..., HttpResponseBase]
    _VIEW_DECORATOR_T = Callable[[_VIEW_T], _VIEW_T]


def csp_lease(*leases: Lease) -> _VIEW_DECORATOR_T:
    """Attach one or more temporary lease approvals to a view's responses.

    The middleware adjudicates the leases against the request's tenant, the
    affected resource directive and the current clock. Leases that are
    expired, not yet valid or granted to another tenant are recorded on the
    response's policy audit but do not modify the enforced policy.

    Decorators can be stacked; leases from every decorator are combined.

    .. code-block:: python

        from datetime import datetime, timezone
        from csp.decorators import csp_lease
        from csp.leases import Lease


        @csp_lease(
            Lease(
                lease_id="TA-2026-0007",
                tenant="tenant-42",
                directive="style-src",
                sources=("cdn.example.com",),
                valid_from=datetime(2026, 12, 1, tzinfo=timezone.utc),
                valid_until=datetime(2026, 12, 8, tzinfo=timezone.utc),
            )
        )
        def report_view(request): ...
    """
    if not leases:
        raise ValueError("csp_lease requires at least one Lease.")
    for lease in leases:
        if not isinstance(lease, Lease):
            raise TypeError("csp_lease only accepts csp.leases.Lease instances.")

    def decorator(f: _VIEW_T) -> _VIEW_T:
        @wraps(f)
        def _wrapped(*a: Any, **kw: Any) -> HttpResponseBase:
            resp = f(*a, **kw)
            existing = tuple(getattr(resp, CSP_LEASES_ATTR, ()))
            setattr(resp, CSP_LEASES_ATTR, existing + tuple(leases))
            return resp

        return _wrapped

    return decorator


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
