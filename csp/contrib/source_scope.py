from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from functools import wraps
from typing import TYPE_CHECKING, Any, Callable

from django.conf import settings

from csp.constants import NONCE, SELF
from csp.middleware import CSPMiddleware, PolicyParts
from csp.utils import DIRECTIVES_T, default_config

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponseBase

SourceValue = Any
SourceValues = Iterable[SourceValue]


@dataclass(frozen=True)
class SourceScope:
    directives: dict[str, tuple[SourceValue, ...]]
    preview: bool
    approved_sources: frozenset[str]


def csp_source_scope(
    *,
    directives: dict[str, SourceValues | SourceValue],
    approved_sources: Iterable[str],
    preview: bool = False,
) -> Callable[[Callable[..., HttpResponseBase]], Callable[..., HttpResponseBase]]:
    scope_directives = {
        directive: tuple(values) if isinstance(values, (list, tuple, set, frozenset)) else (values,) for directive, values in directives.items()
    }
    source_scope = SourceScope(
        directives=scope_directives,
        preview=preview,
        approved_sources=frozenset(approved_sources),
    )

    def decorator(view: Callable[..., HttpResponseBase]) -> Callable[..., HttpResponseBase]:
        @wraps(view)
        def wrapped(request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseBase:
            setattr(request, "_csp_source_scope", source_scope)
            response = view(request, *args, **kwargs)
            setattr(response, "_csp_source_scope", source_scope)
            return response

        return wrapped

    return decorator


class SourceScopeCSPMiddleware(CSPMiddleware):
    def get_policy_parts(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
        report_only: bool = False,
    ) -> PolicyParts:
        policy_parts = super().get_policy_parts(request, response, report_only)
        source_scope = self.get_source_scope(request, response)
        if source_scope is None:
            return policy_parts

        if policy_parts.config is None:
            policy_parts.config = self.get_settings_config(report_only=report_only)
        self.add_scoped_sources(policy_parts, source_scope)
        policy_parts.config = self.filter_directives(
            policy_parts.config,
            source_scope=source_scope,
        )
        policy_parts.update = self.filter_directives(
            policy_parts.update,
            source_scope=source_scope,
        )
        policy_parts.replace = self.filter_directives(
            policy_parts.replace,
            source_scope=source_scope,
        )
        return policy_parts

    @staticmethod
    def get_settings_config(report_only: bool) -> DIRECTIVES_T | None:
        if report_only:
            policy = getattr(settings, "CONTENT_SECURITY_POLICY_REPORT_ONLY", None)
        else:
            policy = getattr(settings, "CONTENT_SECURITY_POLICY", None)
        return default_config(policy.get("DIRECTIVES", {})) if policy else None

    @staticmethod
    def get_source_scope(request: HttpRequest, response: HttpResponseBase) -> SourceScope | None:
        source_scope = getattr(response, "_csp_source_scope", None) or getattr(request, "_csp_source_scope", None)
        return source_scope if isinstance(source_scope, SourceScope) else None

    @staticmethod
    def add_scoped_sources(policy_parts: PolicyParts, source_scope: SourceScope) -> None:
        policy_update = dict(policy_parts.update or {})
        for directive, sources in source_scope.directives.items():
            existing_sources = policy_update.get(directive, ())
            if not isinstance(existing_sources, (list, tuple, set, frozenset)):
                existing_sources = (existing_sources,)
            policy_update[directive] = tuple(existing_sources) + sources
        policy_parts.update = policy_update

    @staticmethod
    def filter_directives(directives: dict[str, Any] | None, source_scope: SourceScope) -> dict[str, Any] | None:
        if directives is None:
            return None

        filtered_directives = {}
        for directive, value in directives.items():
            if directive not in source_scope.directives:
                filtered_directives[directive] = value
                continue
            filtered_value = SourceScopeCSPMiddleware.filter_directive_value(value, source_scope)
            if filtered_value is not None:
                filtered_directives[directive] = filtered_value
        return filtered_directives

    @staticmethod
    def filter_directive_value(value: Any, source_scope: SourceScope) -> Any:
        if value is None or isinstance(value, bool):
            return value
        if not isinstance(value, (list, tuple, set, frozenset)):
            value = (value,)
        filtered_value = [source for source in value if SourceScopeCSPMiddleware.is_allowed_source(source, source_scope)]
        return filtered_value or None

    @staticmethod
    def is_allowed_source(source: Any, source_scope: SourceScope) -> bool:
        if source_scope.preview:
            return True
        if source in (SELF, NONCE) or not isinstance(source, str):
            return True
        return source in source_scope.approved_sources
