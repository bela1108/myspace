from __future__ import annotations

import base64
import http.client as http_client
import os
import warnings
from dataclasses import asdict, dataclass
from functools import partial
from typing import TYPE_CHECKING, Any

from django.conf import settings
from django.utils.deprecation import MiddlewareMixin
from django.utils.functional import SimpleLazyObject, empty

from csp.constants import HEADER, HEADER_REPORT_ONLY, NONCE
from csp.errors import (
    DEFAULT_ERROR_DIRECTIVES,
    ERROR_PAGE_SCRIPT,
    ErrorResponseSource,
    add_error_page_script,
    get_response_nonce,
)
from csp.exceptions import CSPNonceError
from csp.utils import DIRECTIVES_T, build_policy

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponseBase


@dataclass
class PolicyParts:
    # A dataclass is used rather than a namedtuple so that the attributes are mutable
    config: DIRECTIVES_T | None = None
    update: DIRECTIVES_T | None = None
    replace: DIRECTIVES_T | None = None
    nonce: str | None = None


_MISSING = object()

_ERROR_SOURCE_ATTRS = (
    "_csp_error_source",
    "_csp_error_response_source",
    "_csp_error_page_source",
    "_csp_error_page_type",
    "_csp_error_kind",
    "_csp_error_origin",
    "_csp_error_handler",
    "_csp_error_type",
    "csp_error_source",
    "error_source",
)

_ERROR_EXCEPTION_ATTRS = (
    "_csp_error_policy",
    "_csp_error_directives",
    "_csp_error_config",
)

ErrorSource = ErrorResponseSource
ErrorPageSource = ErrorResponseSource
ERROR_SCRIPT = ERROR_PAGE_SCRIPT
BUILTIN_ERROR_SCRIPT = ERROR_PAGE_SCRIPT


class CheckableLazyObject(SimpleLazyObject):
    """A SimpleLazyObject where bool(obj) returns True if no longer lazy"""

    def __bool__(self) -> bool:
        """
        If the wrapped function has been evaluated, return True.
        If the wrapped function has not been evalated, return False.
        """
        return getattr(self, "_wrapped") is not empty


class CSPMiddleware(MiddlewareMixin):
    """
    Implements the Content-Security-Policy response header, which
    conforming user-agents can use to restrict the permitted sources
    of various content.

    See http://www.w3.org/TR/CSP/

    Can be customised by subclassing and extending the get_policy_parts method.
    """

    def _make_nonce(self, request: HttpRequest) -> str:
        # Ensure that any subsequent calls to request.csp_nonce return the same value
        stored_nonce = getattr(request, "_csp_nonce", None)
        if isinstance(stored_nonce, str):
            return stored_nonce
        nonce = base64.b64encode(os.urandom(16)).decode("ascii")
        setattr(request, "_csp_nonce", nonce)
        return nonce

    @staticmethod
    def _csp_nonce_post_response() -> None:
        raise CSPNonceError(
            "The 'csp_nonce' attribute is not available after the CSP header has been written. Consider adjusting your MIDDLEWARE order."
        )

    @staticmethod
    def _is_error_response(response: HttpResponseBase) -> bool:
        return 400 <= response.status_code < 600

    @staticmethod
    def _normal_policy_attrs(response: HttpResponseBase, report_only: bool) -> tuple[Any, Any, Any]:
        if report_only:
            return (
                getattr(response, "_csp_config_ro", None),
                getattr(response, "_csp_update_ro", None),
                getattr(response, "_csp_replace_ro", None),
            )
        return (
            getattr(response, "_csp_config", None),
            getattr(response, "_csp_update", None),
            getattr(response, "_csp_replace", None),
        )

    @staticmethod
    def _extract_directives(value: Any) -> DIRECTIVES_T | None:
        """Accept either a policy dict or a ``{"DIRECTIVES": ...}`` wrapper."""

        if not isinstance(value, dict):
            return None
        if "DIRECTIVES" in value:
            directives = value.get("DIRECTIVES")
            return directives if isinstance(directives, dict) else {}
        return value

    def get_error_source(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
    ) -> ErrorResponseSource | str:
        """Return the declared source of an error response.

        Applications can mark a response (or the request) with
        ``_csp_error_source``.  Missing markers are treated as an unapproved
        exception, which is the strict fallback path.
        """

        for obj in (response, request):
            for attr in _ERROR_SOURCE_ATTRS:
                value = getattr(obj, attr, None)
                if value is None:
                    continue
                if isinstance(value, ErrorResponseSource):
                    return value
                if callable(value):
                    module = getattr(value, "__module__", "")
                    qualname = getattr(value, "__qualname__", str(value))
                    value = f"{module}.{qualname}" if module else qualname
                text = str(getattr(value, "value", value)).strip()
                if not text:
                    continue
                for source in ErrorResponseSource:
                    if text.lower() == source.value:
                        return source
                return text

            if obj is response and (getattr(response, "template_name", None) or getattr(response, "context_data", None)):
                return ErrorResponseSource.TEMPLATE

        return ErrorResponseSource.FALLBACK

    def get_error_response_source(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
    ) -> ErrorResponseSource | str:
        """Compatibility wrapper for callers that use the longer method name."""

        return self.get_error_source(request, response)

    @staticmethod
    def _normalize_error_source(source: ErrorResponseSource | str) -> ErrorResponseSource | str:
        if isinstance(source, ErrorResponseSource):
            return source
        text = str(source).strip()
        for candidate in ErrorResponseSource:
            if text.lower() == candidate.value:
                return candidate
        return source

    def _policy_settings(self, report_only: bool) -> dict[str, Any]:
        setting = "CONTENT_SECURITY_POLICY_REPORT_ONLY" if report_only else "CONTENT_SECURITY_POLICY"
        return getattr(settings, setting, None) or {}

    @staticmethod
    def _get_key(mapping: dict[str, Any], *keys: str) -> Any:
        for key in keys:
            if key in mapping:
                return mapping[key]
        lowered = {str(key).lower(): value for key, value in mapping.items()}
        for key in keys:
            if key.lower() in lowered:
                return lowered[key.lower()]
        return None

    def _error_policy_config(self, report_only: bool) -> tuple[DIRECTIVES_T | None, Any]:
        """Return ``(fallback_directives, configured_exceptions)``."""

        policy = self._policy_settings(report_only)
        if report_only:
            error_config = self._get_key(
                policy,
                "ERROR_DIRECTIVES_REPORT_ONLY",
                "ERROR_DIRECTIVES",
                "ERROR_PAGE_DIRECTIVES",
                "ERROR_RESPONSE_DIRECTIVES",
            )
            exceptions = self._get_key(
                policy,
                "ERROR_PAGE_EXCEPTIONS_REPORT_ONLY",
                "ERROR_PAGE_EXCEPTIONS",
                "ERROR_EXCEPTIONS",
                "ERROR_RESPONSE_EXCEPTIONS",
                "ERROR_RESPONSE_SOURCES",
                "ERROR_POLICY_EXCEPTIONS",
                "ERROR_POLICY_SOURCES",
            )
            error_pages = self._get_key(policy, "ERROR_PAGES_REPORT_ONLY", "ERROR_PAGES", "ERROR_PAGE_CONFIG")
        else:
            error_config = self._get_key(
                policy,
                "ERROR_DIRECTIVES",
                "ERROR_PAGE_DIRECTIVES",
                "ERROR_POLICY",
                "ERROR_PAGE_POLICY",
                "ERROR_RESPONSE_DIRECTIVES",
                "ERROR_RESPONSE_POLICY",
            )
            exceptions = self._get_key(
                policy,
                "ERROR_PAGE_EXCEPTIONS",
                "ERROR_EXCEPTIONS",
                "ERROR_RESPONSE_EXCEPTIONS",
                "ERROR_RESPONSE_SOURCES",
                "ERROR_POLICY_EXCEPTIONS",
                "ERROR_POLICY_SOURCES",
            )
            error_pages = self._get_key(policy, "ERROR_PAGES", "ERROR_PAGE_CONFIG")

        if isinstance(error_pages, dict):
            special_keys = {"directives", "default", "exceptions", "policies"}
            if error_config is None:
                error_config = self._get_key(error_pages, "DIRECTIVES", "DEFAULT")
            if exceptions is None:
                exceptions = self._get_key(error_pages, "EXCEPTIONS", "POLICIES")
            if error_config is None and exceptions is None:
                # ``ERROR_PAGES`` may also be a direct source -> policy map.
                exceptions = error_pages
            elif exceptions is None:
                # Or it may combine a fallback with direct source entries.
                direct_exceptions = {key: value for key, value in error_pages.items() if str(key).lower() not in special_keys}
                if direct_exceptions:
                    exceptions = direct_exceptions
        elif isinstance(error_pages, (list, tuple, set, frozenset)) and exceptions is None:
            exceptions = error_pages

        if error_config is None:
            names = (
                "CONTENT_SECURITY_POLICY_ERROR_REPORT_ONLY" if report_only else "CONTENT_SECURITY_POLICY_ERROR",
                "CONTENT_SECURITY_POLICY_ERROR_DIRECTIVES",
                "CONTENT_SECURITY_POLICY_ERROR_RESPONSE",
                "CONTENT_SECURITY_POLICY_ERROR_RESPONSE_DIRECTIVES",
                "CSP_ERROR_POLICY",
                "CSP_ERROR_DIRECTIVES",
                "CSP_ERROR_PAGE_POLICY",
                "CSP_ERROR_RESPONSE_POLICY",
                "CSP_ERROR_RESPONSE_DIRECTIVES",
            )
            for name in names:
                value = getattr(settings, name, None)
                if value is not None:
                    error_config = value
                    break

        if not report_only:
            standalone_pages = getattr(settings, "CONTENT_SECURITY_POLICY_ERROR_PAGES", None)
            if not isinstance(standalone_pages, dict):
                standalone_pages = getattr(settings, "CSP_ERROR_PAGES", None)
            if isinstance(standalone_pages, dict):
                if error_config is None:
                    error_config = self._get_key(standalone_pages, "DIRECTIVES", "DEFAULT")
                if exceptions is None:
                    exceptions = self._get_key(standalone_pages, "EXCEPTIONS", "POLICIES")
                if error_config is None and exceptions is None:
                    exceptions = standalone_pages
                elif exceptions is None:
                    exceptions = {
                        key: value
                        for key, value in standalone_pages.items()
                        if str(key).lower() not in {"directives", "default", "exceptions", "policies"}
                    } or None

        if exceptions is None:
            exceptions = getattr(settings, "CONTENT_SECURITY_POLICY_ERROR_PAGE_EXCEPTIONS", None)
        if exceptions is None:
            exceptions = getattr(settings, "CONTENT_SECURITY_POLICY_ERROR_RESPONSE_EXCEPTIONS", None)
        if exceptions is None:
            exceptions = getattr(settings, "CSP_ERROR_PAGE_EXCEPTIONS", None)
        if exceptions is None:
            exceptions = getattr(settings, "CSP_ERROR_RESPONSE_EXCEPTIONS", None)

        return self._extract_directives(error_config), exceptions

    def _configured_error_policy(
        self,
        source: ErrorResponseSource | str,
        exceptions: Any,
    ) -> tuple[bool, DIRECTIVES_T | None]:
        """Resolve an explicitly approved error-page exception.

        Returns ``(approved, directives)``.  When ``directives`` is ``None`` the
        source is approved to use the normal page policy.  A source is only
        approved when it is explicitly present in the configuration.
        """

        if not exceptions:
            return False, None

        source_value = source.value if isinstance(source, ErrorResponseSource) else str(source)
        source_values = {
            source_value,
            source_value.lower(),
            source_value.rsplit(".", 1)[-1],
            source_value.rsplit(".", 1)[-1].lower(),
        }

        if isinstance(exceptions, (list, tuple, set, frozenset)):
            for value in exceptions:
                if str(getattr(value, "value", value)).lower() in source_values:
                    return True, None
            return False, None

        if not isinstance(exceptions, dict):
            return False, None

        value: Any = _MISSING
        for key in source_values:
            if key in exceptions:
                value = exceptions[key]
                break

        if value is _MISSING:
            return False, None
        if value is True or value is None:
            return True, None
        if value is False:
            return False, None
        if isinstance(value, str) and value.lower() in {"normal", "default", "allow", "approved"}:
            return True, None

        directives = self._extract_directives(value)
        if directives is None:
            return False, None
        return True, directives

    def _explicit_error_directives(self, response: HttpResponseBase) -> DIRECTIVES_T | None:
        for attr in _ERROR_EXCEPTION_ATTRS:
            value = getattr(response, attr, None)
            directives = self._extract_directives(value)
            if directives is not None:
                return directives
        return None

    def _ensure_error_nonce(self, request: HttpRequest, response: HttpResponseBase) -> str:
        """Make the policy nonce and the nonce used by the page the same value."""

        page_nonce = get_response_nonce(response)
        if page_nonce is not None:
            setattr(request, "_csp_nonce", page_nonce)
            return page_nonce
        return self._make_nonce(request)

    @staticmethod
    def _fallback_directives(fallback: DIRECTIVES_T | None) -> DIRECTIVES_T:
        directives = dict(fallback) if fallback is not None else dict(DEFAULT_ERROR_DIRECTIVES)
        for directive in ("script-src", "script-src-elem"):
            if directive == "script-src-elem" and directive not in directives:
                continue
            values = directives.get(directive)
            if isinstance(values, set):
                script_values = sorted(values)
            elif isinstance(values, (list, tuple)):
                script_values = list(values)
            elif values is None:
                script_values = []
            else:
                script_values = [values]
            if NONCE not in script_values:
                script_values.append(NONCE)
            directives[directive] = script_values
        return directives

    def _inject_error_page_script(self, request: HttpRequest, response: HttpResponseBase) -> None:
        if getattr(response, "_csp_error_script_added", False):
            return
        nonce = getattr(request, "_csp_nonce", None)
        if isinstance(nonce, str) and add_error_page_script(response, nonce):
            setattr(response, "_csp_error_script_added", True)

    def process_request(self, request: HttpRequest) -> None:
        nonce = partial(self._make_nonce, request)
        setattr(request, "csp_nonce", CheckableLazyObject(nonce))

    def process_exception(self, request: HttpRequest, exception: Exception) -> None:
        # Record the exception exit without swallowing the exception.  Django
        # keeps ownership of exception propagation and the eventual response
        # status; this only lets the response policy resolver know that the
        # page came from an exception rather than an approved error handler.
        setattr(request, "_csp_error_source", ErrorResponseSource.EXCEPTION)
        return None

    def process_response(self, request: HttpRequest, response: HttpResponseBase) -> HttpResponseBase:
        # Check for debug view
        exempted_debug_codes = (
            http_client.INTERNAL_SERVER_ERROR,
            http_client.NOT_FOUND,
        )
        if response.status_code in exempted_debug_codes and settings.DEBUG:
            return response

        is_error = self._is_error_response(response)
        if is_error:
            # If an error page was rendered with a concrete nonce (for example
            # by a template or a middleware-owned response), the header nonce
            # must be that exact value rather than a newly generated one.
            page_nonce = get_response_nonce(response)
            if page_nonce is not None:
                setattr(request, "_csp_nonce", page_nonce)

        policy_parts = self.get_policy_parts(request=request, response=response)
        csp = build_policy(**asdict(policy_parts))
        if csp:
            # Only set header if not already set and not an excluded prefix and not exempted.
            is_not_exempt = getattr(response, "_csp_exempt", False) is False
            no_header = HEADER not in response
            policy = getattr(settings, "CONTENT_SECURITY_POLICY", None) or {}
            prefixes = policy.get("EXCLUDE_URL_PREFIXES", None) or ()
            is_not_excluded = not request.path_info.startswith(tuple(prefixes))
            if no_header and is_not_exempt and is_not_excluded:
                if is_error and getattr(response, "_csp_error_fallback_used", False):
                    self._inject_error_page_script(request, response)
                response[HEADER] = csp

        policy_parts_ro = self.get_policy_parts(request=request, response=response, report_only=True)
        csp_ro = build_policy(**asdict(policy_parts_ro), report_only=True)
        if csp_ro:
            # Only set header if not already set and not an excluded prefix and not exempted.
            is_not_exempt = getattr(response, "_csp_exempt_ro", False) is False
            no_header = HEADER_REPORT_ONLY not in response
            policy = getattr(settings, "CONTENT_SECURITY_POLICY_REPORT_ONLY", None) or {}
            prefixes = policy.get("EXCLUDE_URL_PREFIXES", None) or ()
            is_not_excluded = not request.path_info.startswith(tuple(prefixes))
            if no_header and is_not_exempt and is_not_excluded:
                if is_error and getattr(response, "_csp_error_fallback_used", False):
                    self._inject_error_page_script(request, response)
                response[HEADER_REPORT_ONLY] = csp_ro

        # Once we've written the header, accessing the `request.csp_nonce` will no longer trigger
        # the nonce to be added to the header. Instead we throw an error here to catch this since
        # this has security implications.
        if getattr(request, "_csp_nonce", None) is None:
            setattr(request, "csp_nonce", CheckableLazyObject(self._csp_nonce_post_response))
        elif not hasattr(request, "csp_nonce"):
            nonce = partial(self._make_nonce, request)
            setattr(request, "csp_nonce", CheckableLazyObject(nonce))
        else:
            csp_nonce = getattr(request, "csp_nonce", None)
            if isinstance(csp_nonce, CheckableLazyObject) and not bool(csp_nonce):
                # The error fallback generated a nonce for the page, so the
                # public flag should reflect that it is now available.
                str(csp_nonce)

        return response

    def build_policy(self, request: HttpRequest, response: HttpResponseBase) -> str:
        warnings.warn("deprecated in favor of get_policy_parts", DeprecationWarning)
        policy_parts = self.get_policy_parts(request=request, response=response, report_only=False)
        return build_policy(**asdict(policy_parts))

    def build_policy_ro(self, request: HttpRequest, response: HttpResponseBase) -> str:
        warnings.warn("deprecated in favor of get_policy_parts", DeprecationWarning)
        policy_parts_ro = self.get_policy_parts(request=request, response=response, report_only=True)
        return build_policy(**asdict(policy_parts_ro), report_only=True)

    def get_error_policy_parts(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
        source: ErrorResponseSource | str | None = None,
        report_only: bool = False,
    ) -> PolicyParts:
        """Resolve the policy for an error response by its source.

        Precedence is: an explicit normal-page override, an explicitly
        configured error-page exception, then the strict error fallback.
        """

        page_nonce = get_response_nonce(response)
        if page_nonce is not None:
            setattr(request, "_csp_nonce", page_nonce)

        config, update, replace = self._normal_policy_attrs(response, report_only)
        if config is not None or update is not None or replace is not None:
            return PolicyParts(config, update, replace, getattr(request, "_csp_nonce", None))

        explicit = self._explicit_error_directives(response)
        if explicit is not None:
            return PolicyParts(explicit, None, None, getattr(request, "_csp_nonce", None))

        if source is None:
            source = self.get_error_response_source(request, response)
        source = self._normalize_error_source(source)

        fallback, exceptions = self._error_policy_config(report_only)
        approved, directives = self._configured_error_policy(source, exceptions)
        if approved:
            # Approved exceptions either carry their own policy or opt back in
            # to the ordinary page policy and its per-response overrides.
            if directives is None:
                return PolicyParts(None, None, None, getattr(request, "_csp_nonce", None))
            return PolicyParts(directives, None, None, getattr(request, "_csp_nonce", None))

        if source == ErrorResponseSource.NORMAL:
            return PolicyParts(None, None, None, getattr(request, "_csp_nonce", None))

        if fallback is None and not self._policy_settings(report_only) and not exceptions:
            # CSP is switched off for this kind of policy; do not invent one.
            return PolicyParts(None, None, None, getattr(request, "_csp_nonce", None))

        nonce = self._ensure_error_nonce(request, response)
        setattr(response, "_csp_error_fallback_used", True)
        return PolicyParts(self._fallback_directives(fallback), None, None, nonce)

    get_error_policy = get_error_policy_parts
    resolve_error_policy_parts = get_error_policy_parts

    def get_policy_parts(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
        report_only: bool = False,
    ) -> PolicyParts:
        config, update, replace = self._normal_policy_attrs(response, report_only)

        if self._is_error_response(response) and config is None and update is None and replace is None:
            return self.get_error_policy_parts(request, response, report_only=report_only)

        nonce = getattr(request, "_csp_nonce", None)

        return PolicyParts(config, update, replace, nonce)
