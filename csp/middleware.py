from __future__ import annotations

import base64
import http.client as http_client
import logging
import os
import warnings
from dataclasses import asdict, dataclass
from functools import partial
from typing import TYPE_CHECKING, Any

from django.conf import settings
from django.utils.deprecation import MiddlewareMixin
from django.utils.functional import SimpleLazyObject, empty

from csp.constants import HEADER, HEADER_REPORT_ONLY
from csp.exceptions import CSPNonceError
from csp.fragments import (
    MODE_RAISE,
    REGISTRY_ATTR,
    REPORT_ATTR,
    FragmentCheckReport,
    FragmentPermissionDenied,
    FragmentRegistry,
    FragmentRequirement,
    get_fragment_registry,
    load_fragment_policy,
)
from csp.utils import DIRECTIVES_T, build_policy

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponseBase

logger = logging.getLogger(__name__)


@dataclass
class PolicyParts:
    # A dataclass is used rather than a namedtuple so that the attributes are mutable
    config: DIRECTIVES_T | None = None
    update: DIRECTIVES_T | None = None
    replace: DIRECTIVES_T | None = None
    nonce: str | None = None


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

    def process_request(self, request: HttpRequest) -> None:
        nonce = partial(self._make_nonce, request)
        setattr(request, "csp_nonce", CheckableLazyObject(nonce))
        # Explicit fragment requirement ledger for this request. Fragment tags and
        # helpers register the sources each assembled fragment needs; the ledger is
        # checked before the CSP header is published in ``process_response``.
        if getattr(request, REGISTRY_ATTR, None) is None:
            setattr(request, REGISTRY_ATTR, FragmentRegistry(request))

    def process_exception(self, request: HttpRequest, exception: Exception) -> HttpResponseBase | None:
        # Fragment permission denials are raised before the header is written in
        # strict mode. Log the attribution and let Django's normal exception
        # handling produce a predictable response; applications can also subclass
        # or add middleware to map ``FragmentPermissionDenied`` to their own page.
        if isinstance(exception, FragmentPermissionDenied):
            logger.error("CSP fragment permission denied: %s", exception.report.diagnostics())
            setattr(request, REPORT_ATTR, exception.report)
        return None

    def _register_response_requirements(self, request: HttpRequest, response: HttpResponseBase) -> FragmentRegistry | None:
        registry = get_fragment_registry(request)
        if registry is None:
            return None
        # Responses (notably streaming responses assembled outside template
        # rendering) may carry requirements collected before the header is sent.
        extra_requirements = getattr(response, "_csp_fragment_requirements", None)
        if extra_requirements:
            for item in extra_requirements:
                if isinstance(item, FragmentRequirement):
                    registry.add(item)
                elif isinstance(item, dict):
                    registry.register(**item)
                else:
                    registry.register(*item)
        return registry

    def _check_fragment_requirements(self, request: HttpRequest, response: HttpResponseBase) -> tuple[FragmentCheckReport, dict[str, list[str]]]:
        """Run the pre-header fragment permission check.

        Returns the diagnostic report and the approved sources merged through the
        normal policy update path. Disputed sources never reach the header: they
        are dropped in ``drop`` mode (the default) and raise a distinguishable
        ``FragmentPermissionDenied`` in ``raise`` mode.
        """
        registry = self._register_response_requirements(request, response)
        if registry is None:
            report = FragmentCheckReport()
            setattr(request, REPORT_ATTR, report)
            setattr(response, REPORT_ATTR, report)
            return report, {}

        config = load_fragment_policy()
        if not config.enabled:
            report = FragmentCheckReport(mode=config.on_violation)
            setattr(request, REPORT_ATTR, report)
            setattr(response, REPORT_ATTR, report)
            return report, {}

        try:
            report = registry.check(config=config)
        except FragmentPermissionDenied:
            raise
        except Exception:  # noqa: BLE001 - the header must still be published predictably
            logger.exception("CSP fragment registry check failed; publishing the base policy without fragment sources")
            report = FragmentCheckReport(mode=config.on_violation, error="fragment check raised an exception")

        setattr(request, REPORT_ATTR, report)
        setattr(response, REPORT_ATTR, report)

        if report.has_disputes and config.on_violation == MODE_RAISE:
            report.raise_if_disputed()

        return report, report.approved_update()

    @staticmethod
    def _merge_policy_update(existing: DIRECTIVES_T | None, fragment_update: dict[str, list[str]]) -> DIRECTIVES_T:
        merged: dict[str, Any] = dict(existing or {})
        for directive, sources in fragment_update.items():
            current = merged.get(directive)
            if current is None:
                merged[directive] = list(sources)
            elif isinstance(current, (list, tuple, set)):
                merged[directive] = [*current, *sources]
            else:
                merged[directive] = [current, *sources]
        return merged

    def process_response(self, request: HttpRequest, response: HttpResponseBase) -> HttpResponseBase:
        # Check for debug view
        exempted_debug_codes = (
            http_client.INTERNAL_SERVER_ERROR,
            http_client.NOT_FOUND,
        )
        if response.status_code in exempted_debug_codes and settings.DEBUG:
            return response

        # Explicit fragment requirements are permission-checked before any header
        # is built or published. Declarations arriving through the existing policy
        # channels (settings, ``_csp_update``/``_csp_config``, including those
        # contributed by cached fragments) continue to be judged by
        # ``build_policy`` exactly as before.
        _fragment_report, fragment_update = self._check_fragment_requirements(request, response)

        policy_parts = self.get_policy_parts(request=request, response=response)
        if fragment_update:
            policy_parts.update = self._merge_policy_update(policy_parts.update, fragment_update)
        csp = build_policy(**asdict(policy_parts))
        if csp:
            # Only set header if not already set and not an excluded prefix and not exempted.
            is_not_exempt = getattr(response, "_csp_exempt", False) is False
            no_header = HEADER not in response
            policy = getattr(settings, "CONTENT_SECURITY_POLICY", None) or {}
            prefixes = policy.get("EXCLUDE_URL_PREFIXES", None) or ()
            is_not_excluded = not request.path_info.startswith(tuple(prefixes))
            if no_header and is_not_exempt and is_not_excluded:
                response[HEADER] = csp

        policy_parts_ro = self.get_policy_parts(request=request, response=response, report_only=True)
        if fragment_update:
            policy_parts_ro.update = self._merge_policy_update(policy_parts_ro.update, fragment_update)
        csp_ro = build_policy(**asdict(policy_parts_ro), report_only=True)
        if csp_ro:
            # Only set header if not already set and not an excluded prefix and not exempted.
            is_not_exempt = getattr(response, "_csp_exempt_ro", False) is False
            no_header = HEADER_REPORT_ONLY not in response
            policy = getattr(settings, "CONTENT_SECURITY_POLICY_REPORT_ONLY", None) or {}
            prefixes = policy.get("EXCLUDE_URL_PREFIXES", None) or ()
            is_not_excluded = not request.path_info.startswith(tuple(prefixes))
            if no_header and is_not_exempt and is_not_excluded:
                response[HEADER_REPORT_ONLY] = csp_ro

        # Once we've written the header, accessing the `request.csp_nonce` will no longer trigger
        # the nonce to be added to the header. Instead we throw an error here to catch this since
        # this has security implications.
        if getattr(request, "_csp_nonce", None) is None:
            setattr(request, "csp_nonce", CheckableLazyObject(self._csp_nonce_post_response))

        return response

    def build_policy(self, request: HttpRequest, response: HttpResponseBase) -> str:
        warnings.warn("deprecated in favor of get_policy_parts", DeprecationWarning)
        policy_parts = self.get_policy_parts(request=request, response=response, report_only=False)
        return build_policy(**asdict(policy_parts))

    def build_policy_ro(self, request: HttpRequest, response: HttpResponseBase) -> str:
        warnings.warn("deprecated in favor of get_policy_parts", DeprecationWarning)
        policy_parts_ro = self.get_policy_parts(request=request, response=response, report_only=True)
        return build_policy(**asdict(policy_parts_ro), report_only=True)

    def get_policy_parts(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
        report_only: bool = False,
    ) -> PolicyParts:
        if report_only:
            config = getattr(response, "_csp_config_ro", None)
            update = getattr(response, "_csp_update_ro", None)
            replace = getattr(response, "_csp_replace_ro", None)
        else:
            config = getattr(response, "_csp_config", None)
            update = getattr(response, "_csp_update", None)
            replace = getattr(response, "_csp_replace", None)

        nonce = getattr(request, "_csp_nonce", None)

        return PolicyParts(config, update, replace, nonce)
