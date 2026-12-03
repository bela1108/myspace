from __future__ import annotations

import base64
import http.client as http_client
import os
import warnings
from dataclasses import asdict, dataclass
from functools import partial
from typing import TYPE_CHECKING

from django.conf import settings
from django.utils.deprecation import MiddlewareMixin
from django.utils.functional import SimpleLazyObject, empty

from csp.constants import HEADER, HEADER_REPORT_ONLY
from csp.exceptions import CSPNonceError
from csp.policies import (
    READ_ONLY_TIGHTENING,
    STANDARD_POLICY,
    TIGHTENABLE_DIRECTIVES,
    PolicyBase,
)
from csp.utils import DIRECTIVES_T, build_policy, default_config

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponseBase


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

    #: Optional base policy selected by this middleware entry. When ``None``
    #: (the default), the policy is built from the Django settings exactly as
    #: in django-csp 4.0. Subclasses may assign a :class:`~csp.policies.PolicyBase`
    #: or override :meth:`get_base_policy` to derive a policy per request.
    base_policy: PolicyBase | None = None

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

    def process_response(self, request: HttpRequest, response: HttpResponseBase) -> HttpResponseBase:
        # Check for debug view
        exempted_debug_codes = (
            http_client.INTERNAL_SERVER_ERROR,
            http_client.NOT_FOUND,
        )
        if response.status_code in exempted_debug_codes and settings.DEBUG:
            return response

        self._apply_policy_header(request, response, report_only=False)
        self._apply_policy_header(request, response, report_only=True)

        # Once we've written the header, accessing the `request.csp_nonce` will no longer trigger
        # the nonce to be added to the header. Instead we throw an error here to catch this since
        # this has security implications.
        if getattr(request, "_csp_nonce", None) is None:
            setattr(request, "csp_nonce", CheckableLazyObject(self._csp_nonce_post_response))

        return response

    def _apply_policy_header(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
        *,
        report_only: bool,
    ) -> None:
        """Build and set one CSP header (enforced or report-only).

        All markers are read from the request and the current response object;
        no request-scoped state is stored on the middleware instance, so a
        middleware reused across requests cannot leak temporary markers.
        """
        policy_parts = self.get_policy_parts(request=request, response=response, report_only=report_only)

        # An entry may select a programmatic base policy. When the response does
        # not carry its own config layer, the entry's base feeds the builder
        # instead of the settings fallback inside ``build_policy``.
        if policy_parts.config is None:
            base_config = self.get_base_config(request=request, response=response, report_only=report_only)
            if base_config is not None:
                policy_parts.config = default_config(base_config)

        csp = build_policy(**asdict(policy_parts), report_only=report_only)
        if not csp:
            return

        if report_only:
            header = HEADER_REPORT_ONLY
            exempt_attr = "_csp_exempt_ro"
            policy_setting_name = "CONTENT_SECURITY_POLICY_REPORT_ONLY"
        else:
            header = HEADER
            exempt_attr = "_csp_exempt"
            policy_setting_name = "CONTENT_SECURITY_POLICY"

        # Only set header if not already set and not an excluded prefix and not exempted.
        is_not_exempt = getattr(response, exempt_attr, False) is False
        no_header = header not in response
        policy = getattr(settings, policy_setting_name, None) or {}
        prefixes = policy.get("EXCLUDE_URL_PREFIXES", None) or ()
        is_not_excluded = not request.path_info.startswith(tuple(prefixes))
        if no_header and is_not_exempt and is_not_excluded:
            response[header] = csp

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

    def get_base_policy(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
        report_only: bool = False,
    ) -> PolicyBase | None:
        """Return the base policy selected by this entry, or ``None`` for settings."""
        return self.base_policy

    def get_base_config(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
        report_only: bool = False,
    ) -> DIRECTIVES_T | None:
        """Return the base directive mapping contributed by this entry."""
        policy = self.get_base_policy(request=request, response=response, report_only=report_only)
        if policy is None:
            return None
        return policy.resolved_directives()


class CSPReadOnlyMiddleware(CSPMiddleware):
    """CSP entry for the public, read-only surface.

    The read-only entry inherits the normal entry's configured base policy
    (the ``CONTENT_SECURITY_POLICY`` directives, or the report-only settings
    for the report-only pass) and applies
    :data:`csp.policies.READ_ONLY_TIGHTENING`, a bounded append-only tightening.
    Sources already allowed by the inherited base are retained; the pass only
    adds same-origin document/navigation guards and blocks plugins.

    Assign a :class:`~csp.policies.PolicyBase` (for example
    :data:`csp.policies.READ_ONLY_POLICY`) to ``base_policy`` to select a fixed
    policy instead of deriving the tightened base from the Django settings.
    """

    #: Bounded restrictions layered on top of the inherited settings base.
    tightening: DIRECTIVES_T = dict(READ_ONLY_TIGHTENING)

    #: Directives the tightening pass is allowed to modify.
    tightening_allowed: frozenset[str] = TIGHTENABLE_DIRECTIVES

    def get_base_policy(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
        report_only: bool = False,
    ) -> PolicyBase | None:
        if self.base_policy is not None:
            return self.base_policy

        if report_only:
            setting_name = "CONTENT_SECURITY_POLICY_REPORT_ONLY"
            policy_setting = getattr(settings, setting_name, None)
            # The report-only pass stays settings-driven: do not synthesize a
            # report-only policy when no report-only configuration exists.
            if not policy_setting:
                return None
        else:
            setting_name = "CONTENT_SECURITY_POLICY"
            policy_setting = getattr(settings, setting_name, None)

        configured_directives: DIRECTIVES_T = {}
        if isinstance(policy_setting, dict):
            raw_directives = policy_setting.get("DIRECTIVES")
            if isinstance(raw_directives, dict):
                configured_directives = raw_directives

        inherited = STANDARD_POLICY.inherit(f"{setting_name}:inherited", directives=configured_directives)
        return inherited.tighten(
            self.tightening,
            allowed=self.tightening_allowed,
            name="public-read-only",
        )


#: Alias using the common Django "readonly" naming.
CSPReadonlyMiddleware = CSPReadOnlyMiddleware
