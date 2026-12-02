from __future__ import annotations

import base64
import http.client as http_client
import os
import warnings
from dataclasses import asdict, dataclass
from functools import partial
from typing import TYPE_CHECKING, cast

from django.conf import settings
from django.utils.deprecation import MiddlewareMixin
from django.utils.functional import SimpleLazyObject, empty

from csp.constants import HEADER, HEADER_REPORT_ONLY
from csp.exceptions import CSPNonceError
from csp.leases import (
    GLOBAL_ONLY,
    TENANT_UNMARKED,
    Lease,
    LeaseEvaluation,
    PolicyAudit,
    PolicyChannelAudit,
    as_utc,
    evaluate_leases,
    utc_now,
)
from csp.utils import DIRECTIVES_T, build_policy

if TYPE_CHECKING:
    from datetime import datetime

    from django.http import HttpRequest, HttpResponseBase

    from csp.leases import LeaseProvider


# Response attribute set by the ``@csp_lease`` decorator (a tuple of Lease).
CSP_LEASES_ATTR = "_csp_leases"
# Request attribute used by integrations to mark the current tenant.
TENANT_REQUEST_ATTR = "csp_tenant"
# Response attribute carrying the immutable adjudication record.
POLICY_AUDIT_ATTR = "_csp_policy_audit"
# Opt-in response header exposing the adjudication record as compact JSON.
POLICY_AUDIT_HEADER = "Content-Security-Policy-Audit"
DEFAULT_POLICY_GENERATION = 1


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

    # ------------------------------------------------------------------
    # Lease integration points. Subclass (or configure) these to connect
    # django-csp to a tenant model and a temporary-approval store.
    # ------------------------------------------------------------------

    def get_tenant(self, request: HttpRequest) -> str | None:
        """Return the identifier of the tenant owning this request.

        System pages that are not associated with a tenant (login screens,
        health checks, admin tooling) return ``None`` and only ever receive
        the global policy.
        """
        tenant = getattr(request, TENANT_REQUEST_ATTR, None)
        if tenant is None:
            header = request.headers.get("X-Tenant-Id")
            tenant = header
        if isinstance(tenant, str) and tenant.strip():
            return tenant.strip()
        return None

    def get_lease_provider(self, request: HttpRequest) -> LeaseProvider | None:
        """Return the configured lease provider, if any.

        The dotted import path may be set with the ``CSP_LEASE_PROVIDER``
        setting, or subclasses can return a provider directly.
        """
        provider_path = getattr(settings, "CSP_LEASE_PROVIDER", None)
        if not provider_path:
            return None
        from django.utils.module_loading import import_string

        provider: object = import_string(provider_path)
        # A dotted path may point at a provider instance/factory or a class.
        if isinstance(provider, type):
            provider = provider()
        elif callable(provider) and not hasattr(provider, "get_leases"):
            provider = provider()
        return cast("LeaseProvider", provider)

    def get_clock(self) -> datetime:
        """Clock used for lease adjudication. Override in tests to pin time."""
        return utc_now()

    def get_policy_generation(self, report_only: bool = False) -> int:
        """Return the generation of the global policy currently in effect."""
        setting_name = "CONTENT_SECURITY_POLICY_REPORT_ONLY" if report_only else "CONTENT_SECURITY_POLICY"
        policy = cast(dict, getattr(settings, setting_name, None) or {})
        generation = policy.get("POLICY_GENERATION", DEFAULT_POLICY_GENERATION)
        return int(generation)

    def _collect_candidate_leases(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
        tenant: str,
        at: datetime,
    ) -> tuple[Lease, ...]:
        """Gather leases attached by decorators and by the provider."""
        leases: list[Lease] = list(getattr(response, CSP_LEASES_ATTR, ()))
        provider = self.get_lease_provider(request)
        if provider is not None:
            leases.extend(provider.get_leases(request=request, tenant=tenant, at=at))
        return tuple(leases)

    def adjudicate_leases(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
    ) -> tuple[LeaseEvaluation, str | None, datetime]:
        """Evaluate every candidate lease once, at a single point in time."""
        at = as_utc(self.get_clock())
        tenant = self.get_tenant(request)
        if tenant is None:
            return LeaseEvaluation(update={}, decisions=(), reason=TENANT_UNMARKED), None, at
        leases = self._collect_candidate_leases(request=request, response=response, tenant=tenant, at=at)
        evaluation = evaluate_leases(leases=leases, tenant=tenant, at=at)
        return evaluation, tenant, at

    def record_policy_audit(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
        evaluation: LeaseEvaluation,
        tenant: str | None,
        at: datetime,
    ) -> PolicyAudit:
        """Attach the immutable record of which policy generation and which
        leases (with their reasons) acted on this response."""
        enforced_reason = evaluation.reason
        audit = PolicyAudit(
            evaluated_at=at,
            tenant=tenant,
            enforced=PolicyChannelAudit(
                generation=self.get_policy_generation(report_only=False),
                reason=enforced_reason,
                lease_decisions=evaluation.decisions,
            ),
            # Report-only keeps tracking the global template: leases never
            # alter it, but the generation is recorded for correlation.
            report_only=PolicyChannelAudit(
                generation=self.get_policy_generation(report_only=True),
                reason=GLOBAL_ONLY,
                lease_decisions=evaluation.decisions,
            ),
        )
        setattr(response, POLICY_AUDIT_ATTR, audit)
        if getattr(settings, "CSP_POLICY_AUDIT_HEADER", False):
            import json

            response[POLICY_AUDIT_HEADER] = json.dumps(audit.to_dict(), separators=(",", ":"), sort_keys=True)
        return audit

    def process_response(self, request: HttpRequest, response: HttpResponseBase) -> HttpResponseBase:
        # Check for debug view
        exempted_debug_codes = (
            http_client.INTERNAL_SERVER_ERROR,
            http_client.NOT_FOUND,
        )
        if response.status_code in exempted_debug_codes and settings.DEBUG:
            return response

        # Adjudicate leases once. The same timestamp, tenant and decisions are
        # reused for both channels, so a lease expiring while this response is
        # being generated cannot yield two different verdicts.
        evaluation, tenant, evaluated_at = self.adjudicate_leases(request=request, response=response)
        self.record_policy_audit(
            request=request,
            response=response,
            evaluation=evaluation,
            tenant=tenant,
            at=evaluated_at,
        )

        policy_parts = self.get_policy_parts(request=request, response=response)
        if evaluation.update:
            merged_update: DIRECTIVES_T = dict(policy_parts.update or {})
            for directive, sources in evaluation.update.items():
                existing = merged_update.get(directive)
                existing_sources = existing if isinstance(existing, (list, tuple)) else ()
                merged_update[directive] = tuple(existing_sources) + sources
            policy_parts.update = merged_update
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
