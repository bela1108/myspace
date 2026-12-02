from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

from django.http import HttpResponse
from django.test import RequestFactory
from django.test.utils import override_settings

import pytest

from csp.constants import HEADER, HEADER_REPORT_ONLY, SELF
from csp.decorators import csp_lease, csp_update
from csp.leases import (
    GLOBAL_ONLY,
    LEASE_APPLIED,
    LEASE_EXPIRED,
    LEASE_TENANT_MISMATCH,
    TENANT_UNMARKED,
    Lease,
    StaticLeaseProvider,
)
from csp.middleware import (
    CSP_LEASES_ATTR,
    POLICY_AUDIT_ATTR,
    POLICY_AUDIT_HEADER,
    CSPMiddleware,
)

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponseBase

rf = RequestFactory()
T0 = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)


class ClockMiddleware(CSPMiddleware):
    """Middleware with an injectable clock for deterministic lease tests."""

    def __init__(self) -> None:
        super().__init__(lambda request: HttpResponse(""))
        self.current = T0

    def get_clock(self) -> datetime:
        return self.current


class ProviderMiddleware(ClockMiddleware):
    provider: StaticLeaseProvider | None = None

    def get_lease_provider(self, request: HttpRequest) -> StaticLeaseProvider | None:
        return self.provider


def make_lease(**overrides: object) -> Lease:
    defaults = {
        "lease_id": "TA-2026-0007",
        "tenant": "tenant-42",
        "directive": "style-src",
        "sources": ("styles.cdn.example.com",),
        "valid_from": T0 - timedelta(days=1),
        "valid_until": T0 + timedelta(days=1),
        "granted_against_generation": 3,
    }
    defaults.update(overrides)
    return Lease(**defaults)  # type: ignore[arg-type]


def make_request(tenant: str | None = "tenant-42") -> HttpRequest:
    request = rf.get("/reports/")
    if tenant is not None:
        setattr(request, "csp_tenant", tenant)
    return request


@override_settings(
    CONTENT_SECURITY_POLICY={
        "POLICY_GENERATION": 11,
        "DIRECTIVES": {"default-src": [SELF]},
    },
    CONTENT_SECURITY_POLICY_REPORT_ONLY={
        "POLICY_GENERATION": 12,
        "DIRECTIVES": {"default-src": [SELF]},
    },
)
def test_valid_lease_relaxes_enforced_policy_but_not_report_only() -> None:
    middleware = ClockMiddleware()
    request = make_request()
    response = HttpResponse()
    setattr(response, CSP_LEASES_ATTR, (make_lease(),))

    middleware.process_response(request, response)

    assert response[HEADER] == "default-src 'self'; style-src styles.cdn.example.com"
    # Report-only keeps tracking the global template unchanged.
    assert response[HEADER_REPORT_ONLY] == "default-src 'self'"

    audit = getattr(response, POLICY_AUDIT_ATTR)
    assert audit.tenant == "tenant-42"
    assert audit.evaluated_at == T0
    assert audit.enforced.generation == 11
    assert audit.enforced.reason == LEASE_APPLIED
    assert audit.report_only.generation == 12
    assert audit.report_only.reason == GLOBAL_ONLY
    decision = audit.enforced.lease_decisions[0]
    assert decision.lease_id == "TA-2026-0007"
    assert decision.applied is True
    assert decision.directive == "style-src"


@override_settings(
    CONTENT_SECURITY_POLICY={"POLICY_GENERATION": 11, "DIRECTIVES": {"default-src": [SELF]}},
)
def test_lease_expiring_while_response_is_generating_is_not_applied() -> None:
    middleware = ClockMiddleware()
    request = make_request()
    response = HttpResponse()
    setattr(response, CSP_LEASES_ATTR, (make_lease(valid_until=T0),))

    # The response starts generating one second before expiry, but the
    # middleware adjudicates at T0 when the lease has already ended.
    middleware.current = T0 - timedelta(seconds=1)
    middleware.current = T0
    middleware.process_response(request, response)

    assert response[HEADER] == "default-src 'self'"
    audit = getattr(response, POLICY_AUDIT_ATTR)
    decision = audit.enforced.lease_decisions[0]
    assert decision.applied is False
    assert decision.reason == LEASE_EXPIRED
    assert audit.enforced.reason == GLOBAL_ONLY


@override_settings(
    CONTENT_SECURITY_POLICY={"POLICY_GENERATION": 11, "DIRECTIVES": {"default-src": [SELF]}},
)
def test_lease_applied_at_each_request_uses_a_single_evaluated_timestamp() -> None:
    middleware = ClockMiddleware()
    lease = make_lease(valid_until=T0)

    middleware.current = T0 - timedelta(seconds=1)
    early_response = HttpResponse()
    setattr(early_response, CSP_LEASES_ATTR, (lease,))
    middleware.process_response(make_request(), early_response)
    assert "styles.cdn.example.com" in early_response[HEADER]

    # Same view, next response crosses the expiry boundary.
    middleware.current = T0
    expired_response = HttpResponse()
    setattr(expired_response, CSP_LEASES_ATTR, (lease,))
    middleware.process_response(make_request(), expired_response)
    assert "styles.cdn.example.com" not in expired_response[HEADER]
    assert expired_response.headers[HEADER] == "default-src 'self'"

    early_audit = getattr(early_response, POLICY_AUDIT_ATTR)
    expired_audit = getattr(expired_response, POLICY_AUDIT_ATTR)
    assert early_audit.evaluated_at == T0 - timedelta(seconds=1)
    assert expired_audit.evaluated_at == T0
    assert early_audit.enforced.lease_decisions[0].applied is True
    assert expired_audit.enforced.lease_decisions[0].reason == LEASE_EXPIRED


@override_settings(
    CONTENT_SECURITY_POLICY={"POLICY_GENERATION": 11, "DIRECTIVES": {"default-src": [SELF]}},
)
def test_unmarked_system_page_uses_global_policy_only() -> None:
    middleware = ClockMiddleware()
    request = make_request(tenant=None)
    response = HttpResponse()
    setattr(response, CSP_LEASES_ATTR, (make_lease(),))

    middleware.process_response(request, response)

    assert response[HEADER] == "default-src 'self'"
    audit = getattr(response, POLICY_AUDIT_ATTR)
    assert audit.tenant is None
    assert audit.enforced.reason == TENANT_UNMARKED
    assert audit.enforced.lease_decisions == ()


@override_settings(
    CONTENT_SECURITY_POLICY={"POLICY_GENERATION": 11, "DIRECTIVES": {"default-src": [SELF]}},
)
def test_tenant_mismatch_is_audited_but_never_relaxes_policy() -> None:
    middleware = ClockMiddleware()
    request = make_request(tenant="tenant-99")
    response = HttpResponse()
    setattr(response, CSP_LEASES_ATTR, (make_lease(),))

    middleware.process_response(request, response)

    assert response[HEADER] == "default-src 'self'"
    audit = getattr(response, POLICY_AUDIT_ATTR)
    assert audit.tenant == "tenant-99"
    decision = audit.enforced.lease_decisions[0]
    assert decision.reason == LEASE_TENANT_MISMATCH
    assert decision.applied is False


@override_settings(
    CONTENT_SECURITY_POLICY={"POLICY_GENERATION": 11, "DIRECTIVES": {"default-src": [SELF]}},
)
def test_lease_is_scoped_to_its_resource_directive() -> None:
    middleware = ClockMiddleware()
    request = make_request()
    response = HttpResponse()
    setattr(
        response,
        CSP_LEASES_ATTR,
        (
            make_lease(lease_id="TA-STYLE", directive="style-src"),
            make_lease(lease_id="TA-IMG", directive="img-src", sources=("images.example.com",)),
        ),
    )

    middleware.process_response(request, response)

    policy = response[HEADER]
    assert "style-src styles.cdn.example.com" in policy
    assert "img-src images.example.com" in policy
    assert "font-src" not in policy


@override_settings(
    CONTENT_SECURITY_POLICY={"POLICY_GENERATION": 11, "DIRECTIVES": {"default-src": [SELF]}},
)
def test_provider_supplied_leases_are_adjudicated() -> None:
    middleware = ProviderMiddleware()
    middleware.provider = StaticLeaseProvider([make_lease(), make_lease(tenant="other")])
    request = make_request()
    response = HttpResponse()

    middleware.process_response(request, response)

    assert "styles.cdn.example.com" in response[HEADER]
    audit = getattr(response, POLICY_AUDIT_ATTR)
    assert len(audit.enforced.lease_decisions) == 1
    assert audit.enforced.lease_decisions[0].lease_id == "TA-2026-0007"


@override_settings(
    CONTENT_SECURITY_POLICY={"POLICY_GENERATION": 11, "DIRECTIVES": {"default-src": [SELF]}},
    CONTENT_SECURITY_POLICY_REPORT_ONLY={"POLICY_GENERATION": 22, "DIRECTIVES": {"default-src": [SELF]}},
    CSP_POLICY_AUDIT_HEADER=True,
)
def test_audit_header_links_lease_and_global_generation_for_reports() -> None:
    middleware = ClockMiddleware()
    request = make_request()
    response = HttpResponse()
    setattr(response, CSP_LEASES_ATTR, (make_lease(),))

    middleware.process_response(request, response)

    payload = json.loads(response[POLICY_AUDIT_HEADER])
    assert payload["tenant"] == "tenant-42"
    assert payload["enforced"]["generation"] == 11
    assert payload["report_only"]["generation"] == 22
    assert payload["enforced"]["lease_decisions"][0]["lease_id"] == "TA-2026-0007"
    assert payload["report_only"]["reason"] == GLOBAL_ONLY


def test_audit_header_is_opt_in() -> None:
    middleware = ClockMiddleware()
    response = HttpResponse()
    middleware.process_response(make_request(), response)
    assert POLICY_AUDIT_HEADER not in response
    assert hasattr(response, POLICY_AUDIT_ATTR)


@override_settings(
    CONTENT_SECURITY_POLICY={"POLICY_GENERATION": 11, "DIRECTIVES": {"default-src": [SELF]}},
)
def test_decorator_attaches_lease_and_stacks() -> None:
    first = make_lease(lease_id="TA-1")
    second = make_lease(lease_id="TA-2", directive="img-src", sources=("img.example.com",))

    @csp_lease(second)
    @csp_lease(first)
    def view(request: HttpRequest) -> HttpResponseBase:
        return HttpResponse()

    response = view(make_request())
    leases = getattr(response, CSP_LEASES_ATTR)
    assert [lease.lease_id for lease in leases] == ["TA-1", "TA-2"]

    middleware = ClockMiddleware()
    middleware.process_response(make_request(), response)
    assert "style-src styles.cdn.example.com" in response[HEADER]
    assert "img-src img.example.com" in response[HEADER]


def test_csp_lease_requires_a_lease() -> None:
    with pytest.raises(ValueError):
        csp_lease()

    with pytest.raises(TypeError):
        csp_lease("not-a-lease")  # type: ignore[arg-type]


@override_settings(
    CONTENT_SECURITY_POLICY={"POLICY_GENERATION": 11, "DIRECTIVES": {"default-src": [SELF]}},
)
def test_clock_rolled_back_after_emission_keeps_each_response_immutable() -> None:
    middleware = ClockMiddleware()
    lease = make_lease(valid_until=T0)

    middleware.current = T0
    response_at_expiry = HttpResponse()
    setattr(response_at_expiry, CSP_LEASES_ATTR, (lease,))
    middleware.process_response(make_request(), response_at_expiry)

    # Local test clock moves backwards.
    middleware.current = T0 - timedelta(minutes=5)
    response_after_rollback = HttpResponse()
    setattr(response_after_rollback, CSP_LEASES_ATTR, (lease,))
    middleware.process_response(make_request(), response_after_rollback)

    expired_audit = getattr(response_at_expiry, POLICY_AUDIT_ATTR)
    rolled_back_audit = getattr(response_after_rollback, POLICY_AUDIT_ATTR)
    assert expired_audit.enforced.lease_decisions[0].reason == LEASE_EXPIRED
    assert rolled_back_audit.enforced.lease_decisions[0].reason == LEASE_APPLIED
    assert "styles.cdn.example.com" not in response_at_expiry[HEADER]
    assert "styles.cdn.example.com" in response_after_rollback[HEADER]
    # Each response keeps its own frozen evaluation timestamp.
    assert expired_audit.evaluated_at == T0
    assert rolled_back_audit.evaluated_at == T0 - timedelta(minutes=5)


@override_settings(
    CONTENT_SECURITY_POLICY={"POLICY_GENERATION": 11, "DIRECTIVES": {"default-src": [SELF]}},
)
def test_tenant_header_is_a_supported_marker() -> None:
    middleware = ClockMiddleware()
    request = rf.get("/reports/", HTTP_X_TENANT_ID="tenant-42")
    response = HttpResponse()
    setattr(response, CSP_LEASES_ATTR, (make_lease(),))

    middleware.process_response(request, response)

    assert "styles.cdn.example.com" in response[HEADER]
    assert getattr(response, POLICY_AUDIT_ATTR).tenant == "tenant-42"


@override_settings(
    CONTENT_SECURITY_POLICY={"POLICY_GENERATION": 11, "DIRECTIVES": {"default-src": [SELF]}},
)
def test_lease_sources_append_to_existing_csp_update() -> None:
    middleware = ClockMiddleware()
    request = make_request()

    @csp_update({"style-src": ["legacy.example.com"]})
    @csp_lease(make_lease())
    def view(request: HttpRequest) -> HttpResponseBase:
        return HttpResponse()

    response = view(request)

    middleware.process_response(request, response)

    assert response[HEADER] == ("default-src 'self'; style-src legacy.example.com styles.cdn.example.com")
    audit = getattr(response, POLICY_AUDIT_ATTR)
    assert audit.enforced.lease_decisions[0].applied is True
