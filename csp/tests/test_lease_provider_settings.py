from __future__ import annotations

from datetime import datetime, timedelta, timezone

from django.http import HttpResponse
from django.test import RequestFactory
from django.test.utils import override_settings

from csp.constants import SELF
from csp.leases import Lease, StaticLeaseProvider
from csp.middleware import CSPMiddleware

rf = RequestFactory()
T0 = datetime(2026, 12, 3, 12, 0, 0, tzinfo=timezone.utc)

LEASE = Lease(
    lease_id="TA-CONFIG",
    tenant="tenant-7",
    directive="style-src",
    sources=("styles.example.com",),
    valid_from=T0 - timedelta(days=1),
    valid_until=T0 + timedelta(days=1),
)


class FixedClockMiddleware(CSPMiddleware):
    def get_clock(self) -> datetime:
        return T0


def provider_factory() -> StaticLeaseProvider:
    return StaticLeaseProvider([LEASE])


provider_instance = StaticLeaseProvider([LEASE])


class ConfiguredLeaseProvider(StaticLeaseProvider):
    def __init__(self) -> None:
        super().__init__([LEASE])


def _request():
    request = rf.get("/")
    setattr(request, "csp_tenant", "tenant-7")
    return request


@override_settings(
    CONTENT_SECURITY_POLICY={"DIRECTIVES": {"default-src": [SELF]}},
    CSP_LEASE_PROVIDER="csp.tests.test_lease_provider_settings.ConfiguredLeaseProvider",
)
def test_provider_loaded_as_class() -> None:
    middleware = FixedClockMiddleware(lambda request: HttpResponse(""))
    response = HttpResponse()
    middleware.process_response(_request(), response)
    assert "style-src styles.example.com" in response["Content-Security-Policy"]


@override_settings(
    CONTENT_SECURITY_POLICY={"DIRECTIVES": {"default-src": [SELF]}},
    CSP_LEASE_PROVIDER="csp.tests.test_lease_provider_settings.provider_factory",
)
def test_provider_loaded_as_factory() -> None:
    middleware = FixedClockMiddleware(lambda request: HttpResponse(""))
    response = HttpResponse()
    middleware.process_response(_request(), response)
    assert "style-src styles.example.com" in response["Content-Security-Policy"]


@override_settings(
    CONTENT_SECURITY_POLICY={"DIRECTIVES": {"default-src": [SELF]}},
    CSP_LEASE_PROVIDER="csp.tests.test_lease_provider_settings.provider_instance",
)
def test_provider_loaded_as_instance() -> None:
    middleware = FixedClockMiddleware(lambda request: HttpResponse(""))
    response = HttpResponse()
    middleware.process_response(_request(), response)
    assert "style-src styles.example.com" in response["Content-Security-Policy"]
