"""Tests for Partitioned (CHIPS) cookie support and the explicit plan.

These tests cover the WebOb emission API (attribute legality, the
caller-selected compatibility plan, stable context diagnostics, deletion
semantics and Profile/Response integration) as well as the small pure-Python
partition jar model and the end-to-end verification scenario.
"""

import sys
from pathlib import Path

import pytest

from webob import cookies
from webob.response import Response

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from partition_cookie_model import (  # noqa: E402
    ModelPartitionContextError,
    PartitionedCookieJar,
    parse_set_cookie,
)
from verify_partition_cookies import run_verification  # noqa: E402

PARTITION_SITE = "portal-a.example"


class TestPartitionedAttribute:
    def test_make_cookie_partitioned_with_secure(self):
        header = cookies.make_cookie("sid", "v", secure=True, partitioned=True)
        assert "sid=v" in header
        assert "; secure" in header
        assert header.endswith("; Partitioned")

    def test_make_cookie_partitioned_requires_secure(self):
        with pytest.raises(ValueError, match="Partitioned.*Secure"):
            cookies.make_cookie("sid", "v", partitioned=True)

    def test_morsel_partitioned_flag(self):
        cookie = cookies.Cookie()
        cookie[b"foo"] = b"bar"
        cookie[b"foo"].secure = True
        cookie[b"foo"].partitioned = True
        assert cookie.serialize() == "foo=bar; secure; Partitioned"

    def test_morsel_partitioned_with_samesite_none(self):
        header = cookies.make_cookie(
            "sid",
            "v",
            secure=True,
            samesite="None",
            partitioned=True,
        )
        assert header == ("sid=v; Path=/; secure; SameSite=None; Partitioned")

    def test_partitioned_is_reserved_cookie_name(self):
        assert not cookies._valid_cookie_name(b"Partitioned")
        cookie = cookies.Cookie()
        assert cookie.add(b"Partitioned", b"x") == {}

    def test_partitioned_deletion_keeps_expiry_and_flag(self):
        header = cookies.make_cookie("sid", None, secure=True, partitioned=True)
        parts = [part.strip() for part in header.split(";")]
        assert "sid=" in parts
        assert "Max-Age=0" in parts
        assert any(
            part.startswith("expires=") and "31-Dec-97" in part for part in parts
        )
        assert "Partitioned" in parts
        assert "secure" in parts

    def test_partitioned_deletion_requires_secure(self):
        with pytest.raises(ValueError):
            cookies.make_cookie("sid", None, partitioned=True)


class TestCookieCompatibilityPlan:
    def test_default_plan_is_plain_and_unchanged(self):
        plan = cookies.CookieCompatibilityPlan()
        assert plan.mode == "plain"
        assert plan.forms_for_mode() == ("plain",)
        assert plan.headers_for("x", "y") == [("Set-Cookie", "x=y; Path=/")]

    @pytest.mark.parametrize("alias", ["partitioned", "partition", "chips", "CHIPS"])
    def test_partitioned_mode_aliases(self, alias):
        plan = cookies.CookieCompatibilityPlan(alias, partition_context=PARTITION_SITE)
        assert plan.mode == "partitioned"

    @pytest.mark.parametrize("alias", ["dual", "both", "split", "shadow"])
    def test_dual_mode_aliases(self, alias):
        assert cookies.CookieCompatibilityPlan(alias).mode == "dual"

    def test_unknown_mode_raises_value_error(self):
        with pytest.raises(ValueError, match="Unknown Partitioned cookie"):
            cookies.CookieCompatibilityPlan("magical")

    def test_non_string_mode_raises_value_error(self):
        with pytest.raises(ValueError, match="mode must be a string"):
            cookies.CookieCompatibilityPlan(123)

    def test_partitioned_plan_emits_partitioned_header_with_secure(self):
        plan = cookies.CookieCompatibilityPlan(
            mode="partitioned", partition_context=PARTITION_SITE
        )
        issuance = plan.issue("sid", "v")
        assert issuance.forms == ("partitioned",)
        assert issuance.context.top_level_site == PARTITION_SITE
        header = issuance.headers[0][1]
        assert header.endswith("; secure; Partitioned")

    def test_dual_plan_emits_two_forms(self):
        plan = cookies.CookieCompatibilityPlan(
            mode="dual",
            partition_context="https://portal-a.example:8443/path",
        )
        issuance = plan.issue("sid", "v", secure=True)
        assert issuance.forms == ("plain", "partitioned")
        assert issuance.context.top_level_site == PARTITION_SITE
        plain, partitioned = [header[1] for header in issuance.headers]
        assert "Partitioned" not in plain
        assert plain == "sid=v; Path=/; secure"
        assert partitioned == "sid=v; Path=/; secure; Partitioned"

    def test_dual_without_context_raises_diagnostic(self):
        plan = cookies.CookieCompatibilityPlan(mode="dual")
        with pytest.raises(cookies.PartitionContextUnavailable) as excinfo:
            plan.headers_for("sid", "v", secure=True)
        assert excinfo.value.code == "partition_context_unavailable"
        assert isinstance(excinfo.value, ValueError)
        assert "partition context" in str(excinfo.value)

    def test_partitioned_without_context_raises_diagnostic(self):
        plan = cookies.CookieCompatibilityPlan("partitioned")
        with pytest.raises(cookies.PartitionContextUnavailable) as excinfo:
            plan.issue("sid", "v")
        assert excinfo.value.code == "partition_context_unavailable"
        assert "partition_context_unavailable" in str(excinfo.value)

    def test_invalid_context_raises_stable_diagnostic(self):
        with pytest.raises(cookies.InvalidPartitionContext) as excinfo:
            cookies.PartitionContext("not a host!")
        assert excinfo.value.code == "invalid_partition_context"
        assert isinstance(excinfo.value, cookies.PartitionedCookieError)

    def test_context_normalization(self):
        context = cookies.PartitionContext(
            "https://Portal-A.Example:443/embed?x=1#fragment"
        )
        assert context.top_level_site == "portal-a.example"
        assert context.key == "portal-a.example"
        assert context == cookies.PartitionContext("portal-a.example")
        assert hash(context) == hash(cookies.PartitionContext("portal-a.example"))

    def test_context_coerce_accepts_context_and_none(self):
        context = cookies.PartitionContext(PARTITION_SITE)
        assert cookies.PartitionContext.coerce(context) is context
        assert cookies.PartitionContext.coerce(None) is None
        coerced = cookies.PartitionContext.coerce("portal-x.example")
        assert coerced.top_level_site == "portal-x.example"

    def test_context_from_environ(self):
        context = cookies.PartitionContext.from_environ(
            {"webob.partition_context": "portal-c.example"}
        )
        assert context.top_level_site == "portal-c.example"
        assert cookies.PartitionContext.from_environ({}) is None
        assert cookies.PartitionContext.from_environ(None) is None

    def test_context_provider_receives_request(self):
        plan = cookies.CookieCompatibilityPlan(
            "partitioned",
            context_provider=lambda request: request.environ["site"],
        )

        class DummyRequest:
            environ = {"site": "provider.example"}

        issuance = plan.issue("sid", "v", request=DummyRequest())
        assert issuance.context.top_level_site == "provider.example"

    def test_environ_context_via_request_object(self):
        class DummyRequest:
            environ = {"webob.partition_context": "env.example"}

        plan = cookies.CookieCompatibilityPlan("partitioned")
        issuance = plan.issue("sid", "v", request=DummyRequest())
        assert issuance.context.top_level_site == "env.example"

    def test_explicit_context_overrides_plan_context(self):
        plan = cookies.CookieCompatibilityPlan(
            "partitioned", partition_context="plan.example"
        )
        issuance = plan.issue("sid", "v", context="call.example")
        assert issuance.context.top_level_site == "call.example"

    def test_require_context_false_allows_missing_context(self):
        plan = cookies.CookieCompatibilityPlan("partitioned", require_context=False)
        issuance = plan.issue("sid", "v")
        assert issuance.context is None
        assert "Partitioned" in issuance.headers[0][1]

    def test_plan_deletion_covers_both_forms(self):
        plan = cookies.CookieCompatibilityPlan("dual", partition_context=PARTITION_SITE)
        issuance = plan.issue("sid", None, secure=True)
        plain_deletion, partitioned_deletion = [
            header[1] for header in issuance.headers
        ]
        for header in (plain_deletion, partitioned_deletion):
            assert header.startswith("sid=")
            assert "Max-Age=0" in header
            assert "expires=Wed, 31-Dec-97 23:59:59 GMT" in header
        assert "Partitioned" not in plain_deletion
        assert partitioned_deletion.endswith("; Partitioned")

    def test_explicit_insecure_partitioned_via_plan_raises(self):
        plan = cookies.CookieCompatibilityPlan(
            "partitioned", partition_context=PARTITION_SITE
        )
        with pytest.raises(ValueError, match="Partitioned.*Secure"):
            plan.issue("sid", "v", secure=False)

    def test_plan_is_callable(self):
        plan = cookies.CookieCompatibilityPlan(
            "partitioned", partition_context=PARTITION_SITE
        )
        headers = plan("sid", "v")
        assert headers[0][0] == "Set-Cookie"
        assert "Partitioned" in headers[0][1]


class DummyRequest:
    def __init__(self, environ=None, cookies=None):
        self.environ = environ if environ is not None else {}
        self.cookies = cookies if cookies is not None else {}


class TestProfilePlanIntegration:
    def test_profile_without_plan_keeps_legacy_output(self):
        profile = cookies.CookieProfile("uns")(DummyRequest())
        headers = profile.get_headers("test")
        assert len(headers) == 1
        assert headers[0][0] == "Set-Cookie"
        assert headers[0][1].startswith("uns=InRlc3Qi")
        assert "Partitioned" not in headers[0][1]

    def test_profile_dual_plan_through_bind_and_value_roundtrip(self):
        request = DummyRequest()
        plan = cookies.CookieCompatibilityPlan("dual", partition_context=PARTITION_SITE)
        profile = cookies.CookieProfile("wb", secure=True, samesite="None", plan=plan)(
            request
        )
        headers = profile.get_headers("beta")
        assert len(headers) == 2
        assert "Partitioned" not in headers[0][1]
        assert headers[1][1].endswith("; Partitioned")

        token = headers[0][1].split("=", 1)[1].split(";", 1)[0]
        request.cookies["wb"] = token
        assert profile.get_value() == "beta"

    def test_profile_string_mode_uses_environ_context(self):
        request = DummyRequest(environ={"webob.partition_context": "env.example"})
        profile = cookies.CookieProfile("wb", secure=True, plan="partitioned")(request)
        headers = profile.get_headers("v")
        assert len(headers) == 1
        assert "Partitioned" in headers[0][1]

    def test_profile_partitioned_plan_without_context_raises(self):
        profile = cookies.CookieProfile(
            "wb",
            secure=True,
            plan=cookies.CookieCompatibilityPlan("partitioned"),
        )
        with pytest.raises(cookies.PartitionContextUnavailable):
            profile.get_headers("v")

    def test_per_call_plan_override(self):
        profile = cookies.CookieProfile("wb", secure=True)
        plan = cookies.CookieCompatibilityPlan(
            "partitioned", partition_context=PARTITION_SITE
        )
        headers = profile.get_headers("v", plan=plan)
        assert len(headers) == 1
        assert "Partitioned" in headers[0][1]

    def test_per_call_context_override(self):
        profile = cookies.CookieProfile(
            "wb",
            secure=True,
            plan=cookies.CookieCompatibilityPlan("partitioned"),
        )
        headers = profile.get_headers("v", partition_context="call-site.example")
        assert "Partitioned" in headers[0][1]

    def test_per_call_plan_none_restores_legacy_output(self):
        plan = cookies.CookieCompatibilityPlan("dual", partition_context=PARTITION_SITE)
        profile = cookies.CookieProfile("wb", secure=True, plan=plan)(DummyRequest())
        headers = profile.get_headers("v", plan=None)
        assert len(headers) == 1
        assert "Partitioned" not in headers[0][1]

    def test_set_cookies_extends_response_headerlist(self):
        class DummyResponse:
            headerlist = []

        profile = cookies.CookieProfile(
            "wb",
            secure=True,
            plan=cookies.CookieCompatibilityPlan(
                "dual", partition_context=PARTITION_SITE
            ),
        )(DummyRequest())
        response = DummyResponse()
        result = profile.set_cookies(response, "v")
        assert result is response
        assert len(response.headerlist) == 2
        assert all(item[0] == "Set-Cookie" for item in response.headerlist)

    def test_signed_profile_preserves_plan_on_bind(self):
        request = DummyRequest(environ={"webob.partition_context": PARTITION_SITE})
        profile = cookies.SignedCookieProfile(
            "secret",
            "salt",
            "swb",
            secure=True,
            samesite="None",
            plan="dual",
        )(request)
        headers = profile.get_headers({"answer": 42})
        assert len(headers) == 2
        assert headers[1][1].endswith("; Partitioned")

        token = headers[0][1].split("=", 1)[1].split(";", 1)[0]
        request.cookies["swb"] = token
        assert profile.get_value() == {"answer": 42}

    def test_domains_expand_forms_per_domain(self):
        plan = cookies.CookieCompatibilityPlan("dual", partition_context=PARTITION_SITE)
        profile = cookies.CookieProfile(
            "wb",
            secure=True,
            domains=("a.example", "b.example"),
            plan=plan,
        )(DummyRequest())
        headers = profile.get_headers("v")
        assert len(headers) == 4
        assert sum("Domain=a.example" in item[1] for item in headers) == 2
        assert sum("Domain=b.example" in item[1] for item in headers) == 2
        assert sum("Partitioned" in item[1] for item in headers) == 2

    def test_invalid_plan_type_raises_type_error(self):
        profile = cookies.CookieProfile("wb")(DummyRequest())
        with pytest.raises(TypeError, match="plan must be"):
            profile.get_headers("v", plan=object())


class TestResponsePartitionedCookies:
    def test_set_cookie_partitioned(self):
        response = Response()
        response.set_cookie("sid", "v", secure=True, partitioned=True)
        assert response.headerlist[-1] == (
            "Set-Cookie",
            "sid=v; Path=/; secure; Partitioned",
        )

    def test_set_cookie_partitioned_without_secure_raises(self):
        response = Response()
        with pytest.raises(ValueError, match="Partitioned.*Secure"):
            response.set_cookie("sid", "v", partitioned=True)

    def test_delete_cookie_partitioned(self):
        response = Response()
        response.delete_cookie("sid", partitioned=True)
        header = response.headerlist[-1][1]
        parts = {part.strip() for part in header.split(";")}
        assert "sid=" in parts
        assert "Max-Age=0" in parts
        assert "Partitioned" in parts
        assert "secure" in parts

    def test_delete_cookie_default_remains_plain(self):
        response = Response()
        response.delete_cookie("sid")
        header = response.headerlist[-1][1]
        assert "Partitioned" not in header
        assert "secure" not in header

    def test_plan_headers_extend_real_response(self):
        response = Response()
        plan = cookies.CookieCompatibilityPlan("dual", partition_context=PARTITION_SITE)
        response.headerlist.extend(plan.headers_for("sid", "v", secure=True))
        set_cookie_headers = [
            value for name, value in response.headerlist if name == "Set-Cookie"
        ]
        assert len(set_cookie_headers) == 2
        assert any("Partitioned" in value for value in set_cookie_headers)
        assert any("Partitioned" not in value for value in set_cookie_headers)


class TestPartitionedCookieModel:
    def test_parse_bare_flags(self):
        name, value, attributes = parse_set_cookie(
            "sid=alpha; Path=/; Secure; HttpOnly; Partitioned; " "SameSite=None"
        )
        assert name == "sid"
        assert value == "alpha"
        assert attributes["partitioned"] is True
        assert attributes["secure"] is True
        assert attributes["httponly"] is True
        assert attributes["samesite"] == "None"

    def test_partitions_independent_across_top_level_sites(self):
        jar = PartitionedCookieJar()
        jar.store("sid=alpha; Secure; Partitioned", top_level_site="a.example")
        jar.store("sid=beta; Secure; Partitioned", top_level_site="b.example")
        assert jar.partition_values("a.example") == {"sid": "alpha"}
        assert jar.partition_values("b.example") == {"sid": "beta"}
        assert "sid=alpha" in jar.cookie_header("a.example")
        assert "sid=beta" in jar.cookie_header("b.example")
        assert "sid=beta" not in jar.cookie_header("a.example")

    def test_plain_cookie_shared_across_sites(self):
        jar = PartitionedCookieJar()
        jar.store("prefs=dark; Path=/")
        assert "prefs=dark" in jar.cookie_header("a.example")
        assert "prefs=dark" in jar.cookie_header("b.example")
        assert jar.plain_values() == {"prefs": "dark"}

    def test_partitioned_requires_context(self):
        jar = PartitionedCookieJar()
        with pytest.raises(ModelPartitionContextError) as excinfo:
            jar.store("sid=x; Secure; Partitioned")
        assert excinfo.value.code == "model_partition_context_missing"

    def test_partitioned_deletion_is_scoped_to_one_site(self):
        jar = PartitionedCookieJar()
        jar.store("sid=alpha; Secure; Partitioned", top_level_site="a.example")
        jar.store("sid=beta; Secure; Partitioned", top_level_site="b.example")
        jar.store(
            "sid=; Max-Age=0; expires=Wed, 31-Dec-97 23:59:59 GMT; "
            "Secure; Partitioned",
            top_level_site="a.example",
        )
        assert "sid" not in jar.partition_values("a.example")
        assert jar.partition_values("b.example") == {"sid": "beta"}

    def test_end_to_end_verification_report_passes(self):
        report = run_verification(verbose=False)
        assert report["ok"] is True
        assert all(check["ok"] for check in report["checks"])
        log_text = " | ".join(report["log"])
        assert "[issue:plain]" in log_text
        assert "[issue:partitioned]" in log_text
        assert "VERIFICATION PASSED" in log_text
        snapshot = report["snapshot"]
        assert snapshot["partitioned"]["portal-b.example"] == {"wb_session": "beta"}
        assert "wb_prefs" in snapshot["plain"]
