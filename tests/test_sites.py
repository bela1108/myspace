from __future__ import annotations

import pytest
from werkzeug.exceptions import HTTPException
from werkzeug.exceptions import SecurityError
from werkzeug.routing import BuildError
from werkzeug.routing import Map
from werkzeug.routing import RequestRedirect
from werkzeug.routing import Rule
from werkzeug.sites import TrustedSites
from werkzeug.test import Client
from werkzeug.utils import redirect
from werkzeug.wrappers import Request
from werkzeug.wrappers import Response

NEW_HOST = "new.example.test"
OLD_HOST = "old.example.test"
UNKNOWN_HOST = "unknown.example.test"
ACCEPTANCE_HOSTS = [NEW_HOST, OLD_HOST, UNKNOWN_HOST]


def make_sites() -> TrustedSites:
    sites = TrustedSites()
    sites.add("portal", NEW_HOST, link=True)
    sites.add("portal", OLD_HOST, switch_to=NEW_HOST)
    sites.add("account", "account.new.example.test", link=True)
    sites.add(
        "account", "account.old.example.test", switch_to="account.new.example.test"
    )
    return sites


def make_app(sites: TrustedSites) -> Client:
    url_map = Map(
        [
            Rule("/help/", endpoint="help"),
            Rule("/account/", endpoint="account"),
        ],
        trusted_sites=sites,
    )

    class SiteRequest(Request):
        trusted_sites = sites

    @SiteRequest.application
    def app(request: Request) -> Response:
        try:
            urls = url_map.bind_to_request(request)
            endpoint, _ = urls.match()
        except HTTPException as e:
            return e

        if endpoint == "account":
            return redirect(
                urls.build("account", force_external=True), trusted_sites=sites
            )

        return Response(f"served:{endpoint}")

    return Client(app)


@pytest.mark.parametrize("host", [NEW_HOST, OLD_HOST])
def test_approved_hosts_serve_help(host: str) -> None:
    client = make_app(make_sites())
    response = client.get("/help/", headers={"Host": host})
    assert response.status_code == 200
    assert response.text == "served:help"


def test_unknown_host_is_rejected_without_location() -> None:
    client = make_app(make_sites())
    response = client.get("/help/", headers={"Host": UNKNOWN_HOST})
    assert response.status_code == 400
    assert "Location" not in response.headers


@pytest.mark.parametrize("host", ACCEPTANCE_HOSTS)
def test_every_location_explains_its_source(host: str) -> None:
    sites = make_sites()
    client = make_app(sites)

    for path in ("/help", "/account/"):
        response = client.get(path, headers={"Host": host})
        location = response.headers.get("Location")

        if location is None:
            continue

        explanation = sites.explain(location, current_host=host)
        assert "not declared" not in explanation
        assert UNKNOWN_HOST not in location


@pytest.mark.parametrize("host", [NEW_HOST, OLD_HOST])
def test_strict_slash_redirect_stays_on_service_entry(host: str) -> None:
    sites = make_sites()
    client = make_app(sites)
    response = client.get("/help", headers={"Host": host})
    location = response.headers["Location"]
    assert location == f"http://{host}/help/"
    explanation = sites.explain(location, current_host=host)
    assert "portal" in explanation
    assert "service entry" in explanation


@pytest.mark.parametrize("host", [NEW_HOST, OLD_HOST])
def test_account_links_only_generated_on_new_host(host: str) -> None:
    sites = make_sites()
    client = make_app(sites)
    response = client.get("/account/", headers={"Host": host})
    location = response.headers["Location"]
    assert location == f"http://{NEW_HOST}/account/"
    explanation = sites.explain(location, current_host=host)
    assert "approved link destination" in explanation


def test_unknown_host_bound_directly_gets_relative_redirect() -> None:
    sites = make_sites()
    url_map = Map([Rule("/help/", endpoint="help")], trusted_sites=sites)
    urls = url_map.bind(UNKNOWN_HOST)

    with pytest.raises(RequestRedirect) as exc_info:
        urls.match("/help")

    assert exc_info.value.new_url == "/help/"
    assert UNKNOWN_HOST not in exc_info.value.new_url


def test_unknown_host_bound_directly_cannot_build_external() -> None:
    sites = make_sites()
    url_map = Map([Rule("/help/", endpoint="help")], trusted_sites=sites)
    urls = url_map.bind(UNKNOWN_HOST)

    with pytest.raises(BuildError):
        urls.build("help", force_external=True)


def test_relative_urls_still_supported() -> None:
    sites = make_sites()
    url_map = Map([Rule("/help/", endpoint="help")], trusted_sites=sites)
    urls = url_map.bind(NEW_HOST)
    assert urls.build("help") == "/help/"
    urls = url_map.bind(UNKNOWN_HOST)
    assert urls.build("help") == "/help/"


def test_subdomain_routes_judged_by_ownership() -> None:
    sites = make_sites()
    url_map = Map(
        [
            Rule("/account/", subdomain="account", endpoint="account"),
            Rule("/internal/", subdomain="intranet", endpoint="intranet"),
        ],
        trusted_sites=sites,
    )
    urls = url_map.bind(OLD_HOST, subdomain="account")
    assert urls.build("account") == "/account/"
    assert (
        urls.build("account", force_external=True)
        == "http://account.new.example.test/account/"
    )

    # A route whose subdomain belongs to no declared identity cannot be
    # the target of a generated absolute link.
    with pytest.raises(BuildError):
        urls.build("intranet", force_external=True)

    # It still works as a relative URL on its own host.
    bound = url_map.bind(NEW_HOST, subdomain="intranet")
    assert bound.build("intranet") == "/internal/"


def test_redirect_entry_point() -> None:
    sites = make_sites()

    response = redirect("/help/", trusted_sites=sites)
    assert response.location == "/help/"

    response = redirect(f"http://{NEW_HOST}/account/", trusted_sites=sites)
    assert response.location == f"http://{NEW_HOST}/account/"

    response = redirect(f"http://{OLD_HOST}/account/", trusted_sites=sites)
    assert response.location == f"http://{NEW_HOST}/account/"

    with pytest.raises(SecurityError):
        redirect(f"http://{UNKNOWN_HOST}/account/", trusted_sites=sites)


def test_request_host_validated_against_service_entries() -> None:
    sites = make_sites()
    environ = {
        "SERVER_NAME": "x",
        "SERVER_PORT": "80",
        "wsgi.url_scheme": "http",
    }
    request = Request({**environ, "HTTP_HOST": OLD_HOST})
    request.trusted_sites = sites
    assert request.host == OLD_HOST

    request = Request({**environ, "HTTP_HOST": UNKNOWN_HOST})
    request.trusted_sites = sites

    with pytest.raises(SecurityError):
        _ = request.host


def test_explain_describes_each_source() -> None:
    sites = make_sites()

    relative = sites.explain("/help/", current_host=OLD_HOST)
    assert "relative URL" in relative
    assert "portal" in relative

    linked = sites.explain(f"http://{NEW_HOST}/account/")
    assert "approved link destination" in linked

    rejected = sites.explain(f"http://{UNKNOWN_HOST}/")
    assert "not declared" in rejected
