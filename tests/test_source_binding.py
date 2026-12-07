"""Tests for source-bound routing and error pages.

Two repositories share one WSGI front process. A 404 page may list
recommended entries, but the restricted repository's label must only appear
on a response whose source holds the required qualification.
"""

from __future__ import annotations

import dataclasses

import pytest
from werkzeug.exceptions import NotFound
from werkzeug.routing import Rule
from werkzeug.source_binding import current_source
from werkzeug.source_binding import RecommendedEntry
from werkzeug.source_binding import Source
from werkzeug.source_binding import SourceBinder
from werkzeug.source_binding import SourceMap
from werkzeug.source_binding import SourceNotFound
from werkzeug.test import Client
from werkzeug.wrappers import Request
from werkzeug.wrappers import Response

RESTRICTED = "restricted-repo"
PUBLIC = "public-repo"


def build_map() -> SourceMap:
    return SourceMap(
        [
            Source(
                name=RESTRICTED,
                label="Restricted Repository",
                qualification="vip",
                rules=(
                    Rule("/", endpoint="restricted.home"),
                    Rule("/docs", endpoint="restricted.docs"),
                ),
                recommend=(RecommendedEntry("/", "Restricted Home"),),
            ),
            Source(
                name=PUBLIC,
                label="Public Repository",
                rules=(
                    Rule("/", endpoint="public.home"),
                    Rule("/help", endpoint="public.help"),
                ),
                recommend=(RecommendedEntry("/", "Public Home"),),
            ),
        ]
    )


def make_app(source_map: SourceMap) -> SourceBinder:
    def resolve(request: Request) -> tuple[Source, bool]:
        source = source_map.sources[request.args["repo"]]
        qualified = request.args.get("token") == "vip-token"
        return source, qualified

    @Request.application
    def repository(request: Request) -> Response:
        adapter = binder.bind_to_request(request)
        endpoint, _ = adapter.match(request.path)
        source = current_source()
        return Response(f"{source.name}:{endpoint}")

    binder = SourceBinder(source_map, resolve, repository)
    return binder


def test_source_is_frozen_identity() -> None:
    source = Source(name="x", label="X")
    assert source.name == "x"
    assert source.label == "X"
    assert source.qualification is None

    with pytest.raises(dataclasses.FrozenInstanceError):
        source.label = "other"  # type: ignore[misc]


def test_match_uses_only_the_bound_source_routes() -> None:
    source_map = build_map()
    adapter = source_map.bind_to_source(source_map.sources[PUBLIC], qualified=True)

    endpoint, _ = adapter.match("/help")
    assert endpoint == "public.help"

    with pytest.raises(NotFound):
        adapter.match("/docs")


def test_restricted_rule_requires_qualification() -> None:
    source_map = build_map()
    source = source_map.sources[RESTRICTED]

    allowed = source_map.bind_to_source(source, qualified=True)
    endpoint, _ = allowed.match("/docs")
    assert endpoint == "restricted.docs"

    denied = source_map.bind_to_source(source, qualified=False)
    with pytest.raises(SourceNotFound) as exc_info:
        denied.match("/docs")

    assert exc_info.value.source is source
    assert exc_info.value.qualified is False


def test_recommended_entries_carry_their_route_scope() -> None:
    entry = RecommendedEntry("/help", "Help")
    assert entry.path == "/help"
    assert entry.label == "Help"
    assert entry.route_scope == ("/help", frozenset({"GET"}))


def test_recommended_entry_must_match_a_route() -> None:
    with pytest.raises(ValueError, match="does not match a route"):
        SourceMap(
            [
                Source(
                    name="broken",
                    label="Broken",
                    recommend=(RecommendedEntry("/nope", "Nope"),),
                )
            ]
        )


def test_recommended_entry_method_scope_is_checked() -> None:
    entry = RecommendedEntry("/", "Home", methods=frozenset({"DELETE"}))

    with pytest.raises(ValueError, match="does not match a route"):
        SourceMap(
            [
                Source(
                    name="post-only",
                    label="Post Only",
                    rules=(Rule("/", endpoint="home", methods=["POST"]),),
                    recommend=(entry,),
                )
            ]
        )


def test_not_found_recommendations_are_scoped_to_the_source() -> None:
    source_map = build_map()
    source = source_map.sources[PUBLIC]
    with source_map.source_context(source, qualified=True):
        adapter = source_map.bind_to_source(source, qualified=True)

        with pytest.raises(SourceNotFound) as exc_info:
            adapter.match("/missing")

        error = exc_info.value
        assert error.source is source
        assert {entry.path for entry in error.recommendations} == {"/"}
        assert all(entry.route_scope[0] in {"/"} for entry in error.recommendations)


def test_restricted_label_absent_without_qualification() -> None:
    source_map = build_map()
    source = source_map.sources[RESTRICTED]
    adapter = source_map.bind_to_source(source, qualified=False)

    with pytest.raises(SourceNotFound) as exc_info:
        adapter.match("/missing")

    body = exc_info.value.get_response().text
    assert "Restricted Repository" not in body
    assert RESTRICTED not in body
    assert "Restricted Home" not in body


def test_restricted_label_present_with_qualification() -> None:
    source_map = build_map()
    source = source_map.sources[RESTRICTED]

    with source_map.source_context(source, qualified=True):
        adapter = source_map.bind_to_source(source, qualified=True)
        with pytest.raises(SourceNotFound) as exc_info:
            adapter.match("/missing")

        body = exc_info.value.get_response().text
    assert "Restricted Repository" in body
    assert 'href="/"' in body


def test_reused_error_does_not_keep_old_restricted_label() -> None:
    source_map = build_map()
    restricted = source_map.sources[RESTRICTED]
    public = source_map.sources[PUBLIC]

    with source_map.source_context(restricted, qualified=True):
        qualified_adapter = source_map.bind_to_source(restricted, qualified=True)
        with pytest.raises(SourceNotFound) as exc_info:
            qualified_adapter.match("/missing")
        shared_error = exc_info.value
        assert "Restricted Repository" in shared_error.get_response().text

    with source_map.source_context(public, qualified=False):
        body = shared_error.get_response().text

    # The exception object is genuinely reused, not recreated.
    assert shared_error.source is restricted
    assert "Restricted Repository" not in body
    assert RESTRICTED not in body
    assert "Restricted Home" not in body
    assert "Public Repository" in body

    # Rendering again inside the original binding still works and is safe.
    with source_map.source_context(restricted, qualified=True):
        assert "Restricted Repository" in shared_error.get_response().text


def test_reused_error_wsgi_call_tracks_the_active_context() -> None:
    source_map = build_map()
    restricted = source_map.sources[RESTRICTED]
    error = SourceNotFound(restricted, qualified=True)
    environ = {"REQUEST_METHOD": "GET", "PATH_INFO": "/missing"}

    def start_response(status: str, headers: object) -> None:
        return None

    generic = b"".join(error(environ, start_response)).decode()
    assert "Restricted Repository" not in generic

    with source_map.source_context(restricted, qualified=True):
        eligible = b"".join(error(environ, start_response)).decode()

    assert "Restricted Repository" in eligible

    reset_body = b"".join(error(environ, start_response)).decode()
    assert "Restricted Repository" not in reset_body


def test_two_sequential_in_memory_requests_are_isolated() -> None:
    client = Client(make_app(build_map()))

    first = client.get("/missing?repo=restricted-repo&token=vip-token")
    assert first.status_code == 404
    assert "Restricted Repository" in first.text
    assert "Public Repository" not in first.text

    second = client.get("/missing?repo=public-repo")
    assert second.status_code == 404
    assert "Public Repository" in second.text
    assert "Restricted Repository" not in second.text
    assert RESTRICTED not in second.text


def test_unqualified_restricted_request_gets_public_style_page() -> None:
    client = Client(make_app(build_map()))

    response = client.get("/missing?repo=restricted-repo")
    assert response.status_code == 404
    assert "Restricted Repository" not in response.text
    assert RESTRICTED not in response.text


def test_context_is_restored_and_cleared() -> None:
    source_map = build_map()
    source = source_map.sources[PUBLIC]
    token = source_map.source_context(source, qualified=True)
    assert current_source() is source
    token.reset()

    with pytest.raises(LookupError):
        current_source()


def test_plain_not_found_renders_without_source() -> None:
    body = NotFound().get_response().text
    assert "404 Not Found" in body
    assert "Recommendations" not in body
