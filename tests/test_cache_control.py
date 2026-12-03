from __future__ import annotations

from pathlib import Path

import pytest

from starlette.applications import Starlette
from starlette.cachecontrol import CacheControl, classify_cache_control_header, stricter
from starlette.exceptions import HTTPException
from starlette.responses import FileResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from starlette.routing import Mount, Route, Router
from starlette.staticfiles import StaticFiles
from starlette.types import Receive, Scope, Send
from tests.types import TestClientFactory


def test_cache_control_ordering_and_header_parsing() -> None:
    assert stricter(CacheControl.PUBLIC, CacheControl.NO_STORE) is CacheControl.NO_STORE
    assert stricter(CacheControl.PRIVATE, CacheControl.PUBLIC) is CacheControl.PRIVATE
    assert classify_cache_control_header("max-age=60, public") is CacheControl.PUBLIC
    assert classify_cache_control_header("max-age=0, private, must-revalidate") is CacheControl.PRIVATE
    assert classify_cache_control_header("no-store, no-cache, max-age=0") is CacheControl.NO_STORE
    assert CacheControl.PRIVATE.allows_conditional_response() is True
    assert CacheControl.NO_STORE.allows_conditional_response() is False


def test_response_emits_declared_cache_control(test_client_factory: TestClientFactory) -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        response = JSONResponse({"ok": True}, cache_control=CacheControl.PRIVATE)
        await response(scope, receive, send)

    client = test_client_factory(app)
    response = client.get("/")
    assert response.headers["cache-control"] == "private"


@pytest.mark.parametrize(
    "response_class",
    [Response, PlainTextResponse, JSONResponse, StreamingResponse],
)
def test_all_response_classes_accept_cache_control(
    response_class: type[Response], test_client_factory: TestClientFactory
) -> None:
    kwargs: dict[str, object] = {}
    if response_class is StreamingResponse:
        kwargs["content"] = iter([b"streamed"])
    elif response_class is Response:
        kwargs["content"] = b"raw"
    else:
        kwargs["content"] = {"a": 1} if response_class is JSONResponse else "text"

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        await response_class(**kwargs, cache_control=CacheControl.NO_STORE)(scope, receive, send)

    response = test_client_factory(app).get("/")
    assert response.headers["cache-control"] == "no-store"


def test_response_allows_stricter_header_but_rejects_weaker() -> None:
    response = PlainTextResponse("x", headers={"cache-control": "no-store"}, cache_control=CacheControl.PRIVATE)
    assert response.headers["cache-control"] == "no-store"

    with pytest.raises(ValueError, match="weaker than the declared cache classification"):
        PlainTextResponse("x", headers={"cache-control": "public"}, cache_control=CacheControl.PRIVATE)


def test_route_default_is_inherited_and_can_be_tightened(test_client_factory: TestClientFactory) -> None:
    async def default(request):
        return PlainTextResponse("default")

    async def tightened(request):
        return PlainTextResponse("tightened", cache_control=CacheControl.NO_STORE)

    app = Starlette(
        cache_control=CacheControl.PUBLIC,
        routes=[
            Route("/default", default),
            Route("/tightened", tightened, cache_control=CacheControl.NO_STORE),
        ],
    )
    client = test_client_factory(app)
    assert client.get("/default").headers["cache-control"] == "public"
    assert client.get("/tightened").headers["cache-control"] == "no-store"


def test_mount_tightens_parent_default(test_client_factory: TestClientFactory) -> None:
    async def public_endpoint(request):
        return PlainTextResponse("public")

    async def private_endpoint(request):
        return PlainTextResponse("private")

    app = Starlette(
        cache_control=CacheControl.PUBLIC,
        routes=[
            Route("/outside", public_endpoint),
            Mount(
                "/private-area",
                cache_control=CacheControl.PRIVATE,
                routes=[Route("/item", private_endpoint)],
            ),
        ],
    )
    client = test_client_factory(app)
    assert client.get("/outside").headers["cache-control"] == "public"
    assert client.get("/private-area/item").headers["cache-control"] == "private"


def test_route_rejects_response_that_relaxes_requirement(test_client_factory: TestClientFactory) -> None:
    async def leaky(request):
        return PlainTextResponse("x", headers={"cache-control": "public"})

    app = Starlette(routes=[Route("/leak", leaky, cache_control=CacheControl.NO_STORE)])
    client = test_client_factory(app)
    with pytest.raises(ValueError, match="weaker than the required cache classification"):
        client.get("/leak")


def test_router_standalone_enforces_default(test_client_factory: TestClientFactory) -> None:
    async def endpoint(request):
        return PlainTextResponse("x")

    router = Router(routes=[Route("/", endpoint)], cache_control=CacheControl.PRIVATE)
    response = test_client_factory(router).get("/")
    assert response.headers["cache-control"] == "private"


def test_redirect_inherits_router_default(test_client_factory: TestClientFactory) -> None:
    async def endpoint(request):
        return PlainTextResponse("home")

    app = Starlette(cache_control=CacheControl.NO_STORE, routes=[Route("/home/", endpoint)])
    client = test_client_factory(app)
    response = client.get("/home", follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["cache-control"] == "no-store"


def test_streaming_response_is_classified(test_client_factory: TestClientFactory) -> None:
    async def endpoint(request):
        def chunks():
            yield b"chunk-1"
            yield b"chunk-2"

        return StreamingResponse(chunks(), cache_control=CacheControl.PRIVATE)

    response = test_client_factory(Starlette(routes=[Route("/", endpoint)])).get("/")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "private"
    assert response.text == "chunk-1chunk-2"


def test_not_found_inherits_router_default(test_client_factory: TestClientFactory) -> None:
    app = Starlette(cache_control=CacheControl.NO_STORE, routes=[])
    response = test_client_factory(app).get("/missing")
    assert response.status_code == 404
    assert response.headers["cache-control"] == "no-store"


def test_method_not_allowed_inherits_route_default(test_client_factory: TestClientFactory) -> None:
    async def endpoint(request):
        return PlainTextResponse("x")

    app = Starlette(routes=[Route("/", endpoint, methods=["POST"], cache_control=CacheControl.PRIVATE)])
    response = test_client_factory(app).get("/")
    assert response.status_code == 405
    assert response.headers["cache-control"] == "private"


def test_handled_exception_response_is_classified(test_client_factory: TestClientFactory) -> None:
    async def forbidden(request):
        raise HTTPException(status_code=403)

    app = Starlette(routes=[Route("/forbidden", forbidden, cache_control=CacheControl.NO_STORE)])
    response = test_client_factory(app).get("/forbidden")
    assert response.status_code == 403
    assert response.headers["cache-control"] == "no-store"


def test_file_response_etags_are_distinct_per_variant(tmp_path: Path) -> None:
    document = tmp_path / "document.txt"
    document.write_bytes(b"same bytes" * 10)
    stat_result = document.stat()

    public = FileResponse(document, stat_result=stat_result)
    private = FileResponse(document, stat_result=stat_result, cache_control=CacheControl.PRIVATE)
    no_store = FileResponse(document, stat_result=stat_result, cache_control=CacheControl.NO_STORE)

    assert public.headers["etag"] != private.headers["etag"]
    assert public.headers["etag"] != no_store.headers["etag"]
    assert private.headers["etag"] != no_store.headers["etag"]


def test_file_response_scope_tightening_refreshes_etag(tmp_path: Path, test_client_factory: TestClientFactory) -> None:
    document = tmp_path / "document.txt"
    document.write_bytes(b"same bytes" * 10)
    standalone_etag = FileResponse(document, stat_result=document.stat()).headers["etag"]

    async def endpoint(request):
        return FileResponse(document)

    app = Starlette(routes=[Route("/", endpoint, cache_control=CacheControl.NO_STORE)])
    response = test_client_factory(app).get("/")
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["etag"] != standalone_etag


def test_file_response_range_is_classified(tmp_path: Path, test_client_factory: TestClientFactory) -> None:
    document = tmp_path / "document.txt"
    document.write_bytes(b"0123456789" * 10)

    async def endpoint(request):
        return FileResponse(document, cache_control=CacheControl.NO_STORE)

    client = test_client_factory(Starlette(routes=[Route("/", endpoint)]))
    response = client.get("/", headers={"range": "bytes=0-3"})
    assert response.status_code == 206
    assert response.headers["cache-control"] == "no-store"
    assert response.content == b"0123"

    malformed = client.get("/", headers={"range": "bytes=abc"})
    assert malformed.status_code == 400
    assert malformed.headers["cache-control"] == "no-store"

    unsatisfiable = client.get("/", headers={"range": "bytes=9999-"})
    assert unsatisfiable.status_code == 416
    assert unsatisfiable.headers["cache-control"] == "no-store"


def test_staticfiles_public_conditional_hit_is_unchanged(
    tmp_path: Path, test_client_factory: TestClientFactory
) -> None:
    (tmp_path / "example.txt").write_text("<file content>")
    client = test_client_factory(StaticFiles(directory=tmp_path))

    first = client.get("/example.txt")
    assert first.status_code == 200
    assert "cache-control" not in first.headers

    second = client.get("/example.txt", headers={"if-none-match": first.headers["etag"]})
    assert second.status_code == 304
    assert "cache-control" not in second.headers


def test_staticfiles_no_store_never_returns_304_and_uses_distinct_etag(
    tmp_path: Path, test_client_factory: TestClientFactory
) -> None:
    (tmp_path / "example.txt").write_text("<file content>")
    public_client = test_client_factory(StaticFiles(directory=tmp_path))
    public_etag = public_client.get("/example.txt").headers["etag"]

    private_files = StaticFiles(directory=tmp_path, cache_control=CacheControl.NO_STORE)
    client = test_client_factory(private_files)

    first = client.get("/example.txt")
    assert first.status_code == 200
    assert first.headers["cache-control"] == "no-store"
    assert first.headers["etag"] != public_etag

    # The public validator must not be reused against the private variant.
    reused = client.get("/example.txt", headers={"if-none-match": public_etag})
    assert reused.status_code == 200
    assert reused.headers["cache-control"] == "no-store"

    # Even the variant's own validator cannot produce a shared 304.
    own = client.get("/example.txt", headers={"if-none-match": first.headers["etag"]})
    assert own.status_code == 200
    assert own.headers["cache-control"] == "no-store"


def test_staticfiles_private_variant_allows_304(tmp_path: Path, test_client_factory: TestClientFactory) -> None:
    (tmp_path / "example.txt").write_text("<file content>")
    client = test_client_factory(StaticFiles(directory=tmp_path, cache_control=CacheControl.PRIVATE))

    first = client.get("/example.txt")
    assert first.headers["cache-control"] == "private"
    second = client.get("/example.txt", headers={"if-none-match": first.headers["etag"]})
    assert second.status_code == 304
    assert second.headers["cache-control"] == "private"


def test_three_visits_reflect_each_identity(tmp_path: Path, test_client_factory: TestClientFactory) -> None:
    """Public thumbnail, authenticated watermark, then a revoked watermark grant."""
    thumbnail = tmp_path / "thumb.png"
    thumbnail.write_bytes(b"PNG-DATA" * 4)
    watermark = tmp_path / "thumb-watermark.png"
    watermark.write_bytes(b"PNG-DATA-WATERMARK" * 2)

    permissions = {"alice": True}

    async def watermarked(request):
        if not permissions["alice"]:
            raise HTTPException(status_code=403)
        return FileResponse(watermark, cache_control=CacheControl.NO_STORE)

    app = Starlette(
        routes=[
            Mount("/public", app=StaticFiles(directory=tmp_path)),
            Route("/watermark/thumb.png", watermarked, cache_control=CacheControl.NO_STORE),
        ]
    )
    client = test_client_factory(app)

    # First visit: the approved public thumbnail is cacheable and has its own ETag.
    public_response = client.get("/public/thumb.png")
    assert public_response.status_code == 200
    assert "cache-control" not in public_response.headers
    public_etag = public_response.headers["etag"]

    # Second visit: the public ETag does not validate the no-store watermark variant.
    watermark_response = client.get("/watermark/thumb.png", headers={"if-none-match": public_etag})
    assert watermark_response.status_code == 200
    assert watermark_response.headers["cache-control"] == "no-store"
    assert watermark_response.headers["etag"] != public_etag

    # Third visit: the permission is revoked and the variant stays uncacheable.
    permissions["alice"] = False
    revoked = client.get("/watermark/thumb.png", headers={"if-none-match": watermark_response.headers["etag"]})
    assert revoked.status_code == 403
    assert revoked.headers["cache-control"] == "no-store"
