
Starlette includes support for HTTP/2 and HTTP/3 server push, making it
possible to push resources to the client to speed up page load times.

### `Request.send_push_promise`

Used to initiate a server push for a resource. If server push is not available
this method does nothing.

Signature: `send_push_promise(path)`

* `path` - A string denoting the path of the resource.

```python
from starlette.applications import Starlette
from starlette.responses import HTMLResponse
from starlette.routing import Route, Mount
from starlette.staticfiles import StaticFiles


async def homepage(request):
    """
    Homepage which uses server push to deliver the stylesheet.
    """
    await request.send_push_promise("/static/style.css")
    return HTMLResponse(
        '<html><head><link rel="stylesheet" href="/static/style.css"/></head></html>'
    )

routes = [
    Route("/", endpoint=homepage),
    Mount("/static", StaticFiles(directory="static"), name="static")
]

app = Starlette(routes=routes)
```

### `PushPromiseMiddleware`

Use this middleware when an endpoint registers a push promise before the final
response headers are known. The middleware keeps those promises in the current
request until it receives `http.response.start`, then sends them before the
main document headers.

The middleware only applies this behavior when the ASGI server advertises the
`http.response.push` extension. Without that extension, requests and responses
pass through unchanged.

Promises for paths listed in `public_paths` are always delivered. Other paths
are delivered only when the final main document has a private `Cache-Control`
header, so a response that becomes a public error page cannot reveal an
internal preview path.

```python
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.push import PushPromiseMiddleware
from starlette.routing import Route


async def homepage(request):
    await request.send_push_promise("/static/style.css")


app = Starlette(
    routes=[Route("/", homepage)],
    middleware=[Middleware(PushPromiseMiddleware)],
)
```

The default public path prefix is `/static`. Pass `public_paths` to configure
additional paths, such as `/assets` or a CDN mount.

```python
middleware = [
    Middleware(PushPromiseMiddleware, public_paths=["/static", "/assets", "/cdn"])
]
```
