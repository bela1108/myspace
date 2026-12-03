
Starlette allows you to install custom exception handlers to deal with
how you return responses when errors or handled exceptions occur.

```python
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse


HTML_404_PAGE = ...
HTML_500_PAGE = ...


async def not_found(request: Request, exc: HTTPException):
    return HTMLResponse(content=HTML_404_PAGE, status_code=exc.status_code)

async def server_error(request: Request, exc: HTTPException):
    return HTMLResponse(content=HTML_500_PAGE, status_code=exc.status_code)


exception_handlers = {
    404: not_found,
    500: server_error
}

app = Starlette(routes=routes, exception_handlers=exception_handlers)
```

If `debug` is enabled and an error occurs, then instead of using the installed
500 handler, Starlette will respond with a traceback response.

```python
app = Starlette(debug=True, routes=routes, exception_handlers=exception_handlers)
```

As well as registering handlers for specific status codes, you can also
register handlers for classes of exceptions.

In particular you might want to override how the built-in `HTTPException` class
is handled. For example, to use JSON style responses:

```python
async def http_exception(request: Request, exc: HTTPException):
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

exception_handlers = {
    HTTPException: http_exception
}
```

The `HTTPException` is also equipped with the `headers` argument. Which allows the propagation
of the headers to the response class:

```python
async def http_exception(request: Request, exc: HTTPException):
    return JSONResponse(
        {"detail": exc.detail},
        status_code=exc.status_code,
        headers=exc.headers
    )
```

You might also want to override how `WebSocketException` is handled:

```python
async def websocket_exception(websocket: WebSocket, exc: WebSocketException):
    await websocket.close(code=1008)

exception_handlers = {
    WebSocketException: websocket_exception
}
```

## Errors and handled exceptions

It is important to differentiate between handled exceptions and errors.

Handled exceptions do not represent error cases. They are coerced into appropriate
HTTP responses, which are then sent through the standard middleware stack. By default
the `HTTPException` class is used to manage any handled exceptions.

Errors are any other exception that occurs within the application. These cases
should bubble through the entire middleware stack as exceptions. Any error
logging middleware should ensure that it re-raises the exception all the
way up to the server.

In practical terms, the error handled used is `exception_handler[500]` or `exception_handler[Exception]`.
Both keys `500` and `Exception` can be used. See below:

```python
async def handle_error(request: Request, exc: HTTPException):
    # Perform some logic
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

exception_handlers = {
    Exception: handle_error  # or "500: handle_error"
}
```

It's important to notice that in case a [`BackgroundTask`](background.md) raises an exception,
it will be handled by the `handle_error` function, but at that point, the response was already sent. In other words,
the response created by `handle_error` will be discarded. In case the error happens before the response was sent, then
it will use the response object - in the above example, the returned `JSONResponse`.

In order to deal with this behaviour correctly, the middleware stack of a
`Starlette` application is configured like this:

* `ServerErrorMiddleware` - Returns 500 responses when server errors occur.
* Installed middleware
* `ExceptionMiddleware` - Deals with handled exceptions, and returns responses.
* Router
* Endpoints

### Nested applications and disclosure boundaries

Each `Starlette` application is an error disclosure boundary. An application only renders
debug tracebacks when its own `debug` setting allows it and every enclosing application on
the request path also allows them. A mounted development tool can therefore keep tracebacks
for local development, while a public wrapper still returns its own safe 500 response for
errors raised deep inside the mount.

When an error escapes a mounted application, the mounted application re-raises without
committing its own error response. Only the outermost error boundary sends the response,
preferring its installed 500 handler over handlers configured deeper in the stack. A public
boundary never delegates to a mounted handler: it uses its own 500 handler, or the default
safe 500 response when none is configured. A debug boundary may use an outer mounted handler
if it has no handler of its own.

```python
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Mount, Route


async def boom(request):
    raise RuntimeError("local-only detail")


async def public_error(request, exc):
    return PlainTextResponse("Internal Server Error", status_code=500)


tool = Starlette(debug=True, routes=[Route("/boom", boom)])
middle = Starlette(debug=True, routes=[Mount("/tool", tool)])

# This wrapper is public, so the inner debug setting cannot disclose details.
app = Starlette(
    debug=False,
    routes=[Mount("/api", middle)],
    exception_handlers={Exception: public_error},
)
```

Unhandled errors are also written to the `starlette.middleware.errors` logger. Each record
contains the request correlation ID and the exception class, but never the exception message
or traceback. The correlation ID is read from `X-Request-ID`, `X-Correlation-ID`, `X-Trace-ID`,
`scope["correlation_id"]`, `scope["request_id"]`, or request state, and is generated when
none is present. The ID may be sanitized before it is logged, and is exposed to downstream
middleware as `scope["correlation_id"]` and `scope["request_id"]` when those keys are absent.

If the response has already started, including when a background task fails after the response
body was sent, the boundary still logs the error and runs the configured error handler, but
the handler's response is discarded. A second error page is never appended to bytes that have
already been sent.

## HTTPException

The `HTTPException` class provides a base class that you can use for any handled exceptions.
The `ExceptionMiddleware` implementation defaults to returning plain-text HTTP responses for any `HTTPException`.

* `HTTPException(status_code, detail=None, headers=None)`

When `detail` is not provided, it defaults to the standard phrase for the status code. If no standard phrase exists,
it defaults to an empty string.

You should only raise `HTTPException` inside routing or endpoints.
Middleware classes should instead just return appropriate responses directly.

You can use an `HTTPException` on a WebSocket endpoint. In case it's raised before `websocket.accept()`
the connection is not upgraded to a WebSocket connection, and the proper HTTP response is returned.

```python
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.routing import WebSocketRoute
from starlette.websockets import WebSocket


async def websocket_endpoint(websocket: WebSocket):
    raise HTTPException(status_code=400, detail="Bad request")


app = Starlette(routes=[WebSocketRoute("/ws", websocket_endpoint)])
```

## WebSocketException

You can use the `WebSocketException` class to raise errors inside of WebSocket endpoints.

* `WebSocketException(code, reason=None)`

You can set any code valid as defined [in the specification](https://tools.ietf.org/html/rfc6455#section-7.4.1).
