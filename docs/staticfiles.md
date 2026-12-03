
Starlette also includes a `StaticFiles` class for serving files in a given directory:

### StaticFiles

Signature: `StaticFiles(directory=None, packages=None, html=False, check_dir=True, follow_symlink=False, cache_control=None)`

* `directory` - A string or [os.PathLike][pathlike] denoting a directory path.
* `packages` - A list of strings or list of tuples of strings of python packages.
* `html` - Run in HTML mode. Automatically loads `index.html` for directories if such file exist.
* `check_dir` - Ensure that the directory exists upon instantiation. Defaults to `True`.
* `follow_symlink` - A boolean indicating if symbolic links for files and directories should be followed. Defaults to `False`.
* `cache_control` - An optional `CacheControl` member that classifies every response, including `304` and range responses. Defaults to `None`, which leaves responses unclassified.

You can combine this ASGI application with Starlette's routing to provide
comprehensive static file serving.

```python
from starlette.applications import Starlette
from starlette.routing import Mount
from starlette.staticfiles import StaticFiles


routes = [
    ...
    Mount('/static', app=StaticFiles(directory='static'), name="static"),
]

app = Starlette(routes=routes)
```

Static files will respond with "404 Not found" or "405 Method not allowed"
responses for requests which do not match. In HTML mode if `404.html` file
exists it will be shown as 404 response.

The `packages` option can be used to include "static" directories contained within
a python package. The Python "bootstrap4" package is an example of this.

```python
from starlette.applications import Starlette
from starlette.routing import Mount
from starlette.staticfiles import StaticFiles


routes=[
    ...
    Mount('/static', app=StaticFiles(directory='static', packages=['bootstrap4']), name="static"),
]

app = Starlette(routes=routes)
```

By default `StaticFiles` will look for a `statics` directory in each package,
you can change the default directory by specifying a tuple of strings.

```python
routes=[
    ...
    Mount('/static', app=StaticFiles(packages=[('bootstrap4', 'static')]), name="static"),
]
```

You may prefer to include static files directly inside the "static" directory
rather than using Python packaging to include static files, but it can be useful
for bundling up reusable components.

### Cache classification and conditional requests

Passing `cache_control` marks every response served by the instance with the matching `Cache-Control` header.
The classification is combined with any classification inherited from the surrounding route or mount, and the
stricter of the two always wins.

A classified `FileResponse` builds a variant-specific `ETag`, so the validator of a public file can never be used
to satisfy a conditional request for a private or `no-store` variant. A `no-store` instance never returns a
`304 Not Modified`, forcing every request to be evaluated against the current identity, while `public` and
`private` instances keep supporting conditional requests.

```python
from starlette.cachecontrol import CacheControl
from starlette.staticfiles import StaticFiles


# Approved thumbnails remain publicly cacheable and keep supporting 304 responses.
public_files = StaticFiles(directory="statics")

# Watermarked documents embed personal information and are never stored.
watermarked_files = StaticFiles(directory="watermarked", cache_control=CacheControl.NO_STORE)
```

[pathlike]: https://docs.python.org/3/library/os.html#os.PathLike
