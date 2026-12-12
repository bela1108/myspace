# Litestar document renderer fixture

Run from a Litestar checkout that includes this directory under `benchmark/`. The fixture uses Python 3.11 or later, Uvicorn, the packages declared by Litestar, and the production browser assets published for Swagger UI 5.35.0 and ReDoc 3.1.0. The generated catalogues use no database. npm and tar are needed for fetching and unpacking the two pinned distributions once. The fixture serves the assets locally.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . uvicorn
export DS_DOCS_ASSETS="$(mktemp -d)"
npm pack --pack-destination "$DS_DOCS_ASSETS" swagger-ui-dist@5.35.0 redoc@3.1.0
mkdir -p "$DS_DOCS_ASSETS/swagger" "$DS_DOCS_ASSETS/redoc"
tar -xzf "$DS_DOCS_ASSETS/swagger-ui-dist-5.35.0.tgz" -C "$DS_DOCS_ASSETS/swagger" --strip-components=1
tar -xzf "$DS_DOCS_ASSETS/redoc-3.1.0.tgz" -C "$DS_DOCS_ASSETS/redoc" --strip-components=1
python benchmark/catalog.py
```

The process prints its loopback URL. Append these paths to test the native renderers.

- Large Swagger `/ops/thermal/reference/explorer#/Samples/Station24`
- Large ReDoc `/ops/thermal/reference/manual#tag/Samples/operation/Station24`
- Small Swagger `/field/calibration/reference/swagger#/Samples/Station01`
- Small ReDoc `/field/calibration/reference/redoc#tag/Samples/operation/Station01`

Both applications expose their normal `/reference/openapi.json` route. `/audit` shows the response body byte counts and request start timestamps observed at the server. Clear the browser cache before trying the large catalogue for the first time. Keep the cache enabled when switching renderers and opening the small catalogue.
