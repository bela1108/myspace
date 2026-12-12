# Starlette calibration session streaming fixture

The loopback app uses Starlette at `f921737aae354097d45aa95d3fbad0c1b2af0447`, originally mirrored from `https://github.com/Kludex/starlette`. The browser opens a Vite-built frontend entry in a streamed HTML document. The app releases a heading and entry script, then 900 visible records and then the remaining 900 records across two 320 ms pauses. Synthetic data is deterministic.

Run from a checkout. Replace `benchmark` with the inherited fixture directory if it is named differently.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'uvicorn==0.54.0' 'anyio==4.16.0'
(
  cd benchmark
  npm install --no-audit --no-fund
  node build.mjs
)
DS_PYTHON="$PWD/.venv/bin/python" node benchmark/starlette-browser.mjs
```

`DS_CHROME` can override the headless Chrome executable. Node 22 or newer is needed for the built-in WebSocket API. The run emits page order and content, gzip-body bytes from the navigation resource timing entry, and two progress booleans. The entry request and an observation of the visible midpoint are checked against the release of successive data groups on the local server's monotonic clock. The browser can fetch the small initial entry and see the midpoint independently of the page's eventual load event. Both events must precede their respective later data release to preserve progress.
