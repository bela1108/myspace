# Use this fixture from the fixed application checkout

Upstream project: https://github.com/Kludex/starlette

Initial application snapshot: https://github.com/bela1108/myspace/commit/4c36070df598d60f16d107c4a4949f925d66af83

From the root of the application checkout, copy this directory to `benchmark/stream-fanout`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave05-fixtures
git archive FETCH_HEAD benchmark/stream-fanout | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Workshop references with a preview and IndexedDB archive

This fixture uses Starlette at `f921737aae354097d45aa95d3fbad0c1b2af0447`, its native StreamingResponse, and a Vite-built Chromium frontend. One loopback Fetch provides 56 generated reference records, each 64 KiB. One browser consumer renders a progress count. The other writes each record to native IndexedDB. The Chrome harness initially holds archive writes while the source and preview can make progress.

Run from the pinned Starlette checkout with the fixture under `benchmark/stream-fanout`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'uvicorn==0.54.0'
(
  cd benchmark/stream-fanout
  npm install --no-audit --no-fund
  node build.mjs
)
STARLETTE_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/stream-fanout/browser.mjs
```

Use Chrome and Node 22 or newer. Set `DS_CHROME` for an explicit executable. The output records preview and archive progress before the gate opens, the peak number of records emitted by the application stream and still awaiting archival, and whether the final SHA-256 lists for both paths equal the Python generator's reference.
