# Use this fixture from the fixed application checkout

Upstream project: https://github.com/Kludex/starlette

Initial application snapshot: https://github.com/bela1108/myspace/commit/4c36070df598d60f16d107c4a4949f925d66af83

From the root of the application checkout, copy this directory to `benchmark/offline-packing`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave06-fixtures
git archive FETCH_HEAD benchmark/offline-packing | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Packing review across two offline tabs

This fixture uses Starlette at `f921737aae354097d45aa95d3fbad0c1b2af0447` and a Vite-built editor. Chrome tabs from the same profile keep durable field edits in native IndexedDB. The local Starlette API exposes an edition number and an idempotent queue submission endpoint.

Run from the pinned Starlette checkout with this fixture under `benchmark/offline-packing`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'uvicorn==0.54.0'
(
  cd benchmark/offline-packing
  npm install --no-audit --no-fund
  node build.mjs
)
STARLETTE_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/offline-packing/browser.mjs
```

Use Chrome and Node 22 or newer. Set `DS_CHROME` to specify another executable. The harness verifies both tabs' actual offline Fetch failures, edits different lane fields through the open pages, changes a distinct review field on the server, and lets both tabs synchronize after the connection returns. It reports database queue contents, actual write requests, and visible values from each tab.
