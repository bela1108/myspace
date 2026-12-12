# Use this fixture from the fixed application checkout

Upstream project: https://github.com/Kludex/starlette

Initial application snapshot: https://github.com/bela1108/myspace/commit/4c36070df598d60f16d107c4a4949f925d66af83

From the root of the application checkout, copy this directory to `benchmark/proof-file-editions`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave09-fixtures
git archive FETCH_HEAD benchmark/proof-file-editions | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Proof comparison result publication

This fixture uses Starlette at `f921737aae354097d45aa95d3fbad0c1b2af0447` with native routing and FileResponse. The Vite-built comparator generates two independent proof results with two JSON artifacts each. A test gate holds each run after its first artifact has been written.

Run from the pinned Starlette checkout with this fixture under `benchmark/proof-file-editions`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'uvicorn==0.54.0'
(
  cd benchmark/proof-file-editions
  npm install --no-audit --no-fund
  node build.mjs
)
STARLETTE_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/proof-file-editions/browser.mjs
```

Use Node 22 or newer and Chrome. Set `DS_CHROME` for an explicit browser path. The comparator opens the first proof's overview, replaces the active proof by generating a second result, and then reads the remaining three artifacts. The harness also checks whether an actual public HEAD can see any artifact from the newly staged run while the run is incomplete.
