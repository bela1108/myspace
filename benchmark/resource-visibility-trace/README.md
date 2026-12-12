# Use this fixture from the fixed application checkout

Upstream project: https://github.com/aio-libs/aiohttp

Initial application snapshot: https://github.com/bela1108/myspace/commit/a5f1cdd6b8179c61de6d8a43f35d12559599db04

From the root of the application checkout, copy this directory to `benchmark/resource-visibility-trace`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave09-fixtures
git archive FETCH_HEAD benchmark/resource-visibility-trace | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Resource timing labels for a proof viewer

The fixture runs aiohttp at `9817ce7bff72e60da36e67a2f6f7f88ca16b1790` and a Vite-built viewer on two isolated local origins. The resource origin permits the supplied viewer to read the synthetic responses. The browser opens two ordinary document navigations that reuse the same resource URLs and records its own native PerformanceResourceTiming alongside actual origin GETs.

From the pinned aiohttp checkout with this fixture under `benchmark/resource-visibility-trace`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install 'aiohappyeyeballs==2.7.1' 'aiosignal==1.4.0' 'attrs==26.1.0' 'frozenlist==1.8.0' 'multidict==6.7.1' 'propcache==0.5.4' 'yarl==1.25.1' 'typing-extensions==4.16.0'
(
  cd benchmark/resource-visibility-trace
  npm install --no-audit --no-fund
  node build.mjs
)
AIOHTTP_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/resource-visibility-trace/browser.mjs
```

Use Chrome and Node 22 or newer, with `DS_CHROME` if needed. The JSON log captures each response's normal readable body size, observed transfer/encoded/decoded timing data, the viewer label, and origin request counts in the two page visits.
