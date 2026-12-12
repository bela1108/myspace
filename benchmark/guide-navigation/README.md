# Use this fixture from the fixed application checkout

Upstream project: https://github.com/aio-libs/aiohttp

Initial application snapshot: https://github.com/bela1108/myspace/commit/a5f1cdd6b8179c61de6d8a43f35d12559599db04

From the root of the application checkout, copy this directory to `benchmark/guide-navigation`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave04-fixtures
git archive FETCH_HEAD benchmark/guide-navigation | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Guide navigation preload fixture

This fixture serves a Vite-built service worker and a small guide through aiohttp at `9817ce7bff72e60da36e67a2f6f7f88ca16b1790`. The frozen browser-side policy request is a test barrier. The harness checks whether the real guide request can arrive while the worker is waiting at that barrier.

Run from the pinned aiohttp checkout with this directory copied to `benchmark/guide-navigation`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install 'aiohappyeyeballs==2.7.1' 'aiosignal==1.4.0' 'attrs==26.1.0' 'frozenlist==1.8.0' 'multidict==6.7.1' 'propcache==0.5.4' 'yarl==1.25.1' 'typing-extensions==4.16.0'
(
  cd benchmark/guide-navigation
  npm install --no-audit --no-fund
  node build.mjs
)
AIOHTTP_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/guide-navigation/browser.mjs
```

Use Chrome and Node 22 or later. Set `DS_CHROME` for an explicit browser executable. Chrome first installs and activates the worker on a loopback origin and then navigates to the guide. Three paths exercise an online document, an upstream 503, and a dropped connection. The output records document requests that reached the server before and after opening the barrier, their Navigation Preload headers, and the final visible text.
