# Use this fixture from the fixed application checkout

Upstream project: https://github.com/aio-libs/aiohttp

Initial application snapshot: https://github.com/bela1108/myspace/commit/a5f1cdd6b8179c61de6d8a43f35d12559599db04

From the root of the application checkout, copy this directory to `benchmark/preview-leases`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave06-fixtures
git archive FETCH_HEAD benchmark/preview-leases | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Proof preview and queued export

The fixture uses aiohttp at `9817ce7bff72e60da36e67a2f6f7f88ca16b1790` to serve eight generated PNG proof sheets and a Vite-built viewer. The active preview and queued export refer to browser object URLs. The probe queues the first sheet for export, switches through the seven remaining previews, and saves the queued first sheet.

Run from the fixed aiohttp checkout with the fixture under `benchmark/preview-leases`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install 'aiohappyeyeballs==2.7.1' 'aiosignal==1.4.0' 'attrs==26.1.0' 'frozenlist==1.8.0' 'multidict==6.7.1' 'propcache==0.5.4' 'yarl==1.25.1' 'typing-extensions==4.16.0'
(
  cd benchmark/preview-leases
  npm install --no-audit --no-fund
  node build.mjs
)
AIOHTTP_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/preview-leases/browser.mjs
```

Use Node 22 or newer and Chrome. Set `DS_CHROME` to choose a browser executable. The harness enumerates the previously created preview URLs that Chrome can still read and counts their available payload bytes. It verifies the actual Chromium download against aiohttp's expected SHA-256 and removes the temporary download directory.
