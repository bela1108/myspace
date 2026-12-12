# Use this fixture from the fixed application checkout

Upstream project: https://github.com/aio-libs/aiohttp

Initial application snapshot: https://github.com/bela1108/myspace/commit/a5f1cdd6b8179c61de6d8a43f35d12559599db04

From the root of the application checkout, copy this directory to `benchmark/eventsource-connection-budget`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave05-fixtures
git archive FETCH_HEAD benchmark/eventsource-connection-budget | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Signal board HTTP/1.1 request scheduling

This fixture uses aiohttp at `9817ce7bff72e60da36e67a2f6f7f88ca16b1790`, its native streaming responses, and a Vite-built dashboard. The temporary HTTP/1.1 origin serves six EventSource indicators and a standard calibration JSON request. The streams publish a first reading and stay open until the harness releases the second reading.

Run from the pinned aiohttp checkout with the fixture under `benchmark/eventsource-connection-budget`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install 'aiohappyeyeballs==2.7.1' 'aiosignal==1.4.0' 'attrs==26.1.0' 'frozenlist==1.8.0' 'multidict==6.7.1' 'propcache==0.5.4' 'yarl==1.25.1' 'typing-extensions==4.16.0'
(
  cd benchmark/eventsource-connection-budget
  npm install --no-audit --no-fund
  node build.mjs
)
AIOHTTP_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/eventsource-connection-budget/browser.mjs
```

Use Chrome and Node 22 or later. Set `DS_CHROME` for an explicit browser executable. After all six panels have an initial reading, the script clicks Read calibration card. It records when the actual GET reaches the aiohttp endpoint, then allows the streams to finish, counts peak concurrent streams and records all final visible values.
