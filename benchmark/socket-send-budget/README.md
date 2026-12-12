# Use this fixture from the fixed application checkout

Upstream project: https://github.com/aio-libs/aiohttp

Initial application snapshot: https://github.com/bela1108/myspace/commit/a5f1cdd6b8179c61de6d8a43f35d12559599db04

From the root of the application checkout, copy this directory to `benchmark/socket-send-budget`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave08-fixtures
git archive FETCH_HEAD benchmark/socket-send-budget | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Outbound preview and review records

This fixture uses aiohttp at `9817ce7bff72e60da36e67a2f6f7f88ca16b1790`, native WebSocketResponse and a Vite-built client. A burst models two panels' repeated local preview positions together with three separate review notes. aiohttp returns authoritative digests for the notes and the latest preview in each pane.

Run from the fixed aiohttp checkout with this fixture under `benchmark/socket-send-budget`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install 'aiohappyeyeballs==2.7.1' 'aiosignal==1.4.0' 'attrs==26.1.0' 'frozenlist==1.8.0' 'multidict==6.7.1' 'propcache==0.5.4' 'yarl==1.25.1' 'typing-extensions==4.16.0'
(
  cd benchmark/socket-send-budget
  npm install --no-audit --no-fund
  node build.mjs
)
AIOHTTP_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/socket-send-budget/browser.mjs
```

Use Node 22 or newer and Chrome, with `DS_CHROME` to specify an executable. The browser opens an ordinary socket and submits the marks. Output includes real WebSocket bufferedAmount measurements, application payload bytes received by aiohttp, and checks for the three ordered note digests and both latest preview digests.
