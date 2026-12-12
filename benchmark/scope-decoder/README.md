# Use this fixture from the fixed application checkout

Upstream project: https://github.com/litestar-org/litestar

Initial application snapshot: https://github.com/bela1108/myspace/commit/48d569c9a1fa22959a2bf99cfde0b9b028c3fb24

From the root of the application checkout, copy this directory to `benchmark/scope-decoder`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave05-fixtures
git archive FETCH_HEAD benchmark/scope-decoder | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Litestar instrument scopes fixture

Run from the Litestar checkout with Python 3.11 or later, Node and Vite 7.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . uvicorn wsproto
npm install --prefix benchmark/scope-decoder/vendor --save-exact vite@7.2.2
export DS_VITE_BIN="$PWD/benchmark/scope-decoder/vendor/node_modules/vite/bin/vite.js"
python benchmark/scope-decoder/scope_lab.py
```

The server generates a calibration-table decoder, builds the production Vite output and prints a local URL. Use `/?case=legacy` for one text channel, `/?case=mixed` for a binary and text channel and `/?case=binary` for two independent binary channels in the same page. Each browser connection offers both supported subprotocol names. Litestar selects a subprotocol per channel and sends five readings immediately.

Chrome Network shows the production JavaScript files and the WebSocket messages. The server's `/audit` provides the chosen formats, sent measurements and JavaScript body sizes. The fixture inserts a small delay when serving a separate decoder chunk to exercise the period when frames are arriving but the decoder network request has not completed.
