# Use this fixture from the fixed application checkout

Upstream project: https://github.com/pallets/flask

Initial application snapshot: https://github.com/bela1108/myspace/commit/6337bf1a3fb443720acd96586fbdcdfa9d400749

From the root of the application checkout, copy this directory to `benchmark/archive-head-receipts`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave09-fixtures
git archive FETCH_HEAD benchmark/archive-head-receipts | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Proof-pack HEAD requests

The fixture runs Flask at `49943b5a94413a530761350f04e896f76e8d620e` and its native automatic HEAD handling for GET routes. It offers three synthetic proofs, each as a PNG or a ZIP selected through Accept. The Vite-built desk probes the six representations and then opens one selected archive.

From the pinned Flask checkout with this fixture under `benchmark/archive-head-receipts`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
(
  cd benchmark/archive-head-receipts
  npm install --no-audit --no-fund
  node build.mjs
)
FLASK_SOURCE="$PWD/src" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/archive-head-receipts/browser.mjs
```

Use Chrome and Node 22 or newer. Set `DS_CHROME` for another executable path. The browser measures actual response body sizes, checks representation headers, compares a later GET to the selected HEAD, and reads the native Python generator invocation trace.
