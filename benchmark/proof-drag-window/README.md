# Use this fixture from the fixed application checkout

Upstream project: https://github.com/pallets/flask

Initial application snapshot: https://github.com/bela1108/myspace/commit/6337bf1a3fb443720acd96586fbdcdfa9d400749

From the root of the application checkout, copy this directory to `benchmark/proof-drag-window`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave10-fixtures
git archive FETCH_HEAD benchmark/proof-drag-window | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Native proof-card drag and drop

This fixture uses Flask at `49943b5a94413a530761350f04e896f76e8d620e` and Vite 7.2.2. Seven synthetic proofs are offered on an ephemeral loopback page. The browser uses genuine native DOM drag-and-drop with a separate landing area.

Run from the pinned Flask checkout with the fixture under `benchmark/proof-drag-window`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
(
  cd benchmark/proof-drag-window
  npm install --no-audit --no-fund
  node build.mjs
)
FLASK_SOURCE="$PWD/src" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/proof-drag-window/browser.mjs
```

Use Node 22 or newer and Chrome, with `DS_CHROME` for a nondefault executable. The probe creates a real Chromium drag with CDP mouse input, captures the browser-generated DataTransfer items, then completes the drop using those items. The output checks the selected proof digest, rendered label and actual sent application body bytes before and after the drag.
