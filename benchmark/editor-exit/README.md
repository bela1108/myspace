# Use this fixture from the fixed application checkout

Upstream project: https://github.com/pallets/flask

Initial application snapshot: https://github.com/bela1108/myspace/commit/6337bf1a3fb443720acd96586fbdcdfa9d400749

From the root of the application checkout, copy this directory to `benchmark/editor-exit`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave05-fixtures
git archive FETCH_HEAD benchmark/editor-exit | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Proof editor save on navigation

This fixture runs Flask's native template and typed JSON request handlers at commit `49943b5a94413a530761350f04e896f76e8d620e`. It serves a Vite-built editor with a temporary SQLite store for generated proof notes. Ordinary editing and a subsequent same-tab link navigation use an ephemeral loopback origin.

Run from the pinned Flask checkout with this fixture under `benchmark/editor-exit`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
(
  cd benchmark/editor-exit
  npm install --no-audit --no-fund
  node build.mjs
)
FLASK_SOURCE="$PWD/src" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/editor-exit/browser.mjs
```

Use current Chrome and Node 22 or later. Set `DS_CHROME` to specify a browser executable. The browser makes 27 input edits on 24 fields, including three final changes to earlier notes. It follows the Return to jobs link and checks each saved note's latest revision and SHA-256 digest, along with Flask's request count and the size of any requests dispatched during navigation.
