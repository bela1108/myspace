# Use this fixture from the fixed application checkout

Upstream project: https://github.com/pallets/flask

Initial application snapshot: https://github.com/bela1108/myspace/commit/6337bf1a3fb443720acd96586fbdcdfa9d400749

From the root of the application checkout, copy this directory to `benchmark/workprint-picture`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave04-fixtures
git archive FETCH_HEAD benchmark/workprint-picture | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Workprint picture preload probe

The fixture uses Flask's native streaming template renderer at commit `49943b5a94413a530761350f04e896f76e8d620e`. It builds four generated PNG variants as fingerprinted Vite assets. The browser opens the streamed workprint shell, lets it discover the picture resources, and releases the rest of the template after recording the first-stage requests.

From the pinned Flask checkout with these files under `benchmark/workprint-picture`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
(
  cd benchmark/workprint-picture
  ../../.venv/bin/python make-pictures.py
  npm install --no-audit --no-fund
  node build.mjs
)
FLASK_SOURCE="$PWD/src" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/workprint-picture/browser.mjs
```

Use Chrome and Node 22 or newer. Set `DS_CHROME` for an explicit executable. Four cold browser sessions cover two viewport widths and two device pixel ratios. The JSON output identifies early resource requests, final image URL and pixel sample, and all transferred image responses.
