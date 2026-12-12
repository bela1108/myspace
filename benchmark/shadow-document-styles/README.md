# Use this fixture from the fixed application checkout

Upstream project: https://github.com/pallets/flask

Initial application snapshot: https://github.com/bela1108/myspace/commit/6337bf1a3fb443720acd96586fbdcdfa9d400749

From the root of the application checkout, copy this directory to `benchmark/shadow-document-styles`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave07-fixtures
git archive FETCH_HEAD benchmark/shadow-document-styles | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Common styles for proof swatches and a separate frame

This fixture uses Flask at `49943b5a94413a530761350f04e896f76e8d620e` and Vite 7.2.2. Flask serves one emitted common CSS asset and a same-origin proof iframe. The browser creates three Shadow DOM swatches in the main document and two in the proof frame. Each starts with a distinct paper color.

Run from the fixed Flask checkout with this fixture under `benchmark/shadow-document-styles`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
(
  cd benchmark/shadow-document-styles
  npm install --no-audit --no-fund
  node build.mjs
)
FLASK_SOURCE="$PWD/src" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/shadow-document-styles/browser.mjs
```

Use Chrome and Node 22 or newer. Set `DS_CHROME` to choose another executable. The browser reports actual CSS requests, native stylesheet replacements in each Document, adoption errors and computed colors, borders and font weight. It then changes just the first swatch's paper color and samples all five cards again.
