# Use this fixture from the fixed application checkout

Upstream project: https://github.com/evansd/whitenoise

Initial application snapshot: https://github.com/bela1108/myspace/commit/b58795b6a6e9d77a2b11f3cff06b1ef6cc89768d

From the root of the application checkout, copy this directory to `benchmark/worker-isolation-modes`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave06-fixtures
git archive FETCH_HEAD benchmark/worker-isolation-modes | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# WhiteNoise workbench and preview

Run from WhiteNoise with Python 3.11 or later, Node and Vite 7.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
npm install --prefix benchmark/worker-isolation-modes/vendor --save-exact vite@7.2.2
export DS_VITE_BIN="$PWD/benchmark/worker-isolation-modes/vendor/node_modules/vite/bin/vite.js"
python benchmark/worker-isolation-modes/worker_lab.py
```

The fixture builds a real Vite release and serves its generated documents, entry and two module Workers through native WhiteNoise. It starts two loopback origins, `url` and `partner`, printed on startup. No data or services outside the fixture are used.

- Open `url/studio` as a top-level workbench. It redirects to its built document.
- Open `url/preview` as a plain preview.
- Open the printed partner origin to see that preview in its normal iframe.

The status in `window.runState` records the document and Worker contexts, computation result and returned array bytes. The partner page displays the iframe and stores its result in `window.preview`. The preview also loads a benign badge served by the partner. The app origin's `/audit` lists the exact Vite role URLs from the build manifest.
