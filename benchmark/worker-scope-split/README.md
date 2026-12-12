# Use this fixture from the fixed application checkout

Upstream project: https://github.com/evansd/whitenoise

Initial application snapshot: https://github.com/bela1108/myspace/commit/b58795b6a6e9d77a2b11f3cff06b1ef6cc89768d

From the root of the application checkout, copy this directory to `benchmark/worker-scope-split`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave08-fixtures
git archive FETCH_HEAD benchmark/worker-scope-split | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# WhiteNoise readers with independent offline pages

Use the pinned WhiteNoise checkout and an installed Node.js with Vite 7.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
npm install --prefix /tmp/reader-vite --no-audit --no-fund 'vite@7.2.2'
export DS_VITE_BIN=/tmp/reader-vite/node_modules/vite/bin/vite.js
python benchmark/worker-scope-split/scope_lab.py
```

The fixture prints a loopback origin. Open `/desk/catalog/` and `/desk/reports/` in the same fresh Chromium profile. The startup result is in `window.installation`. The actual workers are built and served as content-hashed files. After both pages have attempted installation, submit `POST /pause` to simulate the origin returning 503 for navigation. Then open `/desk/catalog/proof`, `/desk/reports/proof` and `/desk/public/proof`. The last route is the unregistered public area. The `/audit` endpoint lists the origin's actual navigation receipts and generated script paths.
