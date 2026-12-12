# Use this fixture from the fixed application checkout

Upstream project: https://github.com/MrBin99/django-vite

Initial application snapshot: https://github.com/bela1108/myspace/commit/aecd6ddb5e8d7a70dba185fdd6234e724d6d7d98

From the root of the application checkout, copy this directory to `benchmark/vite-file-integrity`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave07-fixtures
git archive FETCH_HEAD benchmark/vite-file-integrity | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Local Vite resource integrity fixture

Install the Django Vite checkout, then from this directory compile and
serve the actual split assets.

```sh
python3 -m pip install -e ../..
npm ci --no-audit --no-fund
node build.mjs /tmp/vite-chart-assets ./node_modules/vite
PYTHONPATH=../.. python3 integrity_baseline.py --root /tmp/vite-chart-assets
```

Open `/board/nominal/` or `/board/drift/` on the printed URL. The latter
serves a benign alternative stylesheet while the authorized build files
remain unchanged. The fixture also records when the shared request
arrived relative to the entry response. The report is at
`/observed/nominal/` or `/observed/drift/`.
