# Use this fixture from the fixed application checkout

Upstream project: https://github.com/MrBin99/django-vite

Initial application snapshot: https://github.com/bela1108/myspace/commit/aecd6ddb5e8d7a70dba185fdd6234e724d6d7d98

From the root of the application checkout, copy this directory to `benchmark/importmap-lazy-scopes`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave08-fixtures
git archive FETCH_HEAD benchmark/importmap-lazy-scopes | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Import map catalogue fixture

Install this Django Vite checkout, then build and serve the two local
widgets from this directory.

```sh
python3 -m pip install -e ../..
npm ci --no-audit --no-fund
node build.mjs /tmp/scoped-cards ./node_modules/vite
PYTHONPATH=../.. python3 scoped_cards_baseline.py --root /tmp/scoped-cards
```

Open the printed loopback URL. The two built entries use one shared
runtime. Click Inspect to see the separately built inspector. All of
the frontend packages and labels are local synthetic fixtures.
