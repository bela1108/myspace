# Use this fixture from the fixed application checkout

Upstream project: https://github.com/mozilla/bleach

Initial application snapshot: https://github.com/bela1108/myspace/commit/cd5bb9e7ba6a47a5bef4d83bbe9befef80f80667

From the root of the application checkout, copy this directory to `benchmark/published-select-badges`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave10-fixtures
git archive FETCH_HEAD benchmark/published-select-badges | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Catalogue selector fixture

Install the Bleach checkout, or make it available through `PYTHONPATH` with
its webencodings dependency. From this directory run

```sh
python3 -m pip install -e ../..
PYTHONPATH=../.. python3 catalogue_select_baseline.py --output /tmp/catalogue-select
```

Open the `/garden.html` and `/harbour.html` routes in Chromium. The
first selector comes from the supplied catalogue fragment. The second
one is the existing plain pickup field. Use DevTools to inspect the
published controls and actual native form values.
