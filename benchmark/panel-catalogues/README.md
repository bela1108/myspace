# Use this fixture from the fixed application checkout

Upstream project: https://github.com/django/django

Initial application snapshot: https://github.com/bela1108/myspace/commit/d6b81215f6bc23372ee75de5983f1663ef324e23

From the root of the application checkout, copy this directory to `benchmark/panel-catalogues`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave09-fixtures
git archive FETCH_HEAD benchmark/panel-catalogues | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# German translation scopes for dashboard panels

From the Django application checkout, use a fresh virtual environment.

```sh
python -m pip install -e .
node benchmark/panel-catalogues/catalog-panels-browser.mjs "$(command -v python)"
```

The fixture generates ordinary GNU MO files for three small test apps and
serves the native JavaScriptCatalog endpoints. The CDP runner selects both
panels in opposite orders and observes both labels when they are redrawn.
The run counts the native catalogue bodies in cold Chromium. It needs
Python 3.12+, Node 22+ and a Chrome executable selected by DS_CHROME if
not in the default macOS location.
