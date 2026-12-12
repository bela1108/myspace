# Use this fixture from the fixed application checkout

Upstream project: https://github.com/django/django

Initial application snapshot: https://github.com/bela1108/myspace/commit/d6b81215f6bc23372ee75de5983f1663ef324e23

From the root of the application checkout, copy this directory to `benchmark/dependency-media`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave06-fixtures
git archive FETCH_HEAD benchmark/dependency-media | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Widget media build fixture

Install this Django checkout with its runtime dependencies. From this
directory run:

```sh
PYTHONPATH=../.. python3 widget_media_baseline.py --output /tmp/widget-media --serve
```

Open the printed loopback URL. The build shows the normal Django Media
scripts for the two widgets. Both URLs documented in the generated
`release-index.json` serve the same harmless runtime bytes. Add
`--reverse` to exchange the ordering of the widgets.
