# Use this fixture from the fixed application checkout

Upstream project: https://github.com/sphinx-doc/sphinx

Initial application snapshot: https://github.com/bela1108/myspace/commit/c9fa28ffd09fd2ca141007979594cb8817ae35cf

From the root of the application checkout, copy this directory to `benchmark/inventory-edition-links`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave10-fixtures
git archive FETCH_HEAD benchmark/inventory-edition-links | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Edition-aware desk manual links

Use the pinned Sphinx checkout. The fixture builds local inventories via
Sphinx and hosts them from loopback, so it needs no public documentation
or inventory downloads.

```sh
python -m pip install -e .
node benchmark/inventory-edition-links/inventory-preview-browser.mjs "$(command -v python)"
```

Node 22 or later and Chromium are needed. Set DS_CHROME if Chrome is
installed outside the default macOS location. The browser presses real
links in all six pages and reports hostname-local document paths and
target anchors. The fixture counts actual inventory GETs during the
guide build. The desk pages have normal docinfo with an Edition value.
