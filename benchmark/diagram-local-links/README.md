# Use this fixture from the fixed application checkout

Upstream project: https://github.com/sphinx-doc/sphinx

Initial application snapshot: https://github.com/bela1108/myspace/commit/c9fa28ffd09fd2ca141007979594cb8817ae35cf

From the root of the application checkout, copy this directory to `benchmark/diagram-local-links`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave08-fixtures
git archive FETCH_HEAD benchmark/diagram-local-links | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Calibration atlas diagram builds

From the pinned Sphinx checkout, use Python 3.13 and an activated environment.

```sh
python -m pip install -e .
npm ci --prefix benchmark/diagram-local-links --no-audit --no-fund
node benchmark/diagram-local-links/graph-layout-browser.mjs "$(command -v python)"
```

The fixture invokes Sphinx's Graphviz extension using the pinned
Graphviz WASM tool as the local layout command. It publishes eight simple
SVG diagrams and guide links under the loopback site. Chrome follows
each diagram's own link and reports its final anchor and the number
of actual layout engine executions. Set DS_CHROME to select a different
Chrome executable.
