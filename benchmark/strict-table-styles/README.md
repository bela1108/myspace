# Use this fixture from the fixed application checkout

Upstream project: https://github.com/lepture/mistune

Initial application snapshot: https://github.com/bela1108/myspace/commit/485a7c85a79ed8e2deb16d6d65209491d93506f3

From the root of the application checkout, copy this directory to `benchmark/strict-table-styles`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave07-fixtures
git archive FETCH_HEAD benchmark/strict-table-styles | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Mistune table alignment publication

Use the pinned Mistune checkout with Python 3.11 or later.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python benchmark/strict-table-styles/table_lab.py
```

Open the printed loopback URL with `/reference`, `/strict`, `/reordered`, and `/short`. The reference allows native inline table alignment, while the other three use a publication policy that disallows style attributes. The output includes three 180-row tables, one in a quote, two sharing an alignment scheme, and a short document with a fenced literal. Inspect headers and cells with Chromium and use `/audit` for exact generated HTML and CSS sizes.
