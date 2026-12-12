# Use this fixture from the fixed application checkout

Upstream project: https://github.com/fonttools/fonttools

Initial application snapshot: https://github.com/bela1108/myspace/commit/6dc9d0e68a7cc14d7a208d8472ffe5399c2e920d

From the root of the application checkout, copy this directory to `benchmark/catalogue-glyph-pairs`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave10-fixtures
git archive FETCH_HEAD benchmark/catalogue-glyph-pairs | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Catalogue glyph variation fixture

Run this from the FontTools checkout.

```sh
PYTHONPATH=../../Lib python3 variation_pairs_baseline.py --output /tmp/variation-catalogue --edition 0
```

Open the reported local page. The font is synthetic and requires no
download. The script reports its output bytes, glyph count and variation
record count. Use `--edition 1` with a fresh directory to change which
pairs the catalogue calls for. The page exposes sample strings for the
plain, requested, and unrequested cases.
