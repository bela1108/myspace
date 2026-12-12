# Use this fixture from the fixed application checkout

Upstream project: https://github.com/miracle2k/webassets

Initial application snapshot: https://github.com/bela1108/myspace/commit/c0c6669754b4e2fb0fda4f7e1b3905243610f2a6

From the root of the application checkout, copy this directory to `benchmark/bundle-module-origins`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave10-fixtures
git archive FETCH_HEAD benchmark/bundle-module-origins | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Field module fixture

Run from this directory in the Webassets checkout.

```sh
PYTHONPATH=../../src python3 field_modules_baseline.py --output /tmp/field-modules
```

Open the reported local page in Chromium, click the two field buttons,
and inspect each panel's reported module location and its result.
The page exposes the stock or archive selection through each panel's
`data-slot` attribute. Use `--reverse` with a fresh output
directory to change the Webassets module input order.
