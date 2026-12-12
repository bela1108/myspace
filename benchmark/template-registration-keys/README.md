# Use this fixture from the fixed application checkout

Upstream project: https://github.com/miracle2k/webassets

Initial application snapshot: https://github.com/bela1108/myspace/commit/c0c6669754b4e2fb0fda4f7e1b3905243610f2a6

From the root of the application checkout, copy this directory to `benchmark/template-registration-keys`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave09-fixtures
git archive FETCH_HEAD benchmark/template-registration-keys | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Client template registry fixture

Run this directory against the Webassets checkout.

```sh
PYTHONPATH=../../src python3 registry_baseline.py --output /tmp/catalogue-keys --serve
```

Open the reported local page. Try Charts and Reports in both orders,
and return to the first. The two template bundles remain separate.
The fixture uses the normal Webassets raw-string JST registry mode.
