# Use this fixture from the fixed application checkout

Upstream project: https://github.com/evansd/whitenoise

Initial application snapshot: https://github.com/bela1108/myspace/commit/b58795b6a6e9d77a2b11f3cff06b1ef6cc89768d

From the root of the application checkout, copy this directory to `benchmark/payload-asset-types`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave08-fixtures
git archive FETCH_HEAD benchmark/payload-asset-types | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Typed catalogue publishing fixture

From this directory build the harmless local modules and run the
WhiteNoise checkout.

```sh
npm ci --no-audit --no-fund
PYTHONPATH=../../src python3 typed_catalogue_baseline.py --output /tmp/typed-catalogue
```

Open the printed loopback URL and press Inspect collection. The
release metadata records the expected type of each ordinary build
artifact. All three assets keep the same basename in their own
directories. Only the published directory is registered with WhiteNoise.
