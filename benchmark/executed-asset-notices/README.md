# Use this fixture from the fixed application checkout

Upstream project: https://github.com/evansd/whitenoise

Initial application snapshot: https://github.com/bela1108/myspace/commit/b58795b6a6e9d77a2b11f3cff06b1ef6cc89768d

From the root of the application checkout, copy this directory to `benchmark/executed-asset-notices`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave07-fixtures
git archive FETCH_HEAD benchmark/executed-asset-notices | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Local catalogue notices fixture

From this directory run the original display against the WhiteNoise
checkout.

```sh
npm ci --no-audit --no-fund
PYTHONPATH=../../src python3 notices_baseline.py --output /tmp/catalogue-notices --serve
```

Open the printed local URL and use both buttons. The local esbuild run
creates an entry and one optional ESM chunk, with external notice text
beside each. All notices are made-up fixtures for testing, and an exact
approval list for them is in the generated offline build directory.
