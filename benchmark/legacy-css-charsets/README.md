# Use this fixture from the fixed application checkout

Upstream project: https://github.com/miracle2k/webassets

Initial application snapshot: https://github.com/bela1108/myspace/commit/c0c6669754b4e2fb0fda4f7e1b3905243610f2a6

From the root of the application checkout, copy this directory to `benchmark/legacy-css-charsets`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave09-fixtures
git archive FETCH_HEAD benchmark/legacy-css-charsets | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Mixed-encoding stylesheet fixture

Run this directory against the Webassets checkout.

```sh
PYTHONPATH=../../src python3 charset_baseline.py --output /tmp/encoding-cards --serve
```

The fixture prints the build status and the local preview URL. The
inputs have different declared character encodings and use generated
content. Use `--reverse` to exchange the first two inputs.
