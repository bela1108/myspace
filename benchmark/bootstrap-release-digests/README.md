# Use this fixture from the fixed application checkout

Upstream project: https://github.com/django/django

Initial application snapshot: https://github.com/bela1108/myspace/commit/d6b81215f6bc23372ee75de5983f1663ef324e23

From the root of the application checkout, copy this directory to `benchmark/bootstrap-release-digests`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave07-fixtures
git archive FETCH_HEAD benchmark/bootstrap-release-digests | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Local board CSP release fixture

Install this Django checkout and run the locked esbuild fixture from
this directory.

```sh
npm ci --no-audit --no-fund
PYTHONPATH=../.. python3 board_baseline.py --output /tmp/csp-board
```

Visit `/board/gallery/` and `/board/studio/` on the printed loopback
origin. Django's native CSP middleware sets the response policy.
The two profiles are built from separate ordinary TypeScript files.
The annotation and JSON data are harmless built-in test controls.
