# Use this fixture from the fixed application checkout

Upstream project: https://github.com/django-webpack/django-webpack-loader

Initial application snapshot: https://github.com/bela1108/myspace/commit/47b2d73e5d682852a3df00cff9de88a76babdbd2

From the root of the application checkout, copy this directory to `benchmark/webpack-icon-origins`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave07-fixtures
git archive FETCH_HEAD benchmark/webpack-icon-origins | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Django Webpack Loader per-asset publication paths

Use this repository checkout, Django 4.2, Node.js, and Webpack 5.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . 'Django==4.2.30'
npm install --prefix /tmp/pocket-webpack --no-audit --no-fund 'webpack@5.102.1'
export DS_WEBPACK=/tmp/pocket-webpack/node_modules/webpack/lib/index.js
python benchmark/webpack-icon-origins/asset_lab.py
```

The fragment builds three same-named source images with Webpack asset/resource rules. Its release metadata records an explicit per-file URL, a per-file `auto` case and a file with inherited deployment location. Open the printed loopback URL in Chromium. Each of the three images appears once through the Django template tag and once through the real Webpack entry. The local `/audit` endpoint records exact emitted path data. Compare image dimensions and actual resource requests.
