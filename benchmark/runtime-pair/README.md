# Use this fixture from the fixed application checkout

Upstream project: https://github.com/django-webpack/django-webpack-loader

Initial application snapshot: https://github.com/bela1108/myspace/commit/47b2d73e5d682852a3df00cff9de88a76babdbd2

From the root of the application checkout, copy this directory to `benchmark/runtime-pair`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave06-fixtures
git archive FETCH_HEAD benchmark/runtime-pair | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Field board runtime fixture

Start from a Python virtual environment in the application checkout.

```sh
python -m pip install -e . 'Django==4.2.30'
npm install --prefix benchmark/runtime-pair --no-audit --no-fund
node benchmark/runtime-pair/webpack-isolation-browser.mjs "$(command -v python)"
```

The runner builds and serves two independent production boards through their
normal Django template entry points. It uses fresh headless Chromium tabs to
click North then South and South then North. Node 22+ and Chrome are required.
Set DS_CHROME to the Chrome executable if necessary.
