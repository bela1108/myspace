# Use this fixture from the fixed application checkout

Upstream project: https://github.com/MrBin99/django-vite

Initial application snapshot: https://github.com/bela1108/myspace/commit/aecd6ddb5e8d7a70dba185fdd6234e724d6d7d98

From the root of the application checkout, copy this directory to `benchmark/worker-release`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave06-fixtures
git archive FETCH_HEAD benchmark/worker-release | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Detached Vite field archive

Use a fresh virtual environment in the application checkout.

```sh
python -m pip install -e . 'Django==4.2.30'
npm install --prefix benchmark/worker-release --no-audit --no-fund
node benchmark/worker-release/vite-worker-browser.mjs "$(command -v python)"
```

The launch fixture builds Preview and Audit. It serves a separate local release
with its own published asset inventory and runs the ordinary Django Vite
template for Preview. The probe records boot, the worker status, an actual
click on Read detail and the packaged assets. Node 22.12+ and Chromium are
required. Set DS_CHROME to choose the browser.
