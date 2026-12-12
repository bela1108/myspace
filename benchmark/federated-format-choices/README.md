# Use this fixture from the fixed application checkout

Upstream project: https://github.com/django-webpack/django-webpack-loader

Initial application snapshot: https://github.com/bela1108/myspace/commit/47b2d73e5d682852a3df00cff9de88a76babdbd2

From the root of the application checkout, copy this directory to `benchmark/federated-format-choices`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave10-fixtures
git archive FETCH_HEAD benchmark/federated-format-choices | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Federated calibration board

Use the Django Webpack Loader checkout with Django, Node.js and Chromium.
The fixture generates three local federated builds and serves their real stats
manifest through Django Webpack Loader.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . django
npm install --prefix .fixture-vendor --ignore-scripts webpack@5.102.1
DS_WEBPACK="$PWD/.fixture-vendor/node_modules/webpack/lib/index.js" python benchmark/federated-format-choices/federation_lab.py
```

Open the printed URL in Chromium and click the three profile buttons, beginning
with Coast. Open a fresh document and repeat beginning with Central. Coast and
Inland use compatible versions of their calibration formatter. Central uses a
different major API. `/audit` records local JS reads. The browser array
`loadedCalibrationFormats` records which provider modules were actually loaded.
