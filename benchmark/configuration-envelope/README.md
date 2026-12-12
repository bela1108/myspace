# Use this fixture from the fixed application checkout

Upstream project: https://github.com/django/django

Initial application snapshot: https://github.com/bela1108/myspace/commit/d6b81215f6bc23372ee75de5983f1663ef324e23

From the root of the application checkout, copy this directory to `benchmark/configuration-envelope`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave08-fixtures
git archive FETCH_HEAD benchmark/configuration-envelope | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Django calibration configuration bootstrap

Use the Django checkout with Python 3.12 or later, Node, and Vite 7.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
npm install --prefix /tmp/calibration-vite --no-audit --no-fund 'vite@7.2.2'
export DS_VITE_BIN=/tmp/calibration-vite/node_modules/vite/bin/vite.js
python benchmark/configuration-envelope/envelope_lab.py
```

Open the printed loopback URL in Chromium. The document contains 18 independently editable cards initialized using Django JSON scripts. Select **Hide first display row** on the first card, then on the second. The UI should retain the independently edited row sets. Several cards also show explicit zero, null, and empty values. The local `/audit` endpoint reports document and compiled bootstrap sizes, and `window.bootStats` records parser invocations.
