# Use this fixture from the fixed application checkout

Upstream project: https://github.com/adamchainz/django-htmx

Initial application snapshot: https://github.com/bela1108/myspace/commit/ad07849e1e354b2d434462c5867f27b9352f5e14

From the root of the application checkout, copy this directory to `benchmark/approval-optimistic`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave06-fixtures
git archive FETCH_HEAD benchmark/approval-optimistic | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Django-HTMX review console

Use the native Django-HTMX checkout with Django 5.2 or later, Node and Vite 7.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install 'Django>=5.2'
export PYTHONPATH=src
npm install --prefix benchmark/approval-optimistic/vendor --save-exact vite@7.2.2
export DS_VITE_BIN="$PWD/benchmark/approval-optimistic/vendor/node_modules/vite/bin/vite.js"
python benchmark/approval-optimistic/optimistic_lab.py
```

The program prints its loopback origin, uses a production-built recorder and serves the corresponding native HTMX4 and optimistic extension. No database or external API is involved.

- `/workspace/reject` rejects First station. Click it alone, or quickly click Second station after it to leave the second action outstanding after the first rejection.
- `/workspace/order` accepts both actions. Click First station, then Second station. The second approval arrives first.

Chrome Network and the local `/audit` route show response order. The real rendered pending notices are recorded on animation frames in `window.hints`. The original panel has a hidden notes control and explicitly named revisions to make rollback and stale results visible.
