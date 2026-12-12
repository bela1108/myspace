# Use this fixture from the fixed application checkout

Upstream project: https://github.com/pallets-eco/flask-admin

Initial application snapshot: https://github.com/bela1108/myspace/commit/d2c00b16a76bbd44a5bc50561c2389e1c9f77e99

From the root of the application checkout, copy this directory to `benchmark/detail-filter`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave06-fixtures
git archive FETCH_HEAD benchmark/detail-filter | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Inspection detail search

The fixture runs Flask-Admin at `e1aae807c313792bb64f8ace760cd8cd90febe50` with the original SQLAlchemy ModelView, details template, installed frontend assets and details filter. A temporary SQLite record supplies 180 rows. A synthetic amendment updates one displayed row while the user is filtering.

Run from the fixed Flask-Admin checkout with this fixture under `benchmark/detail-filter`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'Flask==3.1.3' 'WTForms==3.2.1' 'sqlalchemy==2.1.9'
FLASK_ADMIN_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/detail-filter/browser.mjs
```

Use Node 22 or newer and Chrome. Set `DS_CHROME` for an explicit binary. The browser records actual row text reads, changes to style or hidden attributes, and the set of visible rows for the native filter, including repeat queries and one changed row.
