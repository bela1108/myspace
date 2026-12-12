# Use this fixture from the fixed application checkout

Upstream project: https://github.com/pallets-eco/flask-admin

Initial application snapshot: https://github.com/bela1108/myspace/commit/d2c00b16a76bbd44a5bc50561c2389e1c9f77e99

From the root of the application checkout, copy this directory to `benchmark/truthful-next-page`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave10-fixtures
git archive FETCH_HEAD benchmark/truthful-next-page | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Native Flask-Admin next-page behavior

This fixture uses Flask-Admin at `e1aae807c313792bb64f8ace760cd8cd90febe50` with native SQLAlchemy paging, native list templates and a temporary SQLite database.

Run from the pinned Flask-Admin checkout with the fixture under `benchmark/truthful-next-page`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'Flask==3.1.3' 'WTForms==3.2.1' 'sqlalchemy==2.1.9'
FLASK_ADMIN_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/truthful-next-page/browser.mjs
```

Use Node 22 or later and Chrome. Set `DS_CHROME` for another executable. The browser traverses an exactly full filtered sequence at a page size of six and a sequence with a partial last page at a size of five. It uses the rendered Next links and reports each actual row, query preservation and database COUNT statements.
