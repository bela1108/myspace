# Catalog import wizard transfer fixture

This fixture opens Starlette-Admin's normal SQLAlchemy list page and built-in import modal at upstream commit `6b309b0a5d9a88f21c280e30d6b179125c3fc594`. The local process creates an in-memory SQLite database and two different generated CSV files with the same basename. The Chrome probe uses the native upload control, preview mapping, Back action, and Confirm. Tabler, jQuery, and import scripts come from the pinned upstream checkout.

Run this from the checkout containing the fixture under `benchmark/csv-import`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'uvicorn==0.54.0' 'sqlalchemy==2.1.9'
STARLETTE_ADMIN_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/csv-import/browser.mjs
```

Use Node 22 or newer and Chrome. Set `DS_CHROME` to select the executable. The probe prints the visible preview file labels, records present before confirmation, the result text, the SQLite rows after confirmation, and exact POST body bytes received by the server for each import step. CSV input paths and the HTTP listener are temporary and local.
