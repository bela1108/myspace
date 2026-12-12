# Use this fixture from the fixed application checkout

Upstream project: https://github.com/jowilf/starlette-admin

Initial application snapshot: https://github.com/bela1108/myspace/commit/bbb903614539d4e63ff8c5fdf55ada214c264ea9

From the root of the application checkout, copy this directory to `benchmark/shift-plan-relations`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave04-fixtures
git archive FETCH_HEAD benchmark/shift-plan-relations | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Shift-plan relationship preselection fixture

This fixture uses the native Starlette-Admin edit form, Select2 integration and relationship lookup at commit `6b309b0a5d9a88f21c280e30d6b179125c3fc594`. It creates a temporary SQLite database and opens an existing shift plan containing twelve selected relationship fields. IDs overlap across the two catalogs and across fields in each catalog.

From the pinned Starlette-Admin checkout with these files under `benchmark/shift-plan-relations`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'uvicorn==0.54.0' 'sqlalchemy==2.1.9'
STARLETTE_ADMIN_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/shift-plan-relations/browser.mjs
```

Use Node 22 or newer and Chrome, with `DS_CHROME` when choosing the executable. The probe measures initial relationship lookup requests and the selected IDs and labels in the real form. It then searches one catalog through Select2, chooses a result, removes one original choice and reads the saved database.
