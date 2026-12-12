# Use this fixture from the fixed application checkout

Upstream project: https://github.com/jowilf/starlette-admin

Initial application snapshot: https://github.com/bela1108/myspace/commit/bbb903614539d4e63ff8c5fdf55ada214c264ea9

From the root of the application checkout, copy this directory to `benchmark/date-row-lifecycle`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave05-fixtures
git archive FETCH_HEAD benchmark/date-row-lifecycle | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Work window date widget lifecycle

The fixture uses Starlette-Admin at commit `6b309b0a5d9a88f21c280e30d6b179125c3fc594` with its original ListField and DateField widgets and vendored Flatpickr 4.6.13. It seeds a temporary SQLite database with an inspection and maintenance plan.

Run from the pinned checkout, with this directory copied under `benchmark/date-row-lifecycle`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'uvicorn==0.54.0' 'sqlalchemy==2.1.9'
STARLETTE_ADMIN_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/date-row-lifecycle/browser.mjs
```

Use Node 22 or newer and Chrome. Set `DS_CHROME` to select an explicit executable. The probe uses the native Add item and Remove controls. It counts live calendar containers and document event listeners after 18 transient rows, then edits the first retained inspection date, adds a new one, submits the native form fields, and verifies the stored dates.
