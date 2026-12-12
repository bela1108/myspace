# Use this fixture from the fixed application checkout

Upstream project: https://github.com/aminalaee/sqladmin

Initial application snapshot: https://github.com/bela1108/myspace/commit/eb541a5c6cff6f0890dda00b80bacfc174734c36

From the root of the application checkout, copy this directory to `benchmark/selection-preview`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave05-fixtures
git archive FETCH_HEAD benchmark/selection-preview | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# SQLAdmin batch selection transport fixture

Run from the SQLAdmin checkout with Python 3.10 or later.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . uvicorn
python benchmark/selection-preview/selection_lab.py
```

The fixture seeds 487 local records with opaque IDs into in-memory SQLite. Open its printed loopback URL with either of these pages.

- `/quality/reading/list?sortBy=rank&sort=asc`
- `/quality/reading/list?sortBy=rank&sort=desc`

Select rows by position and use **Actions → Preview selected records**. The harmless read-only action displays the count and an order-sensitive digest of the received selection. Chrome Network and `/audit` show how much data the action sends. Posting to `/refresh-rank` changes two ranks in the synthetic list while leaving the two existing documents intact, allowing a selection to be tested after source order changed.
