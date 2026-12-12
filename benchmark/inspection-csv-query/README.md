# Use this fixture from the fixed application checkout

Upstream project: https://github.com/aminalaee/sqladmin

Initial application snapshot: https://github.com/bela1108/myspace/commit/eb541a5c6cff6f0890dda00b80bacfc174734c36

From the root of the application checkout, copy this directory to `benchmark/inspection-csv-query`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave09-fixtures
git archive FETCH_HEAD benchmark/inspection-csv-query | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Bench inspection CSV from a filtered list

Use the SQLAdmin checkout with Python 3.10 or later.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . uvicorn
python benchmark/inspection-csv-query/export_lab.py
```

Open the printed Chromium URL at one of these views and click **Export** to use
the native CSV download.

- `/inspection/run/list?search=East&state=passed&sortBy=heat&sort=asc&page=2`
- `/inspection/run/list?search=East&state=queued&sortBy=heat&sort=desc&page=2`

Collect rows from the numbered pages to compare with the download, including
the visible **Bench** label. The SQLite database is generated in memory.
`/audit?reset=1` resets fixture counters and `/audit` reads the materialized ORM
objects and SQL statements. Reset after viewing pages to isolate the export.
