# Use this fixture from the fixed application checkout

Upstream project: https://github.com/aminalaee/sqladmin

Initial application snapshot: https://github.com/bela1108/myspace/commit/eb541a5c6cff6f0890dda00b80bacfc174734c36

From the root of the application checkout, copy this directory to `benchmark/form-media`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave04-fixtures
git archive FETCH_HEAD benchmark/form-media | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# SQLAdmin widget assets fixture

Run from a SQLAdmin checkout with Python 3.10 or later.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . uvicorn
python benchmark/form-media/media_lab.py
```

The local app uses in-memory SQLite, SQLAdmin's own templates and packaged widget assets. Open the printed origin and use the following routes.

- `/desk/memo/list` and `/desk/memo/create` show plain list and form views.
- `/desk/station/create` shows a custom selector that declares its own media.
- `/desk/visit/create` shows the native date picker. Select a date, enter spaces for the caption and save to see a server validation response.
- `/desk/assignment/create` combines Flatpickr, an Ajax station selector and the custom selector. Search North and select North ridge.

Chromium Network shows the transferred widget assets. The actual document tags identify repeated relative and absolute references even when Chrome shares the transfer, and `/audit` records server requests and body sizes.
