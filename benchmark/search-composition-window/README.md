# Use this fixture from the fixed application checkout

Upstream project: https://github.com/jowilf/starlette-admin

Initial application snapshot: https://github.com/bela1108/myspace/commit/bbb903614539d4e63ff8c5fdf55ada214c264ea9

From the root of the application checkout, copy this directory to `benchmark/search-composition-window`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave10-fixtures
git archive FETCH_HEAD benchmark/search-composition-window | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Native Starlette-Admin list search during text composition

Use jowilf/starlette-admin at `6b309b0a5d9a88f21c280e30d6b179125c3fc594` (MIT). From that checkout with this fixture copied to `benchmark/search-composition-window/`:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install . 'SQLAlchemy==2.1.9' 'uvicorn==0.54.0'
DS_PYTHON="$PWD/.venv/bin/python" STARLETTE_ADMIN_SOURCE="$PWD" node benchmark/search-composition-window/browser.mjs
```

Use Node 22+ and a local Chromium. `CHROME_BIN` can point to a specific binary. The fixture starts a temporary SQLite database and Uvicorn on a random loopback port. The probe blocks the upstream theme’s optional remote font so the test uses local resources. It enables the native `ModelView.search_auto_submit` on a four-label list and serves upstream templates and static files. The temporary database contains the Japanese labels 東京治具 and 東西倉庫, plus two English labels.

The probe uses Chromium's Input domain to type a plain character, immediately replace it with an uncommitted 東 composition, and hold it beyond the built-in debounce. It then commits 東京. An independent tab searches Harbor with plain input. It prints the actual list request queries, browser event sequence, and rendered rows. The pinned baseline sends 東 during composition. The page unloads, and the probe selects the partial query on the new page before submitting the final text so the later requests and rows can also be measured. A native implementation can be retested through the same fixture.
