# Use this fixture from the fixed application checkout

Upstream project: https://github.com/litestar-org/litestar

Initial application snapshot: https://github.com/bela1108/myspace/commit/48d569c9a1fa22959a2bf99cfde0b9b028c3fb24

From the root of the application checkout, copy this directory to `benchmark/alarm-table-render`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave04-fixtures
git archive FETCH_HEAD benchmark/alarm-table-render | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Litestar pressure bench

Run from a Litestar checkout with Python 3.11 or later, Node and Vite 7.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . uvicorn
npm install --prefix benchmark/alarm-table-render/vendor --save-exact vite@7.2.2
export DS_VITE_BIN="$PWD/benchmark/alarm-table-render/vendor/node_modules/vite/bin/vite.js"
python benchmark/alarm-table-render/dashboard_lab.py
```

The fixture creates a production Vite entry and serves it through Litestar. Open the printed loopback URL in Chromium. The page shows one early pressure reading, then four groups of readings and their alarms. It uses the native EventSource API. The renderer uses measured label widths to position the plot markers.

The latest stream's `/audit` data includes the release time of the subsequent burst, bytes and event counts, and expected alarm snapshots. The actual browser displays its current values in the table and keeps metrics for the run in `window.stats`. Chrome DevTools Performance metrics can measure the layout work. Keep browser cache disabled for comparisons of cold navigation.
