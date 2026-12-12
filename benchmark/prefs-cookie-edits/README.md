# Use this fixture from the fixed application checkout

Upstream project: https://github.com/Kludex/starlette

Initial application snapshot: https://github.com/bela1108/myspace/commit/4c36070df598d60f16d107c4a4949f925d66af83

From the root of the application checkout, copy this directory to `benchmark/prefs-cookie-edits`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave08-fixtures
git archive FETCH_HEAD benchmark/prefs-cookie-edits | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Nested preview preferences

This fixture uses Starlette SessionMiddleware from `f921737aae354097d45aa95d3fbad0c1b2af0447`. The local session cookie contains generated non-authentication preferences for a proof preview. The browser runs Vite-produced code to repeat preview reads and apply two normal preference changes.

Run from the pinned Starlette checkout with this fixture under `benchmark/prefs-cookie-edits`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'uvicorn==0.54.0' 'itsdangerous>=2'
(
  cd benchmark/prefs-cookie-edits
  npm install --no-audit --no-fund
  node build.mjs
)
STARLETTE_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/prefs-cookie-edits/browser.mjs
```

Use Chrome and Node 22 or newer. Set `DS_CHROME` for a nondefault browser executable. The probe checks browser-visible state after reload and actual Set-Cookie header counts and lengths without recording cookie contents.
