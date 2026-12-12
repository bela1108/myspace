# Use this fixture from the fixed application checkout

Upstream project: https://github.com/Kludex/starlette

Initial application snapshot: https://github.com/bela1108/myspace/commit/4c36070df598d60f16d107c4a4949f925d66af83

From the root of the application checkout, copy this directory to `benchmark/profile-ranges`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave06-fixtures
git archive FETCH_HEAD benchmark/profile-ranges | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Calibration profile windows

This fixture uses Starlette at `f921737aae354097d45aa95d3fbad0c1b2af0447` and its native FileResponse range support. Two temporary binary profiles contain deterministic but different calibration bytes. The Vite-built browser requests nine preselected byte windows and hashes each returned window.

Run from the pinned Starlette checkout with the fixture under `benchmark/profile-ranges`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'uvicorn==0.54.0'
(
  cd benchmark/profile-ranges
  npm install --no-audit --no-fund
  node build.mjs
)
STARLETTE_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/profile-ranges/browser.mjs
```

Use Chrome and Node 22 or newer. Set `DS_CHROME` to specify an executable. The harness observes actual GETs and the response body lengths and range headers emitted by Starlette. It compares the nine browser SHA-256 results with independently generated Python values.
