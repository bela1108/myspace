# Use this fixture from the fixed application checkout

Upstream project: https://github.com/Kludex/starlette

Initial application snapshot: https://github.com/bela1108/myspace/commit/4c36070df598d60f16d107c4a4949f925d66af83

From the root of the application checkout, copy this directory to `benchmark/wsgi-pending-bytes`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave08-fixtures
git archive FETCH_HEAD benchmark/wsgi-pending-bytes | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Legacy WSGI export bridge

This fixture mounts a small Flask response generator through the native Starlette WSGI bridge at `f921737aae354097d45aa95d3fbad0c1b2af0447`. The held gate in the probe models a temporarily paused downstream send. Chromium first consumes a real prefix of the stream, then the harness measures how many bytes the WSGI-to-ASGI bridge has pending and lets all data complete.

Run from the pinned Starlette checkout with this fixture under `benchmark/wsgi-pending-bytes`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'uvicorn==0.54.0' 'Flask==3.1.3'
(
  cd benchmark/wsgi-pending-bytes
  npm install --no-audit --no-fund
  node build.mjs
)
STARLETTE_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/wsgi-pending-bytes/browser.mjs
```

Use Chrome and Node 22 or newer. Set `DS_CHROME` to select an executable. The trace reports whether an actual prefix arrived, pending bytes at the native bridge while the signal is held, and a final SHA-256 comparison against the Python source. The pending-byte counter includes at most one blocked attempted send in addition to the queue and the active downstream send.
