# Use this fixture from the fixed application checkout

Upstream project: https://github.com/Kludex/starlette

Initial application snapshot: https://github.com/bela1108/myspace/commit/4c36070df598d60f16d107c4a4949f925d66af83

From the root of the application checkout, copy this directory to `benchmark/compile-window`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave07-fixtures
git archive FETCH_HEAD benchmark/compile-window | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Proof build register

This fixture uses Starlette at `f921737aae354097d45aa95d3fbad0c1b2af0447` and a Vite-built browser register. The page starts four normal compilation requests for three distinct calibration versions. The local compiler holds a simulated approval gate before producing each real JSON artifact. A separate normal browser request retrieves the current paper note while compilation is in progress.

Run from the fixed Starlette checkout with this fixture under `benchmark/compile-window`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'uvicorn==0.54.0'
(
  cd benchmark/compile-window
  npm install --no-audit --no-fund
  node build.mjs
)
STARLETTE_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/compile-window/browser.mjs
```

Use Chrome and Node 22 or newer. Set `DS_CHROME` if an explicit browser binary is needed. The harness observes actual compiler starts, whether the paper note becomes visible before the gate opens, final artifact sizes, edition labels and hashes. It controls the gate in the isolated temporary workspace while leaving the page and server running.
