# Use this fixture from the fixed application checkout

Upstream project: https://github.com/aio-libs/aiohttp

Initial application snapshot: https://github.com/bela1108/myspace/commit/a5f1cdd6b8179c61de6d8a43f35d12559599db04

From the root of the application checkout, copy this directory to `benchmark/wasm-calibration`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave07-fixtures
git archive FETCH_HEAD benchmark/wasm-calibration | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# WebAssembly calibration lanes

This fixture runs aiohttp at `9817ce7bff72e60da36e67a2f6f7f88ca16b1790`. A Python generator creates a valid WebAssembly module with an embedded 128 KiB table and a mutable accumulator. The Vite-built viewer uses native Web Workers and native WebAssembly compilation. Three lanes perform independent cumulative calculations.

Run from the pinned aiohttp checkout with this fixture under `benchmark/wasm-calibration`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install 'aiohappyeyeballs==2.7.1' 'aiosignal==1.4.0' 'attrs==26.1.0' 'frozenlist==1.8.0' 'multidict==6.7.1' 'propcache==0.5.4' 'yarl==1.25.1' 'typing-extensions==4.16.0'
(
  cd benchmark/wasm-calibration
  npm install --no-audit --no-fund
  node build.mjs
)
AIOHTTP_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/wasm-calibration/browser.mjs
```

Use Chrome and Node 22 or newer. Set `DS_CHROME` to select another executable. The harness starts the three lane calculations, records successful invocations of the native compiler and actual binary downloads, and compares all cumulative values with the Python reference.
