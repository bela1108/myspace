# Flask viewer theme browser fixture

This loopback fixture builds the two CSS theme outputs and the entry module with Vite 7.2.2. The frontend opens six viewer documents in the same Chrome target with HTTP caching enabled. Each one first sets a non-sensitive session preference and a distinct visit marker. The client records the actual RGB background, marker and stylesheet transfer counts and sizes for every navigation. Fixed upstream Flask commit: `49943b5a94413a530761350f04e896f76e8d620e`.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
(
  cd benchmark
  npm install --no-audit --no-fund
  node build.mjs
  node build-themes.mjs
)
FLASK_SOURCE="$PWD/src" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/flask-browser.mjs
```

Run these commands from the Flask checkout containing this fixture. Node 22 or newer and Chrome are required. Use `DS_CHROME` for an explicit executable path. The fixture starts the production build's HTTP routes on a temporary loopback port. It uses existing Flask session serialization and the real HTTP cache, with no API data, external services, Docker, or shared production state.
