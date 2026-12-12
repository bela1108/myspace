# Use this fixture from the fixed application checkout

Upstream project: https://github.com/aio-libs/aiohttp

Initial application snapshot: https://github.com/bela1108/myspace/commit/a5f1cdd6b8179c61de6d8a43f35d12559599db04

From the root of the application checkout, copy this directory to `benchmark/camera-frame-freeze`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave07-fixtures
git archive FETCH_HEAD benchmark/camera-frame-freeze | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Label camera frame review

This fixture runs aiohttp at `9817ce7bff72e60da36e67a2f6f7f88ca16b1790` with its native streaming response and a Vite-built viewer. It produces one multipart response with three generated PNG frames and a distinct part header for each frame. The browser exports neither camera input nor external records; all frames are deliberately generated test samples.

Run from the pinned aiohttp checkout with the fixture under `benchmark/camera-frame-freeze`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install 'aiohappyeyeballs==2.7.1' 'aiosignal==1.4.0' 'attrs==26.1.0' 'frozenlist==1.8.0' 'multidict==6.7.1' 'propcache==0.5.4' 'yarl==1.25.1' 'typing-extensions==4.16.0'
(
  cd benchmark/camera-frame-freeze
  npm install --no-audit --no-fund
  node build.mjs
)
AIOHTTP_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/camera-frame-freeze/browser.mjs
```

Use Node 22 or newer and Chrome. Set `DS_CHROME` to select an explicit browser executable. The Chrome driver measures the live image and tag before releasing the later frames, clicks the native freeze control, checks the captured canvas and tag during the next two stages, and reads the actual camera request count from aiohttp.
