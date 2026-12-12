# Press guide history restoration

This fixture uses the native aiohttp WebSocket server from commit `9817ce7bff72e60da36e67a2f6f7f88ca16b1790`. The Vite frontend displays a current revision, a marked proof row and a local draft. A linked calibration sheet can advance the revision or replace the guide. Everything uses generated test data on one temporary loopback origin.

Run these commands from the pinned aiohttp checkout with this fixture copied under `benchmark/press-guide`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install 'aiohappyeyeballs==2.7.1' 'aiosignal==1.4.0' 'attrs==26.1.0' 'frozenlist==1.8.0' 'multidict==6.7.1' 'propcache==0.5.4' 'yarl==1.25.1' 'typing-extensions==4.16.0'
(
  cd benchmark/press-guide
  npm install --no-audit --no-fund
  node build.mjs
)
AIOHTTP_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/press-guide/browser.mjs
```

Use Node 22 or newer and Chrome, with `DS_CHROME` if using an explicit executable path. The browser harness retains a real history entry across three visits to the calibration sheet. It outputs the navigation restoration flags, viewer identity, draft, scroll position, revision, visible current row, and text payload byte lengths for WebSocket frames. WebSocket text payload counts exclude WebSocket framing and transport overhead.
