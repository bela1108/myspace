# aiohttp calibration rack browser fixture

The example uses the aiohttp checkout at `9817ce7bff72e60da36e67a2f6f7f88ca16b1790` in Python-only mode. It builds a small Vite page module and two equal-length, lazily loaded calibration builds. A browser renders four views, the fixture then activates the second build, and the browser renders two more views in the same cache-enabled Chrome session. Each fixture process uses a fresh temporary static directory and a loopback service on a dynamically allocated port.

## Run from an aiohttp checkout

Install the aiohttp runtime dependencies into a clean Python 3.12 environment and use Node.js 22 or later and Chrome. In the commands below `benchmark` is this directory copied into the checkout. `DS_CHROME` can point directly to the executable on another platform.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install 'aiohappyeyeballs==2.7.1' 'aiosignal==1.4.0' 'attrs==26.1.0' 'frozenlist==1.8.0' 'multidict==6.7.1' 'propcache==0.5.4' 'yarl==1.25.1' 'typing-extensions==4.16.0'
(
  cd benchmark
  npm install --no-audit --no-fund
  node build.mjs
  node build-large.mjs
)
AIOHTTP_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/aiohttp-browser.mjs
```

The harness reports the number of references, their effective browser URL, whether a calibration request was issued before Inspect, the revision shown after Inspect, total bytes scanned for each view's version URLs and auxiliary timing. The first release is A and the second is B. Their deployed aliases have equal size and modification time but different bytes. Chrome's HTTP cache remains enabled during the sequence.

Only the original `StaticResource.url_for(..., append_version=True)` route is exposed in this package. The comparison routes used for evidence generation live outside the starter.
