# Use this fixture from the fixed application checkout

Upstream project: https://github.com/litestar-org/litestar

Initial application snapshot: https://github.com/bela1108/myspace/commit/48d569c9a1fa22959a2bf99cfde0b9b028c3fb24

From the root of the application checkout, copy this directory to `benchmark/counter-window-precision`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave10-fixtures
git archive FETCH_HEAD benchmark/counter-window-precision | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Counter inspection across windows

From the Litestar source checkout with Python 3.11 or newer:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . uvicorn
python benchmark/counter-window-precision/counter_lab.py
```

Open the printed address in Chromium. Each source window has 256 samples and
the window changes by 224 samples. Select a row in the overlap, such as the
229th row of the first window, and click **Next window**. Inspect the visible
details and the number of unique sequences. `/audit` records HTTP body bytes.
The fixture's `samples()` function holds the original integer readings and
sequence IDs before browser parsing.
