# Use this fixture from the fixed application checkout

Upstream project: https://github.com/mattrobenolt/python-sourcemap

Initial application snapshot: https://github.com/bela1108/myspace/commit/4c169d64a70d6ae0c2bd24ea1083228d007c03f2

From the root of the application checkout, copy this directory to `benchmark/stylesheet-attribution`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave10-fixtures
git archive FETCH_HEAD benchmark/stylesheet-attribution | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Handbook CSS attribution

Use the pinned python-sourcemap checkout, Python 3 and Node 22 or later.
Install python-sourcemap in a virtual environment from the repository root,
then build and record the release from this directory.

```sh
cd benchmark/stylesheet-attribution
python -m pip install -e ../..
npm ci
node cascade-release.mjs build
node cascade-browser.mjs "$(command -v python)" build/release > chromium.json
python cascade-attribution.py chromium.json build/release/application.css.map
```

The browser uses a real Chromium CSS domain session at two viewport widths.
Set DS_CHROME if Chrome is installed outside its default macOS location. The
audit runs locally. Its target is the authored color declaration supplying
each guide card rather than a guess based on printed color alone.
