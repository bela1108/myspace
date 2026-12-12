# Use this fixture from the fixed application checkout

Upstream project: https://github.com/fonttools/fonttools

Initial application snapshot: https://github.com/bela1108/myspace/commit/6dc9d0e68a7cc14d7a208d8472ffe5399c2e920d

From the root of the application checkout, copy this directory to `benchmark/header-font-metrics`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave09-fixtures
git archive FETCH_HEAD benchmark/header-font-metrics | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Two proof styles from measured font metrics

This fixture runs the original FontTools FontBuilder at `23d415fd5ef1480a1d2ae0f6c0b9235057300306`. It generates two independent font pairs with different units-per-em, advances and line measurements. The publisher emits one CSS catalog containing both families. A small local Flask page uses both in the same document, with each primary font response held on a separate gate.

From the pinned FontTools checkout with these files under `benchmark/header-font-metrics`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'Flask==3.1.3'
.venv/bin/python benchmark/header-font-metrics/make_fonts.py
.venv/bin/python benchmark/header-font-metrics/publish.py
DS_PYTHON="$PWD/.venv/bin/python" node benchmark/header-font-metrics/browser.mjs
```

Use Node 22 or newer with Chrome. Set `DS_CHROME` for a nondefault executable. The browser tests 390 px and 860 px widths, first while both primary fonts are withheld, then after each silently loads. It reports image pixels from the title region, line fragments, following text positions, font readiness and layout shifts.
