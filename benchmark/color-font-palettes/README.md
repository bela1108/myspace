# Use this fixture from the fixed application checkout

Upstream project: https://github.com/fonttools/fonttools

Initial application snapshot: https://github.com/bela1108/myspace/commit/6dc9d0e68a7cc14d7a208d8472ffe5399c2e920d

From the root of the application checkout, copy this directory to `benchmark/color-font-palettes`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave06-fixtures
git archive FETCH_HEAD benchmark/color-font-palettes | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Signal catalog color-font fixture

Run from the FontTools source checkout with Python 3.11 or later.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . brotli
python benchmark/color-font-palettes/palette_lab.py
```

The script makes a deterministic local COLRv1 and CPAL font, writes the release WOFF2 and starts a loopback browser preview. There are 512 generated palettes with 48 entries. The shipped preview displays the default palette and two explicit CSS themes. Each theme has a color override and the glyphs include both a nested color glyph and a foreground-colored stripe.

Open the printed URL in Chromium. The normal, day, and night previews should have distinct colors. Use **Swap day and night** to verify the two themes switch without fetching another font. The local `/audit` records the WOFF2 body sizes. Browser screenshots from the full reference can be used to compare the three strips.
