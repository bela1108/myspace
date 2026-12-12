# Registry plate variable-font build fixture

Run from the FontTools checkout with Python 3.11 or later.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . brotli
python benchmark/axis_lab.py
```

The fixture generates six small designspace masters with FontBuilder, compiles a two-axis variable font through varLib, publishes a full WOFF2 and serves a local preview. It needs no external font files. Use the loopback URL printed on startup.

The default view uses the regular font at weight 400 and width 100%. Compact view changes the regular width to 80%. Review plate shows a second row whose existing author style sets the `wght` and `wdth` variation axes directly while the computed CSS `font-weight` stays 400. Proof 850 selects a high setting via CSS `font-weight` and `font-stretch`. The second row should leave the compact row's measurements unchanged.

Chromium Network and the local `/audit` route show the transferred font bodies. Measure the width of each row's inline span after fonts are ready.
