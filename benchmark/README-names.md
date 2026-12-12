# Catalogue font release fixture

Run from this directory against the FontTools checkout. Brotli supplies
the WOFF2 compression codec.

```sh
python3 -m pip install brotli
PYTHONPATH=../Lib python3 folio_baseline.py --output /tmp/catalogue-folio
```

The driver makes three entirely synthetic font masters and publishes
their current WOFF2 subsets. It reports the released font bytes, public
file names derived from them, and the resolved names an inspection tool
would show. The first two releases use the same shapes and metrics. The
third changes one glyph's advance and outline.

```sh
python3 -m http.server --bind 127.0.0.1 --directory /tmp/catalogue-folio/site 8090
```

Open `/first.html`, `/second.html`, and `/third.html` to view both weights
of the same two glyphs. The independent authoring directory stays above
the server root.
