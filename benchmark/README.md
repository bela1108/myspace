# Indexed release fixture

From this directory install the locked build-time esbuild package and build the
fixture against the Python checkout. No Python dependency install is necessary.

```sh
npm ci --no-audit --no-fund
PYTHONPATH=.. python3 indexed_baseline.py --output /tmp/sectioned-launch
```

The driver writes the release JavaScript, a nested indexed map, an independent
release attribution manifest, and four representative input frame positions.
It prints normal program output and what the checkout's Python reader reports
for a flat and an indexed map. All paths and source strings are synthetic.

The frame positions and release spans use zero-based lines and columns.
The span end is exclusive. Each `section_path` is a list of zero-based section
indices from the root of the indexed artifact. The audience strings describe
the fixture's predetermined release policy; the fixture itself does not serve
the diagnostic files.
