# Browser fixture

CPython 3.13, FontTools, Brotli 1.2.1, Chromium

Run the two independent fixtures separately. See README-axes.md for the interactive preview and README-names.md for the three WOFF2 release artifacts. Both generate synthetic inputs locally.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install -e . 'Brotli==1.2.1'
python benchmark/axis_lab.py
python benchmark/folio_baseline.py --output /tmp/catalogue-folio
```
