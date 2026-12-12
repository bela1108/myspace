# Local compression fixture

Prepare a Python environment for this checkout with its supported Django dependency. Install the locked esbuild package from this directory. The run builds the two synthetic parts and invokes the existing django-compressor template integration.

```sh
python3 -m pip install -e ..
npm ci --no-audit --no-fund
PYTHONPATH=.. python3 compression_baseline.py
```

Add `--serve` to keep the local HTTP server open after building. The report prints the address, the selected public file, and the temporary fixture directory. Each part can issue a benign diagnostic when `globalThis.__FIXTURE_PART__` is set to that part's name (`board` or `panel`). Normal loading executes both without an exception.
