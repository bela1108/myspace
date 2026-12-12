# Edition preview fixture

Install the two CSS parsing dependencies in a Python environment and build
the baseline from this directory.

```sh
python3 -m pip install 'tinycss2==1.5.1' 'webencodings==0.5.1'
PYTHONPATH=.. python3 edition_baseline.py --output /tmp/edition-preview.html
```

Add `--serve` to keep the preview available on loopback, or open the generated
HTML in a browser. The Python driver prints the number of declaration-list
parses and records the same metric in an HTML meta tag. Each card uses
synthetic colors and variable names.
