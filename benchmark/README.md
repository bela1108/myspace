# Browser fixture

CPython 3.13, Sphinx, Node 22+, Chrome

The browser driver builds a searchable manual using the indicated builder and visits it under a mount path. Set DS_CHROME to a Chrome executable if necessary. Read README-editions.md for the independent handbook edition fixture.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install -e .
node benchmark/sphinx-search-browser.mjs "$(command -v python)" dirhtml
node benchmark/sphinx-search-browser.mjs "$(command -v python)" html
python benchmark/handbook_baseline.py --output /tmp/calendar-release
```
