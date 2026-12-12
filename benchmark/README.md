# Browser fixture

CPython 3.12, MkDocs, Node 22+, Chromium

The fixture creates a nested local MkDocs development site. Chromium opens the two previews, enters a draft in both, and records the three supplied edits. Set DS_CHROME to a Chrome executable if necessary.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install -e .
node benchmark/mkdocs-preview-browser.mjs "$(command -v python)"
```
