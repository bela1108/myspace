# Browser fixture

CPython 3.12, Django 4.2.30, Node 22+, Chromium

The server listens only on loopback and fills the native History panel with ordinary synthetic Django requests. The Chrome runner records live rows, state after two refreshes and actual response bytes. Set DS_CHROME to a Chrome executable if necessary.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install -e . 'Django==4.2.30'
node benchmark/toolbar-history-browser.mjs "$(command -v python)"
```
