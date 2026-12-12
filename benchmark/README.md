# Browser fixture

CPython 3.12, Django, Node 22+, Chrome

Builds two snapshots of a loopback-only static release. The driver prints the collectstatic post-processing result. It records CSS requests and computed styles after a release becomes loadable. Set DS_CHROME to a Chrome executable if necessary.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install -e .
node benchmark/django-static-cycle-browser.mjs "$(command -v python)"
```
