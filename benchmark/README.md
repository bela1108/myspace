# Browser fixture

CPython 3.12, Flask 3.1.3, Webassets

Use /field/preview/bundled/ and /lab/preview/bundled/ on the loopback address. Generated files are written in a temporary release directory.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install -e . 'Flask==3.1.3'
python benchmark/webassets-fixture.py --mode external
```
