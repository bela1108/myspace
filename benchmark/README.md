# Browser fixture

CPython 3.12, Flask 3.1.3, Flask-Assets

The launcher serves built CSS and local sample images through two prefixes. Open /field/preview/bundled/ or /field/preview/chart/.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install -e . 'Flask==3.1.3' 'Flask-Assets'
python benchmark/webassets-fixture.py
python benchmark/webassets-fixture.py --mode chart-external
```
