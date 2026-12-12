# Browser fixture

CPython 3.12, Django 4.2.30, Vite 7.2.2

Install the fixture build tool with `npm install --prefix benchmark/runtime/vite --save-exact vite@7.2.2`. Open /preview/print-triple/ in the local application.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install -e . 'Django==4.2.30'
python benchmark/compressor-fixture.py
```
