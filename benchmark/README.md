# Browser fixture

CPython 3.12, Django 4.2.30, SQLite

Open the loopback /samples/12/ page. The fixture uses local synthetic SQL measurements and binds to loopback only.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install -e . 'Django==4.2.30'
python benchmark/toolbar-fixture.py eager
python benchmark/toolbar-fixture.py defer
```
