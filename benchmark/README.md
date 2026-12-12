# Browser fixture

CPython 3.12, asgiref, sqlparse, SQLite

The fixture prints its loopback address and an ephemeral session cookie. Use the cookie only on that address. It builds a local SQLite database and publishes a fresh collectstatic directory.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install -e .
python benchmark/admin-fixture.py
```
