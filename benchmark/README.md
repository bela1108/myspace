# Browser fixture

CPython 3.12, MkDocs runtime dependencies

The default start builds the native theme and serves a dated field manual beneath a two-level URL prefix. Generated data and HTML live in a temporary directory.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install -e .
python benchmark/mkdocs-fixture.py --pages 30
python benchmark/mkdocs-fixture.py --pages 180
python benchmark/mkdocs-fixture.py --pages 180 --grouped
```
