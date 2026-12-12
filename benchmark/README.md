# Browser fixture

CPython 3.13, Sphinx runtime dependencies

The generated handbook is served at /folded.html and /expanded.html. Appendix data is generated offline.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install -e .
python benchmark/sphinx-fold-fixture.py
```
