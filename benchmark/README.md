# Browser fixture

CPython 3.12, aiohttp pure Python, Vite 7.2.2, Chrome

Follow benchmark/press-guide/README.md for the complete instructions.

Run commands from the repository root inside a Python virtual environment.

```bash
AIOHTTP_NO_EXTENSIONS=1 python -m pip install -e .
AIOHTTP_SOURCE="$PWD" DS_PYTHON="$(command -v python)" node benchmark/press-guide/browser.mjs
```
