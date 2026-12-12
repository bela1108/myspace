# Browser fixture

CPython 3.12, Starlette-Admin, Uvicorn 0.54.0, Chrome

Follow benchmark/dashboard-chart-activation/README.md for the complete instructions. The independent CSV scenario setup is in benchmark/csv-import/README.md.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install . 'uvicorn==0.54.0'
STARLETTE_ADMIN_SOURCE="$PWD" DS_PYTHON="$(command -v python)" node benchmark/dashboard-chart-activation/browser.mjs
STARLETTE_ADMIN_SOURCE="$PWD" DS_PYTHON="$(command -v python)" node benchmark/csv-import/browser.mjs
```
