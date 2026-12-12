# Browser fixture

CPython 3.12, Flask 3.1.3, WTForms 3.2.1, Vite 7.2.2, Chrome

Follow benchmark/inspection-thumbnails/README.md for the complete instructions.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install . 'Flask==3.1.3' 'WTForms==3.2.1'
FLASK_ADMIN_SOURCE="$PWD" DS_PYTHON="$(command -v python)" node benchmark/inspection-thumbnails/flaskadmin-browser.mjs
```
