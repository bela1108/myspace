# Flask-Admin inspection thumbnails

This fixture serves an inspection sheet through upstream Flask-Admin's `BaseView` and `ImageUploadInput` at commit `e1aae807c313792bb64f8ace760cd8cd90febe50`. It starts with two visible existing images and eighteen archived ones in a collapsed section. The image bytes are synthetic local PNGs with a 320 ms response delay. Vite builds the stylesheet and panel interaction used by the sheet.

From the Flask-Admin checkout, after placing these files under `benchmark/inspection-thumbnails`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'Flask==3.1.3' 'WTForms==3.2.1'
(
  cd benchmark/inspection-thumbnails
  npm install --no-audit --no-fund
  node build-previews.mjs
)
FLASK_ADMIN_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/inspection-thumbnails/flaskadmin-browser.mjs
```

Use Node 22 or newer and a Chrome executable. Set `DS_CHROME` when Chrome is outside the default macOS application path. The browser prints shifted viewport fractions and the completed preview requests before activation at 390 px and 1280 px. It then opens the archive, scrolls to the last preview, and checks the existing deletion control.
