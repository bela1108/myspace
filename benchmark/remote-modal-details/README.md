# Use this fixture from the fixed application checkout

Upstream project: https://github.com/pallets-eco/flask-admin

Initial application snapshot: https://github.com/bela1108/myspace/commit/d2c00b16a76bbd44a5bc50561c2389e1c9f77e99

From the root of the application checkout, copy this directory to `benchmark/remote-modal-details`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave05-fixtures
git archive FETCH_HEAD benchmark/remote-modal-details | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Press sheet modal request ordering

This fixture uses Flask-Admin's BaseView, Bootstrap 4 templates, modal macros and original remote modal script from commit `e1aae807c313792bb64f8ace760cd8cd90febe50`. Two local press-sheet fragment endpoints hold their replies until the browser harness releases them.

Run from the fixed Flask-Admin checkout with this directory copied to `benchmark/remote-modal-details`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'Flask==3.1.3' 'WTForms==3.2.1'
FLASK_ADMIN_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/remote-modal-details/browser.mjs
```

Use Node 22 or newer and Chrome. Set `DS_CHROME` to specify a browser executable. The script opens East, closes the modal, opens and closes West while its request is pending, then opens West again. It releases West first, measures the live dialog, releases East last, measures the dialog again and dismisses it. The reported request trace comes from the actual Flask endpoints.
