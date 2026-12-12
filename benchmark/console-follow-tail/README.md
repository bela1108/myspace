# Use this fixture from the fixed application checkout

Upstream project: https://github.com/pallets-eco/flask-admin

Initial application snapshot: https://github.com/bela1108/myspace/commit/d2c00b16a76bbd44a5bc50561c2389e1c9f77e99

From the root of the application checkout, copy this directory to `benchmark/console-follow-tail`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave08-fixtures
git archive FETCH_HEAD benchmark/console-follow-tail | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# RedisCli tail-following fixture

This fixture runs Flask-Admin at `e1aae807c313792bb64f8ace760cd8cd90febe50`. Its original RedisCli template and frontend handle harmless canned read-only readings through the project's normal console endpoint. A local Python stand-in supplies test readings. No Redis server or external command execution is involved.

Run from the pinned Flask-Admin checkout with the fixture under `benchmark/console-follow-tail`:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'Flask==3.1.3' 'WTForms==3.2.1'
FLASK_ADMIN_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/console-follow-tail/browser.mjs
```

Use Chrome and Node 22 or newer. Set `DS_CHROME` to select the browser executable. The test seeds harmless scroll history then issues a burst of 12 local read requests, once while following the end and once while reading an earlier part of the console. It records the native jQuery effects queue length and actual final scroll position.
