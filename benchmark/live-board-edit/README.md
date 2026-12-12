# Use this fixture from the fixed application checkout

Upstream project: https://github.com/adamchainz/django-htmx

Initial application snapshot: https://github.com/bela1108/myspace/commit/ad07849e1e354b2d434462c5867f27b9352f5e14

From the root of the application checkout, copy this directory to `benchmark/live-board-edit`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave05-fixtures
git archive FETCH_HEAD benchmark/live-board-edit | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Live sample board fixture

Use the Django-HTMX checkout, Django 5.2 or later, and Node with Vite 7.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install 'Django>=5.2'
export PYTHONPATH=src
npm install --prefix benchmark/live-board-edit/vendor --save-exact vite@7.2.2
export DS_VITE_BIN="$PWD/benchmark/live-board-edit/vendor/node_modules/vite/bin/vite.js"
python benchmark/live-board-edit/board_lab.py
```

Open the printed loopback URL in Chromium. The fixture publishes its client through Vite and serves the repository's native HTMX4. The board starts with 200 cards. Its card 42 has an editor and a painted canvas. Card 183 has another editor whose default is supplied by the server.

Edit card 42's note and select a few characters. Call `htmx.trigger(document.getElementById('refresh'), 'board-tick')` from the browser console to simulate a background refresh without taking focus away from the editor. After the refresh, inspect the updated card, the editor, and the second note. The `/audit` endpoint reports the update's response body size and any action header size.
