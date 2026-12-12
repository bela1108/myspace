# Use this fixture from the fixed application checkout

Upstream project: https://github.com/adamchainz/django-htmx

Initial application snapshot: https://github.com/bela1108/myspace/commit/ad07849e1e354b2d434462c5867f27b9352f5e14

From the root of the application checkout, copy this directory to `benchmark/reading-prefetch`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave04-fixtures
git archive FETCH_HEAD benchmark/reading-prefetch | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Optical readings preview fixture

Run from the Django-HTMX checkout. Use Django 5.2 or later, Node with Vite 7, and the repository's `src` directory on `PYTHONPATH`.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install 'Django>=5.2'
export PYTHONPATH=src
npm install --prefix benchmark/reading-prefetch/vendor --save-exact vite@7.2.2
export DS_VITE_BIN="$PWD/benchmark/reading-prefetch/vendor/node_modules/vite/bin/vite.js"
python benchmark/reading-prefetch/preload_lab.py
```

The fixture builds its preview controls through Vite and serves the repository's shipped HTMX4 and preloading extension. Open the printed loopback URL with `/preview/sheet` to exercise the action containing preset query parameters. The selection also includes two tags in a specified order.

Open `/preview/framing` to exercise the same-URL representation changes. Hover Read, activate Full proof or Read in dB, then click Read. Try the reverse order as well. The current display shows which band, units, and rendering mode reached it. Append `?nohover=1` to make a click-only comparison. The `/audit` endpoint gives Django's received query values, HTMX request type, units and body sizes.
