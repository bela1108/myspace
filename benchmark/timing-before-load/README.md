# Use this fixture from the fixed application checkout

Upstream project: https://github.com/django-commons/django-debug-toolbar

Initial application snapshot: https://github.com/bela1108/myspace/commit/d6639db0f62adb7f8b56e23476f7cdf542d91d76

From the root of the application checkout, copy this directory to `benchmark/timing-before-load`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave06-fixtures
git archive FETCH_HEAD benchmark/timing-before-load | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Browser Timing while a resource is still loading

Run from the upstream application checkout.

```sh
python -m pip install -e . 'Django==4.2.30'
node benchmark/timing-before-load/toolbar-timing-browser.mjs "$(command -v python)"
```

The fixture uses an image that remains pending until the loopback harness
releases it. The Chrome probe opens the normal Timer panel before that point
and records the table again after load and on another panel visit.
Use Node 22+ and Chrome. Set DS_CHROME to the executable if necessary.
