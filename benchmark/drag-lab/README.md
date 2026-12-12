# Use this fixture from the fixed application checkout

Upstream project: https://github.com/django-commons/django-debug-toolbar

Initial application snapshot: https://github.com/bela1108/myspace/commit/d6639db0f62adb7f8b56e23476f7cdf542d91d76

From the root of the application checkout, copy this directory to `benchmark/drag-lab`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave05-fixtures
git archive FETCH_HEAD benchmark/drag-lab | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Toolbar motion fixture

Run from the fixed Django Debug Toolbar checkout in a virtual environment.

```sh
python -m pip install -e . 'Django==4.2.30'
node benchmark/drag-lab/toolbar-drag-browser.mjs "$(command -v python)"
```

The loopback server runs the upstream toolbar against a generated Django
page. The driver performs a fixed sequence of pointer events in headless
Chrome and prints the saved position and browser layout counter. Set
DS_CHROME to the Chrome executable when necessary.
