# Use this fixture from the fixed application checkout

Upstream project: https://github.com/miracle2k/flask-assets

Initial application snapshot: https://github.com/bela1108/myspace/commit/6aafff4db13e99dfe36157ceedcf8ad396b8babc

From the root of the application checkout, copy this directory to `benchmark/paired-animated-signals`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave09-fixtures
git archive FETCH_HEAD benchmark/paired-animated-signals | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Animation packs on the projection board

Use Python 3.10 or later from the Flask-Assets checkout.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . flask webassets
python benchmark/paired-animated-signals/animation_lab.py
```

The printed loopback URL serves the combined production board. Compare with
`/reference/assembly` and `/reference/dispatch`, which each load the original
pack on its own. Read the first paused animation on each card at 1,080 px and
600 px. Repeat after clicking each checkpoint button. Chromium's
`getAnimations()` and `getComputedStyle()` expose the paused movement and opacity.
The combined stylesheet is a real webassets output. `/audit` reports its bytes.
