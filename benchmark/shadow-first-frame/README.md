# Use this fixture from the fixed application checkout

Upstream project: https://github.com/django/django

Initial application snapshot: https://github.com/bela1108/myspace/commit/d6b81215f6bc23372ee75de5983f1663ef324e23

From the root of the application checkout, copy this directory to `benchmark/shadow-first-frame`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave08-fixtures
git archive FETCH_HEAD benchmark/shadow-first-frame | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Django first frame in declarative shadow roots

Use Django's pinned source checkout with Python 3.12 or later.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python benchmark/shadow-first-frame/shadow_lab.py
```

Open the printed loopback URL. Native Chromium parses 12 declarative shadow roots from the Django template. There are two rack variants. All cards begin in group 17. Set any number from 0 through 383 on one card and submit it with **Set group** to change that card's indicator.

The local `/audit` route gives the template document size and any delayed stylesheet releases. The page exposes a layout sample in `window.firstFrame` and its current card styles through `window.takeSnapshot()`. CSS body delays are part of the controlled fixture.
