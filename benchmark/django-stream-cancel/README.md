# Use this fixture from the fixed application checkout

Upstream project: https://github.com/django/django

Initial application snapshot: https://github.com/bela1108/myspace/commit/d6b81215f6bc23372ee75de5983f1663ef324e23

From the root of the application checkout, copy this directory to `benchmark/django-stream-cancel`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave08-fixtures
git archive FETCH_HEAD benchmark/django-stream-cancel | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Django inspection stream

Use this Django checkout with Python 3.12 or newer and Uvicorn.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . uvicorn
python benchmark/django-stream-cancel/stream_lab.py
```

Open the loopback URL printed by the program at `/report/normal`. The page records its first animation frame, then displays the full inspection. To measure cancellation, visit `/report/cancel` and navigate away as soon as **Initial inspection ready** appears. Read `/audit` from another tab to see the producer counts and close state. Start with `--wsgi` to compare the native synchronous serving path.
