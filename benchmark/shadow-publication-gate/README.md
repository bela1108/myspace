# Use this fixture from the fixed application checkout

Upstream project: https://github.com/mozilla/bleach

Initial application snapshot: https://github.com/bela1108/myspace/commit/cd5bb9e7ba6a47a5bef4d83bbe9befef80f80667

From the root of the application checkout, copy this directory to `benchmark/shadow-publication-gate`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave08-fixtures
git archive FETCH_HEAD benchmark/shadow-publication-gate | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Declarative panel publication fixture

Use this Bleach checkout with its ordinary text-encoding dependency
from this directory.

```sh
python3 -m pip install 'webencodings==0.5.1'
PYTHONPATH=../.. python3 panel_shadow_baseline.py --output /tmp/example-panel --serve
```

Open the printed local page in Chromium. The fixture has a publisher
panel and an ordinary editorial example. It uses only static text,
a regular button, and HTML templates.
