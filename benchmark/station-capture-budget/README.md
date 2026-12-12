# Use this fixture from the fixed application checkout

Upstream project: https://github.com/adamchainz/django-htmx

Initial application snapshot: https://github.com/bela1108/myspace/commit/ad07849e1e354b2d434462c5867f27b9352f5e14

From the root of the application checkout, copy this directory to `benchmark/station-capture-budget`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave10-fixtures
git archive FETCH_HEAD benchmark/station-capture-budget | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Sensor grid transition fixture

Install the django-htmx checkout and Django. From this directory run

```sh
python3 -m pip install -e ../..
PYTHONPATH=../../src python3 sensor_transitions_baseline.py
```

Open `/report/east/` or `/report/west/` on the reported local origin
in Chromium. Change the draft input and click Refresh reading.
The two reports use different changed cards. The baseline uses the
HTMX 4 script supplied by django-htmx and the native document
View Transition API.
