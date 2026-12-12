# Use this fixture from the fixed application checkout

Upstream project: https://github.com/miracle2k/flask-assets

Initial application snapshot: https://github.com/bela1108/myspace/commit/6aafff4db13e99dfe36157ceedcf8ad396b8babc

From the root of the application checkout, copy this directory to `benchmark/jinja-include-switch`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave06-fixtures
git archive FETCH_HEAD benchmark/jinja-include-switch | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Template-generated preview fixture

Install this Flask-Assets checkout in a Python environment, then run
the loopback demo from this directory.

```sh
python3 -m pip install -e ../..
PYTHONPATH=../../src python3 preview_baseline.py --output /tmp/template-preview
```

Open `/view/warm` and `/view/cool` on the printed local origin. The
synthetic site's `POST /edit/selected`, `/edit/choose`,
`/edit/newly-selected`, `/edit/obsolete` and `/edit/common` endpoints
apply the listed edits to the synthetic templates. `GET /counts`
reports actual asset filter applications by panel. Run with a new
output directory for a cold replay.
