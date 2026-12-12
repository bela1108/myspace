# Use this fixture from the fixed application checkout

Upstream project: https://github.com/miracle2k/flask-assets

Initial application snapshot: https://github.com/bela1108/myspace/commit/6aafff4db13e99dfe36157ceedcf8ad396b8babc

From the root of the application checkout, copy this directory to `benchmark/css-namespace-merge`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave07-fixtures
git archive FETCH_HEAD benchmark/css-namespace-merge | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Flask-Assets mixed HTML and SVG labels

Use the Flask-Assets source checkout and its normal Flask and webassets dependencies.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . flask webassets
python benchmark/css-namespace-merge/namespace_lab.py
```

Open the printed loopback URL in Chromium. The default page uses the native three-input Flask-Assets bundle. The `/reference` page loads the original three stylesheets separately. Inspect the four sample labels at 480 px and at 1280 px, including their fill, letter spacing, and SVG link weight. Chromium Network shows stylesheet requests. The local `/audit` route reports asset sizes.
