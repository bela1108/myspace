# Use this fixture from the fixed application checkout

Upstream project: https://github.com/django-compressor/django-compressor

Initial application snapshot: https://github.com/bela1108/myspace/commit/3264ab572974935315b72f5924692b47874478cf

From the root of the application checkout, copy this directory to `benchmark/classic-script-scope`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave05-fixtures
git archive FETCH_HEAD benchmark/classic-script-scope | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Classic script build example

Install the local Django Compressor checkout in a Python environment
with Django. Run the small build and loopback server from this directory.

```sh
python3 -m pip install -e ../..
PYTHONPATH=../.. python3 script_baseline.py --output /tmp/report-classic --serve
```

Open the printed server URL to check the widget status. The initial page
shows the order of the two registrations, read-only-setting feedback,
and the legacy declarations that are available to the page. Add
`--reverse` for the other authoring order.
