# Use this fixture from the fixed application checkout

Upstream project: https://github.com/django-compressor/django-compressor

Initial application snapshot: https://github.com/bela1108/myspace/commit/3264ab572974935315b72f5924692b47874478cf

From the root of the application checkout, copy this directory to `benchmark/compressor-data-scripts`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave09-fixtures
git archive FETCH_HEAD benchmark/compressor-data-scripts | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Mixed script and data blocks

Install the Django Compressor checkout with Django. From this directory
run the local fixture as follows.

```sh
python3 -m pip install -e ../..
PYTHONPATH=../.. python3 data_blocks_baseline.py --output /tmp/data-islands
```

Open `/folio/atlas/` and `/folio/market/` on the printed origin. Both
use the same source scripts. The page-local catalogue and descriptive
JSON differ. The resulting script URL and data markup are visible in
the local response.
