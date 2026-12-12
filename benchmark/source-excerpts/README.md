# Use this fixture from the fixed application checkout

Upstream project: https://github.com/sphinx-doc/sphinx

Initial application snapshot: https://github.com/bela1108/myspace/commit/c9fa28ffd09fd2ca141007979594cb8817ae35cf

From the root of the application checkout, copy this directory to `benchmark/source-excerpts`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave04-fixtures
git archive FETCH_HEAD benchmark/source-excerpts | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Seating handbook excerpt fixture

Install the local Sphinx checkout in a Python environment. From this
directory build the synthetic handbook as follows.

```sh
python3 -m pip install -e ../..
PYTHONPATH=../.. python3 seating_baseline.py --output /tmp/seating-reference
```

The driver generates the JavaScript listing, publishes the 32 chapter
pages and prints the existing excerpt output counts and input read
count. Check the generated `sphinx.log` for warnings. The public
rendered HTML is in the `site` subdirectory.

```sh
python3 -m http.server --bind 127.0.0.1 --directory /tmp/seating-reference/site 8090
```

Open `/panel-00.html` for the first excerpt. The driver also supports a
changed-source build with `--changed`.
