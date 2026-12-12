# Use this fixture from the fixed application checkout

Upstream project: https://github.com/django-compressor/django-compressor

Initial application snapshot: https://github.com/bela1108/myspace/commit/3264ab572974935315b72f5924692b47874478cf

From the root of the application checkout, copy this directory to `benchmark/css-layer-order`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave05-fixtures
git archive FETCH_HEAD benchmark/css-layer-order | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Conditional stylesheet build example

Install the compressor checkout in a Python environment with Django.
From this directory, build the release fixture as follows.

```sh
python3 -m pip install -e ../..
PYTHONPATH=../.. python3 layer_baseline.py --output /tmp/chart-layers --serve
```

The fixture prints the generated stylesheet and serves the one-page plot
key on loopback. Open the reported URL at 640 and 1024 CSS pixels. Add
`--implicit` to build the corresponding edition where the earlier
stylesheet declares its cascade layer through a rule block.
