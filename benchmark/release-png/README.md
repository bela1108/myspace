# Use this fixture from the fixed application checkout

Upstream project: https://github.com/miracle2k/webassets

Initial application snapshot: https://github.com/bela1108/myspace/commit/c0c6669754b4e2fb0fda4f7e1b3905243610f2a6

From the root of the application checkout, copy this directory to `benchmark/release-png`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave04-fixtures
git archive FETCH_HEAD benchmark/release-png | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Workshop image release fixture

Build the synthetic preview from this directory against the Webassets
checkout. Python's standard library creates the three PNGs.

```sh
PYTHONPATH=../../src python3 workshop_baseline.py --output /tmp/workshop-images
```

The driver reports each image's encoded size, whether Webassets selected a
data URL, and which synthetic text-chunk fields are present in the result.
The `release` subdirectory contains the HTML, CSS bundle, and the source
assets selected by the fixture's normal release copy. The `masters`
directory is a separate authoring input and is outside the public server
root.

```sh
python3 -m http.server --bind 127.0.0.1 --directory /tmp/workshop-images/release 8090
```
