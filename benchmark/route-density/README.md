# Use this fixture from the fixed application checkout

Upstream project: https://github.com/miracle2k/webassets

Initial application snapshot: https://github.com/bela1108/myspace/commit/c0c6669754b4e2fb0fda4f7e1b3905243610f2a6

From the root of the application checkout, copy this directory to `benchmark/route-density`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave05-fixtures
git archive FETCH_HEAD benchmark/route-density | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Camera route background fixture

From this directory run the normal build and local preview against this
Webassets checkout.

```sh
PYTHONPATH=../../src python3 route_cards_baseline.py --output /tmp/route-cards --serve
```

The fixture prints a loopback URL for two cards made from separate CSS
inputs. Both have locally authored ordinary PNGs. Open the page at 1x
and 2x device pixel ratios. The bundled output lives at
`/dist/cards.css`.
