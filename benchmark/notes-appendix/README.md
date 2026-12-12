# Use this fixture from the fixed application checkout

Upstream project: https://github.com/lepture/mistune

Initial application snapshot: https://github.com/bela1108/myspace/commit/485a7c85a79ed8e2deb16d6d65209491d93506f3

From the root of the application checkout, copy this directory to `benchmark/notes-appendix`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave06-fixtures
git archive FETCH_HEAD benchmark/notes-appendix | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Service notes browser fixture

Run from this directory against the Mistune checkout.

```sh
PYTHONPATH=../../src python3 service_notes_baseline.py --output /tmp/service-notes --serve
```

Open the printed local URL and toggle Supplement. The heading also
supports an initial `#manual-supplement` deep link. The report prints
the encoded size of the initial HTML. The document is synthetic and
contains a nested legend, a code example, reference links and 384 rows.
