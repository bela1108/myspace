# Use this fixture from the fixed application checkout

Upstream project: https://github.com/mozilla/bleach

Initial application snapshot: https://github.com/bela1108/myspace/commit/cd5bb9e7ba6a47a5bef4d83bbe9befef80f80667

From the root of the application checkout, copy this directory to `benchmark/appointment-fragments`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave05-fixtures
git archive FETCH_HEAD benchmark/appointment-fragments | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Appointment card cleaning fixture

From this directory run this Bleach checkout using Python and
`webencodings`.

```sh
python3 -m pip install 'webencodings==0.5.1'
PYTHONPATH=../.. python3 appointments_baseline.py --output /tmp/appointments --serve
```

Open the printed loopback URL for the assembled page. All 32 cards
come from simple HTML kept by the configured existing cleaner. The
driver prints its total number of full fragment parses. It also has
`--cards` for a reduced local observation.
