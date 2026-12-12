# Use this fixture from the fixed application checkout

Upstream project: https://github.com/MrBin99/django-vite

Initial application snapshot: https://github.com/bela1108/myspace/commit/aecd6ddb5e8d7a70dba185fdd6234e724d6d7d98

From the root of the application checkout, copy this directory to `benchmark/lazy-registrations`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave08-fixtures
git archive FETCH_HEAD benchmark/lazy-registrations | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Catalogue registration fixture

Install the Django Vite checkout. From this directory compile the
small local synthetic package and serve the resulting production build.

```sh
python3 -m pip install -e ../..
npm ci --no-audit --no-fund
node build.mjs /tmp/catalogue-registration ./node_modules/vite
PYTHONPATH=../.. python3 serve.py /tmp/catalogue-registration/site
```

Open the printed loopback URL and select Details and Audit in either
order. The devtools network view shows the real built files. The
generated package is a fixture and requires no package download.
