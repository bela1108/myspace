# Use this fixture from the fixed application checkout

Upstream project: https://github.com/litestar-org/litestar

Initial application snapshot: https://github.com/bela1108/myspace/commit/48d569c9a1fa22959a2bf99cfde0b9b028c3fb24

From the root of the application checkout, copy this directory to `benchmark/operation-schema-closure`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave09-fixtures
git archive FETCH_HEAD benchmark/operation-schema-closure | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Line inspection reference

Run from the Litestar checkout using Python 3.11 or later and the pinned
Swagger UI package.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . uvicorn
npm install --prefix .fixture-vendor --ignore-scripts swagger-ui-dist@5.35.0
DS_SWAGGER_DIR="$PWD/.fixture-vendor/node_modules/swagger-ui-dist" python benchmark/operation-schema-closure/schema_lab.py
```

Open the printed URL in Chromium. Select **East line**, inspect the generated
example and execute the request with **Try it out**. Repeat with **West line**.
The native Litestar document is at `/reference/openapi.json`. The full archive is
part of that document, although the inspection pane displays one line at a time.
Chromium Network and `/fixture-audit` expose the bytes used to present each line.
