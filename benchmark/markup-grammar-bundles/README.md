# Use this fixture from the fixed application checkout

Upstream project: https://github.com/lepture/mistune

Initial application snapshot: https://github.com/bela1108/myspace/commit/485a7c85a79ed8e2deb16d6d65209491d93506f3

From the root of the application checkout, copy this directory to `benchmark/markup-grammar-bundles`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave07-fixtures
git archive FETCH_HEAD benchmark/markup-grammar-bundles | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Mistune syntax grammar publication

Use the Mistune checkout with Python 3.11 or later, Node, Vite 7 and Highlight.js 11.11.1.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
npm install --prefix /tmp/mistune-grammar --no-audit --no-fund 'vite@7.2.2' 'highlight.js@11.11.1'
export DS_HIGHLIGHT=/tmp/mistune-grammar/node_modules/highlight.js
export DS_VITE_BIN=/tmp/mistune-grammar/node_modules/vite/bin/vite.js
python benchmark/markup-grammar-bundles/grammar_lab.py
```

The fixture publishes a real Vite release and serves native Mistune HTML. Open the printed loopback URL at `/plain`, `/markup`, `/embedded` and `/mixed`. Compare highlighted code with the original text and inspect the JavaScript resources in Chromium. The source snippets on the markup pages are displayed code examples. The `/audit` endpoint reports emitted build chunks and their actual response sizes.
