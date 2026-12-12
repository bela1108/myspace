# Use this fixture from the fixed application checkout

Upstream project: https://github.com/sphinx-doc/sphinx

Initial application snapshot: https://github.com/bela1108/myspace/commit/c9fa28ffd09fd2ca141007979594cb8817ae35cf

From the root of the application checkout, copy this directory to `benchmark/literal-context`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave09-fixtures
git archive FETCH_HEAD benchmark/literal-context | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Workshop syntax excerpts

From the pinned Sphinx checkout and a fresh Python virtual environment, install
Sphinx and run the local Chromium probe.

```sh
python -m pip install -e .
node benchmark/literal-context/literal-context-browser.mjs "$(command -v python)"
```

Node 22 or later and a local Chromium are needed. Set DS_CHROME to the Chrome
executable if it is outside the default macOS location. The generated project
uses Sphinx literalinclude with original line numbers for each excerpt. The two
source files have pairs of identical selected bytes at the same line offsets.
The probe reports the Python lexer work and the real visual token, line number,
and code text returned by Chromium. The fixture generates all inputs locally.
