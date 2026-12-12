# Use this fixture from the fixed application checkout

Upstream project: https://github.com/lepture/mistune

Initial application snapshot: https://github.com/bela1108/myspace/commit/485a7c85a79ed8e2deb16d6d65209491d93506f3

From the root of the application checkout, copy this directory to `benchmark/progressive-notes`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave07-fixtures
git archive FETCH_HEAD benchmark/progressive-notes | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Progressive Markdown notes fixture

Run from the Mistune checkout in a Python virtual environment.

```sh
python -m pip install -e .
node benchmark/progressive-notes/mistune-progressive-browser.mjs "$(command -v python)"
```

The loopback editor prints synthetic notes in a paced EventSource stream.
The runner observes the visible lead paragraph before releasing the later
notes and then examines the final markup, stream bytes and parser input
count. The browser is actual Chromium, using Node 22+. Set DS_CHROME to
locate the executable if necessary.
