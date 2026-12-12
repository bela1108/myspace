# Use this fixture from the fixed application checkout

Upstream project: https://github.com/evansd/whitenoise

Initial application snapshot: https://github.com/bela1108/myspace/commit/b58795b6a6e9d77a2b11f3cff06b1ef6cc89768d

From the root of the application checkout, copy this directory to `benchmark/launch-manifest-paths`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave09-fixtures
git archive FETCH_HEAD benchmark/launch-manifest-paths | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Launch manifest fixture

From this directory in the WhiteNoise checkout, run a local release.

```sh
PYTHONPATH=../../src python3 manifest_baseline.py --output /tmp/catalogue-release-one --revision one
```

Open `/north/` and `/south/` on the reported origin. Use Chromium
DevTools Application → Manifest to inspect each manifest and its icon.
GET `/observed` on the same origin to see requests for icon files. To
move the release files to a different revision directory, use
`--revision two --output /tmp/catalogue-release-two`.
