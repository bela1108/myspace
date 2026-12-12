# Use this fixture from the fixed application checkout

Upstream project: https://github.com/evansd/whitenoise

Initial application snapshot: https://github.com/bela1108/myspace/commit/b58795b6a6e9d77a2b11f3cff06b1ef6cc89768d

From the root of the application checkout, copy this directory to `benchmark/clip-caption-clock`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave10-fixtures
git archive FETCH_HEAD benchmark/clip-caption-clock | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Clip-caption release fixture

From this directory in the WhiteNoise checkout, run

```sh
PYTHONPATH=../../src python3 scene_captions_baseline.py --output /tmp/scene-captions
```

Open `/en.html` and `/fr.html` on the local origin. Each page displays
two synthetic two-second clips. The source intervals in milliseconds
are recorded on each media element. The captions use the source
recording's timestamps, which you can inspect in each local WebVTT file.
