# Use this fixture from the fixed application checkout

Upstream project: https://github.com/lepture/mistune

Initial application snapshot: https://github.com/bela1108/myspace/commit/485a7c85a79ed8e2deb16d6d65209491d93506f3

From the root of the application checkout, copy this directory to `benchmark/manual-playback-memory`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave10-fixtures
git archive FETCH_HEAD benchmark/manual-playback-memory | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Playback in nested archive folds

Use the Mistune checkout, Chromium and an ffmpeg build with libvpx-vp9.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python benchmark/manual-playback-memory/playback_lab.py
```

The fixture builds six short synthetic WebM clips and prints its loopback URL.
Expand **aurora → belt** and play it. Close its parent, then expand
**delta → shaft** and play it to a different position. Switch back and use
each branch's play button again. The guide also has a native intra-page
link to nested **Blueshift** instructions. Use Chromium's Network panel and
the video elements' `currentTime`, `getVideoPlaybackQuality()` and `buffered`
values to examine the loaded media. `/audit` reports video HTTP reads.
