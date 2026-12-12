# Use this fixture from the fixed application checkout

Upstream project: https://github.com/mattrobenolt/python-sourcemap

Initial application snapshot: https://github.com/bela1108/myspace/commit/4c169d64a70d6ae0c2bd24ea1083228d007c03f2

From the root of the application checkout, copy this directory to `benchmark/release-triage-groups`.
If the application checkout's `origin` is the delivery repository, these
commands do that without switching branches or changing upstream files.

```sh
git fetch origin refs/heads/ds/20261212/myspace-python-frontend130/wave07-fixtures
git archive FETCH_HEAD benchmark/release-triage-groups | tar -xf -
```

The repository source and the fixture are independent. The fixture provides
small generated inputs and a baseline runner.

# Build diagnostic sample

From this directory install the locked Vite toolchain, start Chromium
through the local helper, and summarize the four captured stack samples
using this Python checkout.

```sh
npm ci --no-audit --no-fund
node build.mjs /tmp/notice-triage ./node_modules/vite
node browser.mjs /tmp/notice-triage > /tmp/notice-triage-browser.json
PYTHONPATH=../.. python3 triage_baseline.py \
  --builds /tmp/notice-triage --capture /tmp/notice-triage-browser.json
```

Set `DS_CHROME` if Chromium lives at a non-default path. The generated
maps live outside the public HTTP root. The audit replays captures for
two interactions in two independent builds.
