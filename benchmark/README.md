# Local release fixture

From this directory in the benchmark checkout, this builds two small asset channels with three authored parts each. It measures three release phases and executes the public chunk in Node.

```sh
npm ci --ignore-scripts --no-audit --no-fund
PYTHONPATH=../src python3 tsmap_baseline.py
```

Add `--serve` to retain the loopback-only output while the process runs. The server prints its address. The fixture directory printed in the report contains temporary build outputs and synthetic inputs only. Press Control-C to end the server.
