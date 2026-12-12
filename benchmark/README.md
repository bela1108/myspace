# Local publication fixture

From this directory in the benchmark checkout, render a repeatable set of synthetic review cards with the current HTML renderer.

```sh
PYTHONPATH=../src python3 publication_baseline.py --cards 128 --output /tmp/mistune-review-benchmark.html
```

This requires only Python and the checkout's source tree. Omit `--output` to write the HTML to standard output. Every label and annotation is synthetic.
