# in-toto-verify

```{eval-rst}
.. argparse::
  :ref: in_toto.in_toto_verify.create_parser
  :prog: in-toto-verify
  :noepilog: true
```

```{eval-rst}
.. argparse-epilog::
  :ref: in_toto.in_toto_verify.create_parser
  :prog: in-toto-verify
```

## Offline receipt cross-check

The optional `--receipts` argument accepts a JSON object that maps delivered
artifact paths to hash dictionaries (or to a SHA-256 string), for example:

```json
{
  "release/linux.deb": {
    "sha256": "1111111111111111111111111111111111111111111111111111111111111111"
  },
  "release/mac.pkg": {
    "sha256": "2222222222222222222222222222222222222222222222222222222222222222"
  }
}
```

A JSON list can add per-artifact material obligations. Each receipt is checked
independently, even when several artifacts reference the same material:

```json
[
  {
    "path": "release/linux.deb",
    "sha256": "1111111111111111111111111111111111111111111111111111111111111111",
    "materials": ["release/source.tar"]
  },
  {
    "path": "release/mac.pkg",
    "sha256": "2222222222222222222222222222222222222222222222222222222222222222",
    "materials": {
      "release/source.tar": {
        "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      },
      "release/license.txt": {
        "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      }
    }
  }
]
```

`--signoff <path>` writes the JSON report, including the artifact-to-step
signoff rows and a separate `unresolved` list for artifacts that are missing,
have mismatching digests, were not produced by any step, or do not satisfy their
material obligations.
