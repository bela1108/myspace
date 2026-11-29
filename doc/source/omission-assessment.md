# Read-only omission assessment

`in-toto-assess-omissions` evaluates whether redundant step receipts can be
removed while preserving the coverage required for a release. It only reads
metadata. Dynamic `inspect` commands are rejected before verification because
they execute commands and have no persisted Link receipt that can be assessed
offline.

## Evidence model

Each assessable step has a verified Link receipt. The signed byproduct
`review_duties` declares the duties that the receipt covers:

```json
{
  "review_duties": [
    {"material": "dist/pkg.whl", "duty": "signature"},
    {"material": "dist/pkg.whl", "duty": "malware"}
  ]
}
```

A duty token is the exact pair `material::duty`. A claimed material must also
be present in the signed link's `materials` map. Tokens are non-shareable across
materials: `dist/a.whl::license` does not cover `dist/b.whl::license`, even
though the duty name is the same. For threshold links, only duties present in
every valid link for the step are trusted.

## Policy

The caller registers only checks that are candidates for omission, and the
coverage that must remain for release:

```json
{
  "omittable": {
    "full-release-audit": 90,
    "license-a": 13,
    "license-b": 11,
    "baseline-review": 2
  },
  "required_coverage": [
    "dist/pkg.whl::signature",
    "dist/pkg.whl::malware",
    "dist/license.csv::approval",
    "dist/provenance.json::review"
  ]
}
```

The solver minimizes the cost of the retained omittable steps that cover the
required tokens, which is equivalent to maximizing the total cost of the
deleted steps. A step that is not registered as omittable is fixed evidence.

## Failure behavior

If layout or Link verification fails, or a required token has no verified,
material-bound receipt, the assessor authorizes no deletions. The report lists
the missing coverage or verification error and marks every omittable step for
conservative retention. Malformed or opaque receipt duties also pin their step,
because omission cannot be certified from that evidence.

## Contrast fixture

`tests/omission_files` is a small signed layout with four step receipts. The
90-cost `full-release-audit` is the only source for the wheel signature and
malware duties, so it cannot be deleted. `license-a` (13) and `license-b` (11)
duplicate the license/provenance duties of the cheaper `baseline-review` (2),
so both can be deleted for a total saved cost of 24:

```sh
python -m in_toto.in_toto_assess_omissions \
  --layout tests/omission_files/root.layout \
  --layout-key tests/omission_files/layout.pub \
  --link-dir tests/omission_files \
  --policy tests/omission_files/policy.json
```

