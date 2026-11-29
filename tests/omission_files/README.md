# Omission assessment fixture

This directory contains a small signed in-toto layout and one signed Link
receipt per step. The layout is signed with `tests/pems/rsa_private_unencrypted.pem`
and the links with `tests/pems/ed25519_private_unencrypted.pem`.

`policy.json` registers four omittable steps:

- `full-release-audit` costs 90 and is the only verified source for
  `dist/pkg.whl::signature` and `dist/pkg.whl::malware`.
- `license-a` costs 13 and duplicates the license/provenance duties.
- `license-b` costs 11 and duplicates the same duties.
- `baseline-review` costs 2 and is the cheapest source for those duties.

The release-required coverage lists all four duties. The exact minimum-cost
retained cover is `full-release-audit` + `baseline-review` (90 + 2), so the
maximum-cost safe deletion set is `license-a` + `license-b` (13 + 11 = 24).

Run the assessment from the repository root:

```sh
python -m in_toto.in_toto_assess_omissions \
  --layout tests/omission_files/root.layout \
  --layout-key tests/omission_files/layout.pub \
  --link-dir tests/omission_files \
  --policy tests/omission_files/policy.json
```

