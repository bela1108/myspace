# in-toto-approval-scope

Offline scope reconciliation for an approval record that is shared by
several build lines (for example a prerelease line and a formal/release
line built from the same change). The review reports who approved which
material revisions and which layout set, enforces explicit cross-line
sharing permits and names release package items that lack usable
attestation when same-named files use different source digests.

The tool is read-only and does not perform the full in-toto supply chain
verification; it is a companion offline review over approval, layout,
link-derived material and sharing-policy JSON bundles. The sample bundle
and a reproducible generator are available under
`samples/approval-scope/`.

```{eval-rst}
.. argparse::
  :ref: in_toto.approval_scope.build_parser
  :prog: in-toto-approval-scope
  :noepilog: true
```

## Example

Review the flagship negative sample and verify the approval signature
with the bundled test public key:

    python -m in_toto.approval_scope \
        --bundle samples/approval-scope/bundles/flagship-negative/bundle.json \
        --key samples/approval-scope/bundles/flagship-negative/approver_public.pem

The command exits `1` because the release item
`dist/myapp-1.4.0.tar.gz::src/app.py` uses a source digest that the
shared approval does not cover. Add `--format json` for the machine
report or `--output report.json` to persist it.
