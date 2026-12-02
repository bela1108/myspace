# Compliance audit example

This directory contains two local CycloneDX BOMs that record the same
`cyclonedx-python-lib` component:

- `business-main.bom.json` is the live business process;
- `decommissioned-ops-tool.bom.json` is the retired operations tool.

`audit-manifest.json` supplies deployment context, the observed caller/purpose
pairs, and two separate approvals. Run it with:

```shell
python -m cyclonedx.audit --input examples/compliance/audit-manifest.json
```

The running process is authorized for `runtime-sbom-rendering` in the
`production` scope as a `business-process`. The retired tool has its own grant
for `decommission-verification` in the `decommissioned` scope as an
`operations-tool`; the main-process approval is never reused for it.
