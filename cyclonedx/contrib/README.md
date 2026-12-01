# CycloneDX Contrib Extensions

This directory contains community-contributed functionality that extends the capabilities of the CycloneDX core library.  
Unlike the modules in `../`, these features are not part of the official CycloneDX specification and may vary in stability, scope, or compatibility.

## Contents
- Utilities, helpers, and experimental features developed by the community
- Optional add-ons that may facilitate or enhance use of the CycloneDX core library
- Code that evolves independently of the CycloneDX specification

### BOM lineage and admission

`cyclonedx.contrib.bom.lineage` provides an offline comparison between a
previously admitted BOM and a newer BOM. Unchanged components can inherit an
admission by canonical component identity. A split or a merge may also inherit
history, but only when an explicit build activity proves the transition; every
new or source-changed component is listed separately as requiring review. The
admission ledger is append-only and can be stored as local JSON:

```python
from cyclonedx.contrib.bom.lineage import AdmissionLedger, BuildActivity, reconcile

ledger = AdmissionLedger.load('admissions.json')
report = reconcile(previous_bom, current_bom, ledger=ledger, activities=(build_activity,))
print(report.format())
```

For a fully offline command-line check, use
`python -m cyclonedx.contrib.bom.lineage --help`.

## Notes
- Contrib modules are optional and not required for strict compliance with the CycloneDX standard.
- They may change more frequently than the core and are not guaranteed to follow the same versioning rules.
- Users should evaluate these modules carefully and consult documentation or source comments for details.

## Contributing
Contributions are welcome. To add an extension:
1. Follow the contribution guidelines in the main repository.
2. Place your code in a clearly named subfolder or file under `contrib/`.
3. Provide documentation and tests to ensure clarity and maintainability.  
