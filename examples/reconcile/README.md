# Offline component reconciliation

This example reconciles a complete HQ CycloneDX inventory with a legacy branch
inventory that was exported through an older schema and lost fields.

The question is intentionally narrow: **which legacy entries can an auditor
reuse as-is?**

## Outcomes

| Machine value | Chinese label | Meaning | Reuse |
| --- | --- | --- | --- |
| `equivalent` | 确定等价 | At least one content identity clue agrees and no content identity contradicts. | Directly reusable. |
| `insufficient` | 信息不足 | No contradiction, but the source does not contain a strong enough identity clue. | Manual review. |
| `conflict` | 确认冲突 | Content identities contradict, identity coordinates contradict without a strong match, or a withdrawal proof covers the identity. | Do not reuse. |

Names are never treated as proof. A legacy record containing only
`group/name/version` stays `insufficient`, even when the display name is
identical to an HQ component.

## Evidence rules

* Content identity: `purl`, `cpe`, `hash`, `swhid`, `omniborId`, `swid`.
  These can prove `equivalent` when they agree. Two different PURLs/CPEs or
  different digests for the same hash algorithm prove `conflict`.
* Coordinates: `group`, `name`, `version`. These locate a candidate and can
  confirm a conflict when both sides supply different values. They cannot
  prove `equivalent` on their own.
* Context: `bom-ref`, `type`, supplier, properties, external references and
  source occurrences. These are preserved in the report but are not used as
  cross-document identity. A `bom-ref` is local to one BOM.
* Evidence is captured from the source document before it is normalized. Each
  claim has a JSON pointer or XML path, so the reviewer can check the original
  field instead of trusting a derived value.
* Evidence inside `component.evidence.identity` is preserved as an
  `origin: "evidence"` claim, including confidence and analysis methods.

## Shared candidates

Candidate matching is done by name, combined `group/name`, PURL, CPE, hashes,
SWHID, OmniBOR ID and SWID. A legacy entry is never merged into another legacy
entry by display name.

When several legacy entries point to the same HQ candidate, the report keeps
all entries and emits a `candidateGroups` section with `shared: true` and the
complete evidence for every entry. The two `shared-util` entries in the sample
show this: one has a matching PURL and is reusable; the degraded one has only
name/version and requires review.

## Withdrawal proof

`--withdrawn` accepts:

* a JSON withdrawal certificate with `withdrawals`, `withdrawn`,
  `withdrawnComponents`, `revocations` or `retractions`;
* a CycloneDX JSON/XML BOM whose components are withdrawn identities;
* a CycloneDX VEX JSON/XML file whose `analysis.state` is `false_positive`,
  `resolved` or `resolved_with_pedigree`;
* a line-oriented text file containing PURLs, CPEs, hashes, SWHIDs or
  `name@version` claims.

A confirmed withdrawal overrides a matching identity and forces `conflict`.
Name/version-only withdrawal matches are `insufficient`, never direct reuse.

## Run the demo

```bash
python examples/reconcile/run.py
```

or use the module/CLI directly:

```bash
python -m cyclonedx.contrib.bom.reconcile \
  examples/reconcile/authority-bom-1.6.json \
  examples/reconcile/branch-bom-1.4.xml \
  --withdrawn examples/reconcile/withdrawal-certificate.json \
  --format text
```

The checked-in inputs use two schema versions:

* `authority-bom-1.6.json` — complete HQ identity fields, including PURL,
  hashes and `evidence.identity`;
* `branch-bom-1.4.xml` — legacy XML export with selected fields omitted.

Expected result:

```text
equivalent   确定等价   3
insufficient 信息不足   2
conflict     确认冲突   2
directly reusable:     3
```

The reusable entries are `lib-alpha` (PURL), `lib-beta` (hash only in the
legacy export) and the non-degraded `shared-util` entry (PURL).

Generated reports:

* `reconciliation-report.json` — machine-readable report with `entries`,
  `sourceClaims`, field-level `evidence`, `withdrawal` matches, `summary`,
  `directlyReusable` and `candidateGroups`;
* `reconciliation-report.txt` — auditor-oriented text report that repeats the
  full basis for every shared candidate.

## Python API

```python
from cyclonedx.contrib.bom.reconcile import load_inventory, load_withdrawals, reconcile

report = reconcile(
    load_inventory('authority-bom-1.6.json'),
    load_inventory('branch-bom-1.4.xml'),
    load_withdrawals('withdrawal-certificate.json'),
)

for entry in report.entries:
    print(entry.legacy.bom_ref, entry.verdict, entry.reusable)
    for match in entry.matches:
        for evidence in match.evidence:
            print(' ', evidence.field_name, evidence.relation, evidence.left_sources,
                  evidence.right_sources)
```

`reconcile()` also accepts two `Bom` objects or two iterables of `Component`.
Use `report.to_dict()`, `report.to_json()` or `report.to_text()` for output.
