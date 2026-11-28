# Reproducible risk reports

`oleid` is an offline file-format observer. Its table is useful for a single
scan, but the risk column is not enough evidence when an archived attachment
has to be explained months later: the scanner version or the classification
policy may have changed in the meantime.

`oletools.riskreport` adds a small, versioned evidence layer around the same
offline observations. It does not contact the network and does not re-read the
file after `oleid` has parsed it.

## What a report records

- `schema_version`: the report format, currently `1.0.0`.
- `policy`: policy name, version, rule snapshot and the snapshot fingerprint.
- `subject`: file name, SHA-256 and size.
- `observations`: stable observation IDs, values, observed risk, the rule that
  classified each observation, and the resulting severity.
- `decision`: the overall level and `contributors`, i.e. only the observations
  that actually affected the decision. Informational observations and absent
  features remain in `observations` but are not listed as decision inputs.
- `fingerprint`: a SHA-256 over the canonical report, used as the archive name.

Two reports are therefore reproducible even if the library is updated: the
scanner version is recorded in `generator`, and the rule snapshot is recorded
next to the observations it classified.

## Usage

Scan a document and list only the decision inputs:

```
python -m oletools.riskreport scan attachment.docx
```

The regular `oleid` CLI can emit the same report with `oleid --json`, without
the banner text, so the output can be piped directly into a JSON consumer.

Show all offline observations as well:

```
python -m oletools.riskreport scan attachment.docx --all
```

Archive a report. Archives are content-addressed by the report fingerprint and
are never overwritten:

```
python -m oletools.riskreport archive attachment.docx --dir reports/
```

Compare a preserved report with today's scan:

```
python -m oletools.riskreport compare reports/<old>.json attachment.docx
```

The comparison reports:

- decision changes and changes to the set of decision inputs,
- policy version and rule-snapshot changes, including rule additions,
  removals and field changes,
- observation additions, removals and value/risk/severity/rule changes,
- an `attribution` list that names the observation and/or policy rule behind
  each decision-relevant change.

The same information is available from Python:

```python
from oletools import riskreport

old = riskreport.load_report('reports/<old>.json')
new = riskreport.build_report('attachment.docx')
diff = riskreport.compare_reports(old, new)
print(riskreport.format_diff(diff))
```

`OleID.get_report()` returns the same report after an existing `check()` run,
without scanning the file twice.

## Policy versions

The built-in policy is `oleid-offline` `1.0.0`. A policy is an ordered list of
rules matching an observation ID and its observed risk. The first matching
rule decides the severity and whether the observation is a decision input.

Print the active policy:

```
python -m oletools.riskreport policy --json
```

Pass a modified policy with `--policy FILE`. Bump `version` whenever rules
change. The rule-snapshot fingerprint is still compared independently, so a
silent rule edit without a version bump is also visible in the diff.

## Legacy reports

`load_report()` accepts older JSON shapes containing `indicators`, `results`
or a bare list of indicator rows. It maps legacy indicator names to stable
IDs, re-evaluates missing classifications with the current default policy and
adds a `migration` block. The source file is never rewritten.

## Preserved baselines

`tests/riskreport/baseline/` contains reports for three ordinary Word
documents (`harmless-clean.doc`, `.docx` and `.docm`) generated before any
rule replacement. They record that the documents were benign under policy
`1.0.0` with no decision inputs. The tests rebuild each report and compare it
byte-for-value with the preserved JSON, so a later rule change that silently
moves the decision is caught and can be attributed.
