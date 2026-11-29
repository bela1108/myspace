# Replaying a sealed oletools review

`olereplay` answers a narrow forensic question:

> The original Office archive is gone and only a signed-off summary remains.
> Which of the old conclusions can be replayed against the member bytes that
> are still readable today, and which must remain historical facts only?

It does not treat a missing member as a pass. It does not treat a historical
sign-off as a current pass. Every conclusion records the strongest material
level that was actually available to the replay run.

## Inputs

Two inputs are enough:

1. A sealed summary in JSON. It records the sign-off metadata, the archive
   digest (recommended), the members and their digests, which members were
   actually checked, and the conclusions with their material requirements.
2. Today's material, if any: either the original artifact, a directory of
   recovered members named by their archive paths, or both. Recovered members
   fill gaps that the artifact cannot provide. With neither, the report is a
   sealed-only historical register and contains no current passes.

All checks are local and offline. The acceptance tests use ordinary synthetic
OOXML documents and JSON record stand-ins only.

## Replay levels

| Level | Meaning | What can be rerun |
|---|---|---|
| `L3-container-bytes` | The full original container is readable. | Container-scoped oletools checks such as VBA macro detection, encryption detection, file type, and `oleid` indicators. |
| `L2-member-bytes` | Every required member is readable, but the full container is not available. | Member-scoped checks such as digests, member presence, and OOXML relationship scanning over the recovered members. |
| `L1-sealed-summary` | Only the sealed summary and its digests remain. | Nothing current. The signed conclusion is preserved as a historical fact. |
| `L0-assertion` | Neither bytes nor an attested sealed digest are available. | Nothing. The statement is only an assertion in the record. |

A conclusion is labeled `replayed-pass` only when all of the following hold:

* every required member or the full container is readable today;
* the material is anchored to the sealed summary by a matching archive or
  member SHA-256;
* the oletools static check reruns successfully and matches the sealed
  criterion.

If the material is missing, the status is `historical-only` or
`partial-material`, the current verification is `unknown`, and the old
conclusion is not upgraded.

## Statuses

| Status | Current verification | Meaning |
|---|---|---|
| `replayed-pass` | `pass` | Required material is readable, anchored, and the static check matches. |
| `replayed-fail` | `fail` | Required material is readable and anchored, but the check does not match the sealed criterion. |
| `material-changed` | `unknown` | Bytes are readable but differ from the sealed digest. Any observation is informational, not a replay. |
| `historical-only` | `unknown` | No required bytes are readable. The sealed conclusion remains a historical fact. |
| `partial-material` | `unknown` | Some, but not all, required members are readable. |
| `not-covered` | `unknown` | The sealed summary did not record the required member or container as checked. |
| `inconclusive` | `unknown` | The check could not be anchored or executed. |

Each conclusion also records `historical_basis`: `sealed-summary` when the
sign-off summary attests that the required material was checked, otherwise
empty. This keeps the source of a historical fact explicit in the JSON.

`ReplayReport._validate()` enforces the invariant mechanically: a conclusion
whose level is `L0` or `L1` can never have a current pass, and a current pass
always requires `L2`/`L3` material with an anchored identity.

Reports contain no wall-clock timestamp and use basenames rather than absolute
paths. Running the same inputs twice therefore produces the same JSON; content
identity is carried by SHA-256 values.

## Member correspondence

The report's member table is the three-way map requested by a successor:

| Column | Meaning |
|---|---|
| `checked_at_signoff` | The sealed summary says this member was actually examined. |
| `readable_today` | Member bytes are available now, from the artifact or a recovery directory. |
| `required_by` | Claim IDs whose conclusions depend on this member. |
| `source` | `artifact` or `recovered`. |
| `sealed_sha256` / `today_sha256` | Identity comparison between sign-off and today. |
| `digest_match` | `true`, `false`, or empty when no sealed digest exists. |

Members that exist only in the sealed summary and members that are readable
only today both appear in the table. That makes missing material and new
material visible instead of silently dropping either side.

Example shape for a synthetic document after partial recovery:

| Member | Checked at sign-off | Readable today | Required by |
|---|---:|---:|---|
| `word/document.xml` | true | true | C1 |
| `_rels/.rels` | true | true | C2 |
| `word/_rels/document.xml.rels` | true | false | C2 |
| `@container` | true | false | C3 |

Here C1 can replay at `L2-member-bytes` and may become `replayed-pass`; C2
is `partial-material` at `L1-sealed-summary`; C3 is `historical-only` at
`L1-sealed-summary`. Only C1 can carry a current pass.

## Sealed summary example

```json
{
  "schema": "oletools-replay-sealed/1",
  "name": "synthetic.docx",
  "signoff": {"date": "2025-01-02", "container_checked": true},
  "archive": {"sha256": "<archive sha256>"},
  "members": {
    "[Content_Types].xml": {"sha256": "<sha256>", "size": 622, "checked": true},
    "word/document.xml": {"sha256": "<sha256>", "size": 245, "checked": true},
    "word/_rels/document.xml.rels": {"sha256": "<sha256>", "size": 312, "checked": true}
  },
  "claims": [
    {
      "id": "C1",
      "statement": "the signed document part is unchanged",
      "kind": "member_digest",
      "requires": ["word/document.xml"],
      "expected": {"word/document.xml": "<sha256>"}
    },
    {
      "id": "C2",
      "statement": "there are no external relationships",
      "kind": "external_relationships",
      "requires": ["_rels/.rels", "word/_rels/document.xml.rels"],
      "expected": 0
    },
    {
      "id": "C3",
      "statement": "there are no VBA macros",
      "kind": "vba_macros",
      "requires": ["@container"],
      "expected": false
    }
  ]
}
```

Supported `kind` values:

| Kind | Required material | oletools check |
|---|---|---|
| `member_digest` | member names | SHA-256 over member bytes enumerated by `oletools.ooxml` or `olefile` |
| `member_present` | member names | member inventory |
| `external_relationships` | `.rels` members or `@container` | `oletools.oleobj.find_external_relationships` |
| `vba_macros` / `macro_presence` | `@container` | `oletools.olevba.VBA_Parser.detect_vba_macros` |
| `encryption` | `@container` | `oletools.crypto.is_encrypted` |
| `file_type` | `@container` | `oletools.ftguess.FileTypeGuesser` |
| `oleid_indicator` | `@container` | selected `oletools.oleid` indicators |

If `checked` is omitted for a member, it is inferred from whether a claim
requires it. An explicit `false` always wins, which is how a conclusion that
was never actually checked becomes `not-covered`.

## CLI

```bash
python -m oletools.replay \
  --sealed sealed.json \
  --artifact original.docx \
  --members-dir recovered/ \
  --format markdown \
  --output replay-report.md
```

Omit `--artifact` and `--members-dir` to render the sealed summary alone.

Use `--format json` for a machine-readable report. `--fail-on-unverified`
returns exit code 1 unless every conclusion is replayed now;
`--fail-on-replay-failure` returns exit code 1 on `replayed-fail` or
`material-changed`.

The installed entry point is `olereplay`.

## Acceptance tests

```bash
python -m unittest discover -s tests/replay -v
```

The suite builds synthetic DOCX files, signs a stand-in sealed summary, then
exercises four situations:

* full artifact: member and container conclusions replay;
* recovered subset: member conclusions replay at `L2`, container conclusions
  stay historical at `L1`;
* missing or changed material: no conclusion becomes a current pass;
* report validation: a forged historical upgrade is rejected.
