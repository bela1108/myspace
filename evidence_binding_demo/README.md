# Evidence Binding Scenario Demo

This directory is a self-contained, runnable acceptance scenario for the
detect-secrets file-evidence binding feature added in
detect_secrets/core/evidence.py (CLI: detect-secrets evidence).

It uses only temporary directories, a temporary git repository and harmless
fake AWS-style placeholder key IDs. No real secrets and no network access.

## Run

    bash evidence_binding_demo/run_demo.sh

The runner uses the repository .venv Python when present and writes all
artifacts plus verification.md into evidence_binding_demo/runtime/.

To run the scenario script directly:

    .venv/bin/python evidence_binding_demo/run_scenario.py --out /tmp/evidence-runtime

## What the scenario checks

The script builds two commits in a temporary repo:

1. Approved state: config/settings.env with placeholder A,
   lib/shared.txt with placeholder C, old/legacy.txt with placeholder R.
2. Switched state: config/settings.env replaced with placeholder B,
   lib/shared.copy.txt added as an equal-content copy of lib/shared.txt,
   old/legacy.txt renamed to renamed/legacy-moved.txt, and a new unapproved
   new/extra.txt with placeholder N.

It then switches the workspace back to the approved commit for approval and the
approval scan, and to the switched commit for binding and reporting. The 14
checks verify:

- the manifest pins exactly the three approved file objects;
- the approval scan attributes the approved placeholder observations;
- auto mode classifies bound / renamed / replaced correctly and requires a
  rescan only for the replaced object;
- the rename is confirmed by SHA-256 and a git rename entry;
- the equal-content copy is recorded as a location of the approved object;
- the unrelated new file is reported as unapproved;
- strict path mode treats the renamed object as missing and requires rescan,
  showing the team-selectable policy difference;
- the report is keyed by the approved paths;
- the replaced object's active observation is the new rescan finding while the
  approval finding is kept as superseded history;
- the copy and rename objects retain the original approval-scan observations
  with their original scan id and carried=true (the report keeps the right
  observer's observations);
- every JSON artifact contains hashes/metadata only, never the placeholder
  plaintext.

The generated verification.md includes a per-file table of the retained
observation origin (scan id / stage / carried flag).

## Related tests

    .venv/bin/pytest tests/core/evidence_binding_test.py -q
