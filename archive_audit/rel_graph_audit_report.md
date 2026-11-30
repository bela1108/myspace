# OOXML relationship-graph static audit

- before: /Users/bill/.local/share/domain-feedback/codex/workers/W25/tmp/rel_audit/evidence_before.docx
- after: /Users/bill/.local/share/domain-feedback/codex/workers/W25/tmp/rel_audit/evidence_after.docx
- method: read-only parse of every .rels part; graph reachability from package root; backend coverage baseline is oletools.oleobj.BLACKLISTED_RELATIONSHIP_TYPES.

| Id (before) | Type | Target | Fate | Backend-covered | Before part location | After part location |
| --- | --- | --- | --- | --- | --- | --- |
| rId5 | hyperlink | https://evil-example.invalid/payload.html | removed-metadata | yes | word/_rels/document.xml.rels @0x33a | (absent) |
| rId6 | hyperlink | https://tracker-example.invalid/pixel | retained-disconnected | yes | word/_rels/document.xml.rels @0x33a | word/_rels/document.xml.rels @0x309 |
| rId7 | image | https://cdn-example.invalid/beacon.png | removed-metadata | no | word/_rels/document.xml.rels @0x33a | (absent) |

## Key findings

- REMOVED relationship: rId5 (hyperlink -> https://evil-example.invalid/payload.html), formerly in word/_rels/document.xml.rels; no matching Relationship metadata remains in the after package.
- RETAINED-BUT-DISCONNECTED: rId6 (hyperlink -> https://tracker-example.invalid/pixel) metadata still sits in word/_rels/document.xml.rels, but no content part references it, so it is no longer in the document relationship graph.
- STILL LACKING EVIDENCE: rId7 (image -> https://cdn-example.invalid/beacon.png); type image is outside the backend blacklist coverage, so a clean backend report cannot prove its removal.
