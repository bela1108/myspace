# Evidence binding scenario verification

- Approved revision: c5f8b79fe21b
- Switched revision: f52a5c90d625
- Approval scan id: approval-2a5fe201c287
- Reconcile scan id: reconcile-537df2c216d0

## Checks

- [x] approval manifest lists the three approved file objects -- config/settings.env, lib/shared.txt, old/legacy.txt
- [x] approval scan observed the approved placeholder content -- scan_id=approval-2a5fe201c287
- [x] binding classifies replacement/copy/rename -- {"bound": 1, "renamed": 1, "replaced": 1}
- [x] only the normally replaced file needs a rescan (auto mode) -- ['AF-0001']
- [x] renamed path confirmed by identical digest and git rename -- approved path is gone and identical content was found at one new path; the approved observations remain valid (git rename detected)
- [x] equal-content copy recorded as a location of the approved object
- [x] the unrelated new file is flagged unapproved
- [x] path mode marks the renamed object missing and requires rescan -- {"bound": 1, "missing": 1, "replaced": 1}
- [x] report is keyed by the approved paths, not the switched paths
- [x] replaced object keeps the new rescan observation (switched content) -- scan_id=reconcile-537df2c216d0
- [x] replaced object keeps the approval observation as superseded history
- [x] lib/shared.txt retains the approval scan observation (no rescan) -- origin=approval-2a5fe201c287
- [x] old/legacy.txt retains the approval scan observation (no rescan) -- origin=approval-2a5fe201c287
- [x] JSON artifacts contain only hashes/metadata, never placeholder plaintext

## Observations retained in the report (whose observation)

| Approved file | Status | Finding hash | Origin scan / stage | Carried |
| --- | --- | --- | --- | --- |
| config/settings.env | replaced | 94b4a89d51ac | reconcile-537df2c216d0 / rescan | no |
| lib/shared.txt | bound | 14701eede085 | approval-2a5fe201c287 / approval | yes |
| old/legacy.txt | renamed | 75718842158a | approval-2a5fe201c287 / approval | yes |

