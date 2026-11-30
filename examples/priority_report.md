# CVSS pairwise priority

Score: `environmental`. Contexts: `prod`, `staging`, `dr`.

Safe edges require dominance in every usable context. Found 4 safe edges, 1 all-context tie, 5 direction reversals, 5 version-incomparable pairs, and 2 majority cycles.

## Pairwise decisions

| Left | Right | Decision | Left leads | Right leads | Tied | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| auth-api | billing-worker | `direction_reversal` | `prod`, `dr` | `staging` | - | - |
| auth-api | edge-gateway | `direction_reversal` | `prod` | `staging`, `dr` | - | - |
| auth-api | mirror-worker | `direction_reversal` | `prod`, `dr` | `staging` | - | - |
| auth-api | legacy-agent | `version_incomparable` | - | - | - | version: `prod`, `staging`, `dr` |
| auth-api | report-sink | `left_before` | `prod`, `staging`, `dr` | - | - | - |
| billing-worker | edge-gateway | `direction_reversal` | `prod`, `staging` | `dr` | - | - |
| billing-worker | mirror-worker | `tie` | - | - | `prod`, `staging`, `dr` | - |
| billing-worker | legacy-agent | `version_incomparable` | - | - | - | version: `prod`, `staging`, `dr` |
| billing-worker | report-sink | `left_before` | `prod`, `staging`, `dr` | - | - | - |
| edge-gateway | mirror-worker | `direction_reversal` | `dr` | `prod`, `staging` | - | - |
| edge-gateway | legacy-agent | `version_incomparable` | - | - | - | version: `prod`, `staging`, `dr` |
| edge-gateway | report-sink | `left_before` | `prod`, `staging`, `dr` | - | - | - |
| mirror-worker | legacy-agent | `version_incomparable` | - | - | - | version: `prod`, `staging`, `dr` |
| mirror-worker | report-sink | `left_before` | `prod`, `staging`, `dr` | - | - | - |
| legacy-agent | report-sink | `version_incomparable` | - | - | - | version: `prod`, `staging`, `dr` |

## Safe partial order

- `auth-api` before `report-sink` (strict in `prod`, `staging`, `dr`)
- `billing-worker` before `report-sink` (strict in `prod`, `staging`, `dr`)
- `edge-gateway` before `report-sink` (strict in `prod`, `staging`, `dr`)
- `mirror-worker` before `report-sink` (strict in `prod`, `staging`, `dr`)
- `billing-worker` = `mirror-worker` (all contexts: `prod`, `staging`, `dr`)
  - `prod`: 9.4 = 9.4; shared: CR, IR, AR, MC; different: MI, MA
  - `staging`: 9.8 = 9.8; shared: CR, MC, MI, MA; different: IR, AR
  - `dr`: 8.8 = 8.8; shared: CR, MC; different: IR, AR, MI, MA

## Conflict witnesses

- Reversal `auth-api` vs `billing-worker`: left leads in `prod` (9.8 > 9.4), `dr` (9.4 > 8.8); right leads in `staging` (8.8 < 9.8); tied in -.
- Reversal `auth-api` vs `edge-gateway`: left leads in `prod` (9.8 > 8.8); right leads in `staging` (8.8 < 9.4), `dr` (9.4 < 9.8); tied in -.
- Reversal `auth-api` vs `mirror-worker`: left leads in `prod` (9.8 > 9.4), `dr` (9.4 > 8.8); right leads in `staging` (8.8 < 9.8); tied in -.
- Reversal `billing-worker` vs `edge-gateway`: left leads in `prod` (9.4 > 8.8), `staging` (9.8 > 9.4); right leads in `dr` (8.8 < 9.8); tied in -.
- Reversal `edge-gateway` vs `mirror-worker`: left leads in `dr` (9.8 > 8.8); right leads in `prod` (8.8 < 9.4), `staging` (9.4 < 9.8); tied in -.
- Version-incomparable `auth-api` vs `legacy-agent` in `prod`, `staging`, `dr`.
- Version-incomparable `billing-worker` vs `legacy-agent` in `prod`, `staging`, `dr`.
- Version-incomparable `edge-gateway` vs `legacy-agent` in `prod`, `staging`, `dr`.
- Version-incomparable `mirror-worker` vs `legacy-agent` in `prod`, `staging`, `dr`.
- Version-incomparable `legacy-agent` vs `report-sink` in `prod`, `staging`, `dr`.

## Context-majority diagnostic

Majority edges are diagnostic only. A cycle means the contexts cannot be collapsed into one context-independent priority; no majority edge is promoted to the safe all-context partial order.

- `auth-api` -> `billing-worker` (2 wins, 1 losses)
- `edge-gateway` -> `auth-api` (2 wins, 1 losses)
- `auth-api` -> `mirror-worker` (2 wins, 1 losses)
- `auth-api` -> `report-sink` (3 wins, 0 losses)
- `billing-worker` -> `edge-gateway` (2 wins, 1 losses)
- `billing-worker` -> `report-sink` (3 wins, 0 losses)
- `mirror-worker` -> `edge-gateway` (2 wins, 1 losses)
- `edge-gateway` -> `report-sink` (3 wins, 0 losses)
- `mirror-worker` -> `report-sink` (3 wins, 0 losses)

**Cycle witness:** `auth-api` -> `billing-worker` -> `edge-gateway` -> `auth-api`
- `auth-api` -> `billing-worker` wins 2, loses 1
- `billing-worker` -> `edge-gateway` wins 2, loses 1
- `edge-gateway` -> `auth-api` wins 2, loses 1

**Cycle witness:** `auth-api` -> `mirror-worker` -> `edge-gateway` -> `auth-api`
- `auth-api` -> `mirror-worker` wins 2, loses 1
- `mirror-worker` -> `edge-gateway` wins 2, loses 1
- `edge-gateway` -> `auth-api` wins 2, loses 1

## Context rankings

### `prod`

CVSS 3.1:

- #1 `auth-api` = 9.8
- #2 `billing-worker` = 9.4
- #2 `mirror-worker` = 9.4
- #4 `edge-gateway` = 8.8
- #5 `report-sink` = 6.1

CVSS 4.0:

- #1 `legacy-agent` = 9.9

### `staging`

CVSS 3.1:

- #1 `billing-worker` = 9.8
- #1 `mirror-worker` = 9.8
- #3 `edge-gateway` = 9.4
- #4 `auth-api` = 8.8
- #5 `report-sink` = 6.1

CVSS 4.0:

- #1 `legacy-agent` = 9.9

### `dr`

CVSS 3.1:

- #1 `edge-gateway` = 9.8
- #2 `auth-api` = 9.4
- #3 `billing-worker` = 8.8
- #3 `mirror-worker` = 8.8
- #5 `report-sink` = 6.1

CVSS 4.0:

- #1 `legacy-agent` = 9.9
