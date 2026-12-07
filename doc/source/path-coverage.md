# Optional Path Coverage Review

Standard in-toto verification checks layout signatures, link thresholds,
command alignment and artifact rules.  Those checks can prove that a final
artifact has valid signatures and rule-compliant material/product flow, but
they do not by themselves answer which optional branch or packaging source
produced the artifact.

The optional `path_coverage` extension adds a route-level provenance review.
It is disabled unless a layout contains a `path_coverage` object, so existing
layouts and metadata remain compatible.

## Layout policy

Add a `path_coverage` field to a layout:

```json
{
  "_type": "layout",
  "steps": [],
  "inspect": [],
  "keys": {},
  "path_coverage": {
    "version": 1,
    "targets": [
      {
        "artifact": "dist/app.tar.gz",
        "terminal_step": "release",
        "routes": [
          {
            "name": "internal-direct",
            "steps": ["build", "internal-pack", "release"],
            "branch": "internal",
            "optional": true
          },
          {
            "name": "third-party-reviewed",
            "steps": [
              "build",
              "third-party-package",
              "internal-acceptance",
              "release"
            ],
            "branch": "third_party",
            "optional": true,
            "third_party_steps": ["third-party-package"],
            "acceptance_steps": ["internal-acceptance"]
          }
        ]
      }
    ]
  }
}
```

Each target names the delivered artifact and the terminal step that produces
it.  Routes list ordered step or inspection names.  A route marked as an
optional alternative is only selected when its distinctive nodes have
evidence; an unused alternative does not prevent admission through another
complete route.

`third_party_steps` marks packaging or source nodes that may come from outside
the internal build boundary.  Every configured `acceptance_steps` node must
occur after those nodes in the declared route and must have link evidence.

## Link annotations

Links may carry an optional signed `path_coverage` object:

```json
{
  "path_coverage": {
    "route": "third-party-reviewed",
    "branch": "third_party",
    "decision": "approved",
    "covers": ["vendor/pkg.bin"]
  }
}
```

Supported decisions are `approved`, `rejected` and `pending`.  The reviewer
primarily derives route coverage from link names, recorded artifacts and
hash lineage; the annotation supplies operator context and explicit gate
decisions.

## Review states

The report uses one of three aggregate states for each target and for the
whole review:

- `allowed`: a selected route has evidence for every node and required
  acceptance control.  Nested sublayout reports must also be `allowed`.
- `blocked`: evidence establishes a non-admissible path, for example a
  delivered third-party package reaching the terminal artifact without the
  required internal acceptance, an acceptance decision of `rejected`, or a
  blocked sublayout.
- `pending`: the selected branch is incomplete and may still receive late
  links.  The report lists missing steps and the awaiting control.

Artifact hash and path matching also identifies convergence.  For example,
two upstream build links whose products are both recorded as materials by a
merge step appear in the report's `convergence` section.  Sublayouts are
reviewed recursively during normal verification; the child report is attached
to the summary link as `link.path_coverage["path_review"]` and included in the
parent report.

## Verification integration

When a layout contains a policy, {func}`in_toto.verifylib.in_toto_verify`
runs path coverage after step and inspection artifact rules.  The reviewed
links are the signature- and threshold-verified reduced chain links plus
inspection links.  A non-`allowed` report raises
{class}`in_toto.exceptions.PathCoverageError`, which carries the report.
The returned summary link contains the report under
`path_coverage.path_review`.

The `in-toto-verify` CLI can write the report with
`--path-coverage-report <path>`.

For status checks on incomplete or late evidence, use the dedicated
`in-toto-path-review` command.  It loads conventional link files that are
already present and returns exit code `0` for `allowed`, `1` for `blocked`
and `3` for `pending`.

The review is additive and does not replace signature verification, threshold
checks or artifact rules.  Enforcement callers should pass only verified link
objects to {func}`in_toto.path_coverage.review_path_coverage`.

## Synthetic three-chain demo

The repository includes a short reproducible scenario:

```shell
.venv/bin/python examples/path_coverage_review_demo.py
```

It synthesizes three signed chains:

1. third-party packaging without internal acceptance is reported as
   `blocked`;
2. the complete third-party branch with internal acceptance is `allowed`;
3. the branch with missing acceptance and release evidence is `pending`.

The demo then adds late acceptance and release evidence to the pending chain
and shows the transition to `allowed`.

Regression coverage lives in `tests/test_path_coverage.py` and the reusable
chain builder in `tests/path_coverage_scenario.py`.
