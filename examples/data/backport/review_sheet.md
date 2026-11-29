# Backport three-way review sheet

## Comment-only changes (detection unchanged, verified FP notes carried over)
- `Alpha` (current L2, target L2)
    carried note: // verified: FP limited to bundled installers in recovery images
- `Gamma` (current L18, target L18)
    carried note: // verified: FP confined to sample corpus of training set

## Detection-condition changes (FP conclusion NOT inherited, re-review)
- `Beta` -- both sides changed the detection condition (conflict)
    location: current L10, target L11
    re-review scope (base -> current):
    ~ condition: all of them  =>  any of them
    re-review scope (base -> target):
    ~ condition: all of them  =>  $b
- `Delta` -- backport target changed the detection condition
    location: current L26, target L25
    re-review scope (base -> current):
    (no diff)
    re-review scope (base -> target):
    ~ string $d: "dropper" -> "dropper.exe"

## Conditions outside the understandable subset (no FP inheritance, manual check)
- `Epsilon` (target L32) condition: $e at 0

