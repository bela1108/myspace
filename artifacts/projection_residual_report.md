# Projection Residual Compliance Report

## Result

- Status: **PASSED**
- Command: `.venv/bin/python projection_residual_replay.py`
- Fixed matrices: **128** (96 explicitly full rank, 32 rank-unidentifiable pending)
- Observed status counts: `{'confirmed': 96, 'pending': 32}`
- Maximum full-rank residual error versus a 100-digit `mpmath` reference: **1.038e-13**
- Maximum projection residual error: **1.881e-14**
- Maximum unit/permutation residual drift: **6.707e-14**

## Invariance

- Column-unit scaling, column permutation and combined transformations preserve status and effective rank.
- Maximum residual drift across those transformations is `6.707e-14`.
- Batch chunk sizes `1, 8, 32, 128` produce zero status mismatches and zero residual drift relative to direct audits.
- Row-block residual aggregation matches the global residual within the script's `1e-10` bound.

## Rank Safety

- 16 exact-dependency groups and 16 near-parallel groups with separations `1e-24` or `1e-25` remain `pending`.
- Pending groups do not receive a pass verdict even when their fitted residual is small.
- The rank profile normalizes columns by Euclidean norm before SVD, so unit scaling and column reordering do not change the evidence class.

## Performance

- Baseline direct 24-digit QR plus residual path for 96 healthy groups: **0.703 s** total.
- Fast `fp` rank-profile plus QR audit path: **0.531 s** total.
- Total time ratio: **0.756x**; median per-case ratio: **0.714x**.
- **100%** of healthy cases are within the required **2x** bound.

## Artifacts

- Machine-readable results: `artifacts/projection_residual_report.json`
- Focused regression tests: `mpmath/tests/test_projection_audit.py`
- Library entry points: `mpmath.rank_profile`, `mpmath.projection_audit`, `mpmath.projection_audit_batch`

