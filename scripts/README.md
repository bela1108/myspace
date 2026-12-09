Compare
=======

This is a scratch folder to compare large numbers of contractions in different ways.

`calibration_version_replay.py` is a deterministic acceptance replay for
versioned `ContractExpression` constants: 256 same-shape requests, eight
approved version switches, NumPy/PyTorch/object backend checks, hot-path
throughput, and bounded rollback-state memory.
