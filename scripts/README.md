Compare
=======

This is a scratch folder to compare large numbers of contractions in different ways.

quota_plan_validation.py is the reproducible 12-shape by 3-layout quota
replay. It checks numerical references, per-allocation 12 MiB limits,
pending-review behavior, and median timing against a feasible reference plan:

~~~sh
OPENBLAS_NUM_THREADS=1 PYTHONPATH=. \
    .venv/bin/python scripts/quota_plan_validation.py \
    --repeats 21 --warmup 5
~~~
