# Offline audit result boundary demo

This example shows an audit pipeline where the first stage collects restricted
raw details, the sanitizer defines an explicit `ResultBoundary`, and every
downstream stage receives only the projected payload.

Run it from the repository root:

```bash
PYTHONPATH=. python examples/audit_boundary/demo.py
```

The demo checks two paths:

1. The sanitizer completes normally once, and the following stage receives the
   safe projection. The default tuple/dict argument expansion still applies.
2. After the same sanitizer succeeds, a downstream stage raises an exception
   containing `AUDIT-RAW-DEMO-7F3A`. The failure handler receives a safe
   `TaskException` with `task_id`, `error_type`, `retries`, a frames-only
   traceback and `safe_reason`, but never the raw demo value. The serialized
   handler message and failed/sanitized result entries are also checked for the
   demo value.

The raw collector's own result is intentionally left in the result store for
this demonstration. The boundary's guarantee is that the raw value does not
flow through projected stages or follow an exception into an error-handler
message or failure result.
