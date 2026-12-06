# Controlled Intake Gateway Scenario

A self-contained, in-memory scenario for the outsourcing intake → Huey
conversion boundary.  It runs **two small queues** and **one conversion
stub** with no Redis, Postgres, or network access.

## Story

- The internal inspection team owns a controlled high-priority Huey queue
  (`internal-inspection`).  Its `inspect_record` task is explicitly registered
  with `priority=20` and retries twice; one scripted record
  (`INT-FLAKY-1`) fails twice to exercise Huey retries.
- The outsourcing intake endpoint (`outsource-intake`) converts ordinary
  vendor records into Huey tasks via `ConversionStub`, a deterministic
  double for the external converter.  The outsourcing deployment also
  registers a task named `inspect_record`, at standard priority `0` — the
  same public name as the internal task but a separate Huey instance and
  registry.
- `huey.contrib.intake.IntakeGateway` is the only dispatch boundary.  For
  every conversion it verifies:
  1. a **real, live consumer** serves the exact queue and knows the task
     identity (`ConsumerRoster`);
  2. the requested name resolves **inside the entry channel's catalog**
     (`TaskCatalog`), so same-name registrations never alias and an
     outsource record cannot name the internal identity;
  3. the priority comes solely from the **decorator registration**
     (`RegisteredTask.priority`); priority claims in the record are
     discarded (or rejected in strict mode).
- `ControlledPriorityBudget` reserves the controlled high-priority slots
  for explicitly registered internal tasks only.  Outsourcing dispatches get
  no slot and can never inherit the internal queue budget.
- Retries reuse Huey's requeue path with the same task id and serialized
  message priority, so every retry of `INT-FLAKY-1` runs at the registered
  internal priority `20`.

## Run

```shell
cd <repository-root>
.venv/bin/python examples/intake_gateway/run_demo.py
```

The script starts one real thread-mode Huey consumer per queue, replays the
script, prints receipts and the retry timeline, and exits `0` only when all
invariant checks pass.

## Tests

```shell
.venv/bin/python runtests.py intake_gateway -v 2
```

The executable specification lives in
`huey/tests/test_intake_gateway.py`; the reusable guard layer is in
`huey/contrib/intake.py`.
