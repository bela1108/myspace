# Queue-boundary governance snapshots

Logs are often created in a business process and only encoded by a JSON
formatter on the consumer side of a logging queue. Field-governance rules
(which fields may be published, masked, redacted or dropped) can be revised
while a record is waiting in the queue. The pythonjsonlogger.governance
module makes the privacy decision travel with the record as a frozen
snapshot and lets the consumer explain, for every field of every record,
which side made the final privacy decision.

The feature uses only the standard-library queue and logging.handlers
machinery; no message-queue dependency is required.

## Pipeline

    business process                         consumer process/thread
    ----------------                         -----------------------
    logger.info(...)
        -> SnapshotQueueHandler.prepare()
           builds RecordSnapshot + producer FieldDecisions
           freezes values and policy revision
        -> queue.Queue
                                                -> QueueListener
                                                   -> Handler with
                                                      GovernedJsonFormatter
                                                      applies snapshot
                                                      + consumer policy
                                                      + strict merge
                                                      -> JSON line + _audit

The producer side owns the field-governance configuration that classifies
fields at the queue boundary. The consumer side owns the JSON formatter and
the downstream publishing policy. Both sides are ordinary GovernanceConfig
instances with a version and a content fingerprint.

## What is frozen at the queue boundary

SnapshotQueueHandler.prepare calls build_record_snapshot while the record
is still on the producer side and attaches the RecordSnapshot to the
shallow-copied LogRecord that is enqueued (under the private attribute
_pythonjsonlogger_record_snapshot, which is skipped by field merging).

The boundary contract is:

- Frozen into the snapshot: record metadata scalars (record id, sequence,
  created, logger name, level name/number), the already rendered message
  string (or a recursively copied dictionary when record.msg is a dict),
  and every business field value that is JSON-data-like. Mappings, lists,
  tuples and sets are recursively copied, so mutating the caller's objects
  after enqueue cannot change the snapshot.
- Frozen as decisions: one FieldDecision per business field (action, rule
  id, reason, transform parameters) plus the PolicyRef (name, version,
  fingerprint) of the producer configuration. These decisions are the
  contractual part of the snapshot; later calls to GovernanceConfig
  .update_rules never rewrite a queued record's decisions.
- Deferred: values wrapped in LazyValue (a zero-argument factory) are kept
  as handles and are not evaluated at the boundary by default.
- Left as live references: arbitrary non-data objects (for example
  datetime instances) are handled by the JSON encoder on the consumer side,
  exactly as with a normal JsonFormatter. Exception info remains on the
  record for the in-memory queue deployment.

## When lazy objects are evaluated

With the default lazy_mode='defer', a LazyValue factory runs at most once,
on the consumer side, inside GovernedJsonFormatter.process_log_record
before the merged transform is applied. The audit block records
lazy_evaluated_at='consumer' for that field. Because governance is name
based, the producer decision is already stable without materialising the
value.

Set lazy_mode='boundary' on SnapshotQueueHandler to evaluate lazy factories
while the snapshot is built (on the producer side) and freeze their
materialised results; the audit then records lazy_evaluated_at='producer'.

## Rules and actions

A GovernanceRule matches field names or fnmatch glob patterns (for example
*phone*); the first enabled matching rule wins. Actions are:

- allow: publish unchanged (also the default when no rule matches).
- mask: keep keep_prefix / keep_suffix characters and replace the middle
  with mask_char (for example 138****5678).
- redact: replace the whole value with a fixed replacement (default ***).
- hash: replace with a truncated SHA-256 placeholder.
- drop: remove the field from the JSON output.

GovernanceConfig is thread-safe. update_rules(rules, version=...) replaces
the rule set and advances the revision; fingerprint is a short SHA-256 of
the canonical rule content. Passing an explicit version label is
recommended so audit output is human readable.

## Downstream publishing policy and provenance

GovernedJsonFormatter is a JsonFormatter subclass. It restores the frozen
snapshot values, runs the normal field extraction and encoding, and in
process_log_record merges the frozen producer decisions with the consumer
GovernanceConfig (the publishing policy).

In the default merge_mode='strict' the two decisions are merged by
strictness (allow < mask/hash < redact < drop):

- If the consumer action is stricter, the consumer decision wins and
  decision_source is consumer (merge consumer_stricter).
- If the producer action is stricter, the frozen snapshot decision wins and
  decision_source is producer (merge producer_stricter); a looser
  downstream policy can never loosen the record.
- At equal strictness an explicit matching rule on both sides is reported
  as agreement and the frozen producer decision is attributed as the
  source; a producer-only explicit decision is attributed to the producer.
- If both sides allow the field, decision_source is none.

merge_mode='consumer' lets the downstream policy replace the producer
decision outright; merge_mode='producer' makes the snapshot contract
authoritative and only records the consumer decision. The strict default is
the recommended deployment for a publishing boundary.

Each encoded line gets an _audit block (configure the key with audit_field,
or pass audit_field=None to omit it). For example:

    {
      "message": "user login",
      "phone": "***",
      "email": "***",
      "_audit": {
        "schema_version": "python-json-logger.governance/v1",
        "record_id": "43882f2f376e...",
        "sequence": 1,
        "boundary": "queue-handler",
        "merge_mode": "strict",
        "producer_policy": {"name": "business-field-governance", "version": "rules-v1", "fingerprint": "bb96664f"},
        "consumer_policy": {"name": "downstream-publish-policy", "version": "publish-v1", "fingerprint": "973bfa2d"},
        "decision_sources": {"phone": "consumer", "email": "consumer"},
        "fields": {
          "phone": {
            "producer_decision": {"action": "allow", "policy_version": "rules-v1", "rule_id": null},
            "consumer_decision": {"action": "redact", "policy_version": "publish-v1", "rule_id": "pub-phone-redact"},
            "final_action": "redact",
            "decision_source": "consumer",
            "merge": "consumer_stricter",
            "lazy_evaluated_at": null
          }
        }
      }
    }

format_audit_explanation(audit) renders the same information as a
human-readable report; it accepts either a RecordAudit or the parsed _audit
dictionary from a JSON line.

## The queue race scenario

The runnable demo at examples/queue_governance_demo.py performs exactly the
acceptance sequence: emit record 1 to an in-memory queue.Queue through
SnapshotQueueHandler under producer revision rules-v1; immediately call
update_rules(..., version='rules-v2'); emit record 2; then drain through a
real QueueListener with GovernedJsonFormatter and the stricter consumer
policy (phone and email both redact).

The observed provenance is:

| Record | Producer revision frozen | phone outcome / source | email outcome / source |
| --- | --- | --- | --- |
| 1 | rules-v1 (phone default allow; email mask) | redact / consumer (consumer_stricter) | redact / consumer (consumer_stricter) |
| 2 | rules-v2 (phone redact; email mask) | redact / producer (agreement) | redact / consumer (consumer_stricter) |

Record 1 keeps citing rules-v1 even though the configuration was updated
before the consumer encoded it; record 2 cites rules-v2. The consumer can
therefore explain for every record and every field whether the privacy
decision came from the producer snapshot or the downstream publishing
policy.

Run the demo:

    .venv/bin/python examples/queue_governance_demo.py

Run the focused tests (including the exact race scenario, lazy timing,
freezing isolation and a threaded QueueListener integration test):

    .venv/bin/python -m pytest tests/test_governance_snapshot.py

The public API is exported from pythonjsonlogger.governance and re-exported
under the pythonjsonlogger.snapshot alias module.
