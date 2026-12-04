"""Tests for queue-boundary record snapshots and audit-aware governance."""

### IMPORTS
### ============================================================================
## Future
from __future__ import annotations

## Standard Library
import io
import json
import logging
import logging.handlers
import queue
import subprocess
import sys
import types
import uuid
from pathlib import Path
from typing import Any

## Installed
import pytest

## Application
from pythonjsonlogger import governance as gov
from pythonjsonlogger.governance import (
    ALLOW,
    CONSUMER_SIDE,
    DROP,
    MASK,
    MERGE_MODE_CONSUMER,
    MERGE_MODE_STRICT,
    PRODUCER_SIDE,
    REDACT,
    SNAPSHOT_ATTR,
    GovernanceConfig,
    GovernanceRule,
    GovernedJsonFormatter,
    LazyValue,
    SnapshotQueueHandler,
    build_record_snapshot,
    format_audit_explanation,
    freeze_value,
)
from pythonjsonlogger.snapshot import RecordSnapshot

### FIXTURES AND HELPERS
### ============================================================================
REPO_ROOT = Path(__file__).resolve().parents[1]


def producer_rules_v1() -> list[GovernanceRule]:
    return [
        GovernanceRule(
            fields=("email",),
            action=MASK,
            rule_id="prod-email-mask-v1",
            keep_prefix=1,
            keep_suffix=3,
        ),
    ]


def producer_rules_v2() -> list[GovernanceRule]:
    return [
        GovernanceRule(
            fields=("phone",),
            action=REDACT,
            rule_id="prod-phone-redact-v2",
            replacement="***",
        ),
        GovernanceRule(
            fields=("email",),
            action=MASK,
            rule_id="prod-email-mask-v2",
            keep_prefix=2,
            keep_suffix=4,
        ),
    ]


def make_producer_policy(version: str = "rules-v1") -> GovernanceConfig:
    rules = producer_rules_v1() if version == "rules-v1" else producer_rules_v2()
    return GovernanceConfig(name="business-field-governance", version=version, rules=rules)


def make_consumer_policy() -> GovernanceConfig:
    return GovernanceConfig(
        name="downstream-publish-policy",
        version="publish-v1",
        rules=[
            GovernanceRule(
                fields=("phone",), action=REDACT, rule_id="pub-phone-redact", replacement="***"
            ),
            GovernanceRule(
                fields=("email",), action=REDACT, rule_id="pub-email-redact", replacement="***"
            ),
        ],
    )


class CollectHandler(logging.Handler):
    """Handler that stores formatted lines for assertions."""

    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


@pytest.fixture
def pipeline() -> Any:
    producer = make_producer_policy("rules-v1")
    consumer = make_consumer_policy()
    log_queue: queue.Queue[logging.LogRecord] = queue.Queue()
    logger = logging.getLogger(f"pythonjsonlogger.tests.gov.{uuid.uuid4().hex}")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    handler = SnapshotQueueHandler(log_queue, producer)
    logger.addHandler(handler)
    formatter = GovernedJsonFormatter(consumer_policy=consumer)
    try:
        yield types.SimpleNamespace(
            logger=logger,
            queue=log_queue,
            handler=handler,
            producer=producer,
            consumer=consumer,
            formatter=formatter,
        )
    finally:
        logger.removeHandler(handler)
        handler.close()


def drain_formatted(
    log_queue: queue.Queue[Any], formatter: GovernedJsonFormatter
) -> tuple[list[logging.LogRecord], list[dict[str, Any]]]:
    records: list[logging.LogRecord] = []
    payloads: list[dict[str, Any]] = []
    while True:
        try:
            record = log_queue.get_nowait()
        except queue.Empty:
            break
        records.append(record)
        payloads.append(json.loads(formatter.format(record)))
    return records, payloads


### CONFIGURATION SEMANTICS
### ============================================================================
def test_config_revision_changes_version_and_fingerprint() -> None:
    policy = GovernanceConfig(name="gov", version="v1", rules=producer_rules_v1())
    first_ref = policy.ref()
    assert first_ref.version == "v1"
    assert len(first_ref.fingerprint) == 12

    policy.update_rules(producer_rules_v2(), version="v2")
    second_ref = policy.ref()
    assert second_ref.version == "v2"
    assert second_ref.fingerprint != first_ref.fingerprint

    phone_decision = policy.decide("phone", side=PRODUCER_SIDE)
    assert phone_decision.action == REDACT
    assert phone_decision.rule_id == "prod-phone-redact-v2"
    assert phone_decision.policy_version == "v2"
    assert phone_decision.side == PRODUCER_SIDE

    default_decision = policy.decide("unrelated_field", side=PRODUCER_SIDE)
    assert default_decision.action == ALLOW
    assert default_decision.rule_id is None


def test_glob_rules_and_first_match_win() -> None:
    policy = GovernanceConfig(
        rules=[
            GovernanceRule(fields=("*phone*",), action=MASK, rule_id="glob-phone", keep_suffix=2),
            GovernanceRule(fields=("phone",), action=REDACT, rule_id="exact-phone"),
        ]
    )
    decision = policy.decide("mobile_phone_number", side=CONSUMER_SIDE)
    assert decision.rule_id == "glob-phone"
    assert decision.action == MASK
    assert policy.decide("phone", side=CONSUMER_SIDE).rule_id == "glob-phone"


def test_mask_and_redact_transforms() -> None:
    assert gov.mask_value("13812345678", keep_prefix=3, keep_suffix=4) == "138****5678"
    assert gov.mask_value("abc", keep_prefix=1, keep_suffix=1) == "a*c"
    rule = GovernanceRule(fields=("x",), action=MASK, keep_prefix=2, keep_suffix=2, mask_char="#")
    decision = gov.FieldDecision(
        field="x",
        action=MASK,
        side=PRODUCER_SIDE,
        policy_version="v1",
        params=rule.decision_params(),
    )
    assert gov.apply_decision_transform(MASK, "abcdef", decision.params) == "ab##ef"


### FREEZING CONTRACT
### ============================================================================
def test_freeze_value_copies_json_containers() -> None:
    original = {"phone": "13800000000", "tags": ["a", "b"], "nested": {"n": 1}}
    frozen = freeze_value(original)
    original["phone"] = "mutated"
    original["tags"].append("c")
    original["nested"]["n"] = 2
    assert frozen == {"phone": "13800000000", "tags": ["a", "b"], "nested": {"n": 1}}


def test_snapshot_freezes_values_and_decisions_at_boundary() -> None:
    record = logging.LogRecord("t", logging.INFO, "", 1, "hello", None, None)
    mutable = {"phone": "13800000000", "email": "alice@example.com", "tags": ["a"]}
    record.__dict__.update(mutable)
    policy = make_producer_policy("rules-v1")

    snapshot = build_record_snapshot(record, policy, sequence=7, record_id="fixed-id")
    assert isinstance(snapshot, RecordSnapshot)
    assert snapshot.record_id == "fixed-id"
    assert snapshot.sequence == 7
    assert snapshot.producer_policy is not None
    assert snapshot.producer_policy.version == "rules-v1"
    assert snapshot.decisions["email"].action == MASK
    assert snapshot.decisions["phone"].action == ALLOW

    mutable["phone"] = "changed-after-snapshot"
    mutable["email"] = "changed-email"
    mutable["tags"].append("b")
    policy.update_rules(producer_rules_v2(), version="rules-v2")

    assert snapshot.extra["phone"] == "13800000000"
    assert snapshot.extra["email"] == "alice@example.com"
    assert snapshot.extra["tags"] == ["a"]
    assert snapshot.decisions["phone"].policy_version == "rules-v1"
    assert snapshot.producer_policy.version == "rules-v1"
    assert snapshot.to_dict()["producer_policy"]["version"] == "rules-v1"


### LAZY VALUES
### ============================================================================
def test_lazy_value_defers_evaluation_to_consumer_once(pipeline: Any) -> None:
    calls = 0

    def factory() -> str:
        nonlocal calls
        calls += 1
        return "13700001111"

    lazy = LazyValue(factory, name="phone_factory")
    pipeline.producer.update_rules(
        [
            GovernanceRule(
                fields=("phone",), action=REDACT, rule_id="prod-phone-redact", replacement="***"
            )
        ],
        version="rules-lazy",
    )
    pipeline.logger.info("lazy event", extra={"phone": lazy})

    assert calls == 0  # not evaluated at the queue boundary
    record = pipeline.queue.get_nowait()
    snapshot = record.__dict__[SNAPSHOT_ATTR]
    assert snapshot.lazy_fields == ("phone",)
    assert lazy.is_resolved is False

    payload = json.loads(pipeline.formatter.format(record))
    assert calls == 1  # evaluated by the consumer formatter
    assert payload["phone"] == "***"
    field_audit = payload["_audit"]["fields"]["phone"]
    assert field_audit["lazy_evaluated_at"] == CONSUMER_SIDE
    assert field_audit["decision_source"] == PRODUCER_SIDE

    # Formatting the same queued record again must not re-run the factory.
    pipeline.formatter.format(record)
    assert calls == 1


def test_lazy_value_boundary_mode_evaluates_during_snapshot() -> None:
    calls = 0

    def factory() -> str:
        nonlocal calls
        calls += 1
        return "13600002222"

    policy = GovernanceConfig(
        name="gov",
        version="v1",
        rules=[
            GovernanceRule(
                fields=("phone",), action=MASK, rule_id="mask-phone", keep_prefix=3, keep_suffix=4
            )
        ],
    )
    log_queue: queue.Queue[Any] = queue.Queue()
    handler = SnapshotQueueHandler(log_queue, policy, lazy_mode="boundary")
    logger = logging.getLogger(f"pythonjsonlogger.tests.gov.lazy.{uuid.uuid4().hex}")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    logger.addHandler(handler)
    try:
        logger.info("lazy boundary", extra={"phone": LazyValue(factory)})
        assert calls == 1
        record = log_queue.get_nowait()
        snapshot = record.__dict__[SNAPSHOT_ATTR]
        assert snapshot.extra["phone"] == "13600002222"
        assert snapshot.lazy_fields == ("phone",)

        formatter = GovernedJsonFormatter()
        payload = json.loads(formatter.format(record))
        assert payload["phone"] == "136****2222"
        assert payload["_audit"]["fields"]["phone"]["lazy_evaluated_at"] == PRODUCER_SIDE
        assert calls == 1
    finally:
        logger.removeHandler(handler)
        handler.close()


### THE ACCEPTANCE SCENARIO FROM THE TASK
### ============================================================================
def test_first_record_queued_then_rules_update_then_second_record(pipeline: Any) -> None:
    # Record 1 is created and handed to the in-memory QueueHandler under v1.
    pipeline.logger.info(
        "first login", extra={"phone": "13812345678", "email": "alice@example.com"}
    )
    assert pipeline.queue.qsize() == 1

    # The governance configuration is revised immediately, before consumption.
    pipeline.producer.update_rules(producer_rules_v2(), version="rules-v2")

    # Record 2 is created under the revised rules.
    pipeline.logger.info("second login", extra={"phone": "13987654321", "email": "bob@example.org"})

    records, payloads = drain_formatted(pipeline.queue, pipeline.formatter)
    assert len(payloads) == 2

    first, second = payloads
    assert first["phone"] == "***"
    assert first["email"] == "***"
    assert second["phone"] == "***"
    assert second["email"] == "***"

    first_audit = first["_audit"]
    second_audit = second["_audit"]

    # Each record cites the producer revision that was frozen at its boundary.
    assert first_audit["producer_policy"]["version"] == "rules-v1"
    assert second_audit["producer_policy"]["version"] == "rules-v2"
    assert (
        first_audit["producer_policy"]["fingerprint"]
        != second_audit["producer_policy"]["fingerprint"]
    )
    assert first_audit["consumer_policy"]["version"] == "publish-v1"
    assert second_audit["consumer_policy"]["version"] == "publish-v1"
    assert first_audit["merge_mode"] == MERGE_MODE_STRICT

    # Record 1: the stale producer allowed/masked the fields; the stricter
    # downstream publishing policy is what redacted them -> consumer side.
    assert first_audit["decision_sources"] == {"phone": CONSUMER_SIDE, "email": CONSUMER_SIDE}
    first_phone = first_audit["fields"]["phone"]
    assert first_phone["producer_decision"]["action"] == ALLOW
    assert first_phone["producer_decision"]["policy_version"] == "rules-v1"
    assert first_phone["consumer_decision"]["action"] == REDACT
    assert first_phone["consumer_decision"]["rule_id"] == "pub-phone-redact"
    assert first_phone["final_action"] == REDACT
    assert first_phone["decision_source"] == CONSUMER_SIDE
    assert first_phone["merge"] == "consumer_stricter"

    first_email = first_audit["fields"]["email"]
    assert first_email["producer_decision"]["action"] == MASK
    assert first_email["decision_source"] == CONSUMER_SIDE
    assert first_email["merge"] == "consumer_stricter"

    # Record 2: the new producer snapshot already redacts phone and agrees with
    # the consumer -> the frozen producer decision is the attributed source.
    assert second_audit["decision_sources"] == {"phone": PRODUCER_SIDE, "email": CONSUMER_SIDE}
    second_phone = second_audit["fields"]["phone"]
    assert second_phone["producer_decision"]["action"] == REDACT
    assert second_phone["producer_decision"]["rule_id"] == "prod-phone-redact-v2"
    assert second_phone["decision_source"] == PRODUCER_SIDE
    assert second_phone["merge"] == "agreement"

    # Email is still only masked by the producer v2 rules, so the downstream
    # redaction remains the governing (stricter) decision.
    second_email = second_audit["fields"]["email"]
    assert second_email["producer_decision"]["action"] == MASK
    assert second_email["decision_source"] == CONSUMER_SIDE
    assert second_email["merge"] == "consumer_stricter"

    # The queued records carry the snapshot objects used by the consumer.
    assert isinstance(records[0].__dict__[SNAPSHOT_ATTR], RecordSnapshot)
    assert records[0].__dict__[SNAPSHOT_ATTR].producer_policy.version == "rules-v1"
    assert records[1].__dict__[SNAPSHOT_ATTR].producer_policy.version == "rules-v2"

    # The consumer can produce a written provenance explanation per record.
    explanation_first = format_audit_explanation(first_audit)
    explanation_second = format_audit_explanation(second_audit)
    assert "rules-v1" in explanation_first
    assert "decided_by=consumer" in explanation_first
    assert "rules-v2" in explanation_second
    assert "decided_by=producer" in explanation_second
    assert "phone <- producer" in explanation_second


def test_threaded_queue_listener_processes_both_records() -> None:
    producer = make_producer_policy("rules-v1")
    consumer = make_consumer_policy()
    log_queue: queue.Queue[Any] = queue.Queue()
    logger = logging.getLogger(f"pythonjsonlogger.tests.gov.thread.{uuid.uuid4().hex}")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    queue_handler = SnapshotQueueHandler(log_queue, producer)
    logger.addHandler(queue_handler)

    collector = CollectHandler()
    collector.setFormatter(GovernedJsonFormatter(consumer_policy=consumer))
    listener = logging.handlers.QueueListener(log_queue, collector)
    listener.start()
    try:
        logger.info("first", extra={"phone": "13812345678", "email": "alice@example.com"})
        producer.update_rules(producer_rules_v2(), version="rules-v2")
        logger.info("second", extra={"phone": "13987654321", "email": "bob@example.org"})
    finally:
        listener.stop()
        logger.removeHandler(queue_handler)
        queue_handler.close()

    payloads = [json.loads(line) for line in collector.lines]
    assert len(payloads) == 2
    assert payloads[0]["_audit"]["producer_policy"]["version"] == "rules-v1"
    assert payloads[1]["_audit"]["producer_policy"]["version"] == "rules-v2"
    assert payloads[0]["_audit"]["decision_sources"]["phone"] == CONSUMER_SIDE
    assert payloads[1]["_audit"]["decision_sources"]["phone"] == PRODUCER_SIDE
    assert payloads[0]["phone"] == "***"
    assert payloads[1]["phone"] == "***"


### MERGE POLICY EDGES
### ============================================================================
def test_strict_merge_never_loosens_producer_decision(pipeline: Any) -> None:
    # Downstream policy explicitly allows phone (looser than the producer redact).
    pipeline.producer.update_rules(
        [GovernanceRule(fields=("phone",), action=REDACT, rule_id="prod-phone-redact")],
        version="rules-strict",
    )
    pipeline.formatter.consumer_policy = GovernanceConfig(
        name="lenient-publish",
        version="lenient-v1",
        rules=[GovernanceRule(fields=("phone",), action=ALLOW, rule_id="pub-phone-allow")],
    )
    pipeline.logger.info("strict", extra={"phone": "13812345678"})
    _, payloads = drain_formatted(pipeline.queue, pipeline.formatter)
    audit = payloads[0]["_audit"]["fields"]["phone"]
    assert payloads[0]["phone"] == "***"
    assert audit["decision_source"] == PRODUCER_SIDE
    assert audit["merge"] == "producer_stricter"
    assert audit["consumer_decision"]["action"] == ALLOW


def test_consumer_merge_mode_can_apply_downstream_decision() -> None:
    producer = GovernanceConfig(
        name="gov",
        version="v1",
        rules=[GovernanceRule(fields=("phone",), action=REDACT, rule_id="prod-redact")],
    )
    consumer = GovernanceConfig(
        name="publish",
        version="p1",
        rules=[GovernanceRule(fields=("phone",), action=ALLOW, rule_id="pub-allow")],
    )
    log_queue: queue.Queue[Any] = queue.Queue()
    handler = SnapshotQueueHandler(log_queue, producer)
    logger = logging.getLogger(f"pythonjsonlogger.tests.gov.mode.{uuid.uuid4().hex}")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    logger.addHandler(handler)
    formatter = GovernedJsonFormatter(consumer_policy=consumer, merge_mode=MERGE_MODE_CONSUMER)
    try:
        logger.info("mode", extra={"phone": "13812345678"})
        record = log_queue.get_nowait()
        payload = json.loads(formatter.format(record))
        assert payload["phone"] == "13812345678"
        audit = payload["_audit"]["fields"]["phone"]
        assert audit["decision_source"] == CONSUMER_SIDE
        assert audit["merge"] == "consumer_override"
    finally:
        logger.removeHandler(handler)
        handler.close()


def test_drop_action_removes_field(pipeline: Any) -> None:
    pipeline.producer.update_rules(
        [GovernanceRule(fields=("ssn",), action=DROP, rule_id="prod-drop-ssn")],
        version="rules-drop",
    )
    pipeline.formatter.consumer_policy = None
    pipeline.logger.info("drop", extra={"ssn": "123-45-6789", "ok": "keep"})
    _, payloads = drain_formatted(pipeline.queue, pipeline.formatter)
    assert "ssn" not in payloads[0]
    assert payloads[0]["ok"] == "keep"
    audit = payloads[0]["_audit"]["fields"]["ssn"]
    assert audit["final_action"] == DROP
    assert audit["decision_source"] == PRODUCER_SIDE


def test_dict_message_is_snapshotted_and_governed(pipeline: Any) -> None:
    pipeline.logger.info({"phone": "13812345678", "email": "alice@example.com"})
    _, payloads = drain_formatted(pipeline.queue, pipeline.formatter)
    payload = payloads[0]
    assert payload["phone"] == "***"
    assert payload["email"] == "***"
    audit = payload["_audit"]
    assert set(audit["decision_sources"]) == {"phone", "email"}


def test_standalone_formatter_without_snapshot_uses_consumer_policy() -> None:
    buffer = io.StringIO()
    stream_handler = logging.StreamHandler(buffer)
    stream_handler.setFormatter(GovernedJsonFormatter(consumer_policy=make_consumer_policy()))
    logger = logging.getLogger(f"pythonjsonlogger.tests.gov.standalone.{uuid.uuid4().hex}")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    logger.addHandler(stream_handler)
    try:
        logger.info("standalone", extra={"phone": "13812345678"})
        payload = json.loads(buffer.getvalue().strip())
        assert payload["phone"] == "***"
        audit = payload["_audit"]
        assert audit["boundary"] == "in-process"
        assert audit["producer_policy"] is None
        assert audit["fields"]["phone"]["decision_source"] == CONSUMER_SIDE
    finally:
        logger.removeHandler(stream_handler)
        stream_handler.close()


def test_snapshot_module_alias_matches_governance() -> None:
    from pythonjsonlogger import snapshot as snapshot_module
    import pythonjsonlogger

    assert snapshot_module.RecordSnapshot is gov.RecordSnapshot
    assert snapshot_module.SnapshotQueueHandler is gov.SnapshotQueueHandler
    assert snapshot_module.GovernedJsonFormatter is gov.GovernedJsonFormatter
    assert RecordSnapshot is gov.RecordSnapshot
    assert pythonjsonlogger.RecordSnapshot is gov.RecordSnapshot
    assert pythonjsonlogger.GovernedJsonFormatter is gov.GovernedJsonFormatter
    assert pythonjsonlogger.SnapshotQueueHandler is gov.SnapshotQueueHandler
    assert pythonjsonlogger.AuditDecision is gov.FieldDecision
    assert snapshot_module.GovernancePolicy is gov.GovernanceConfig


def test_demo_script_runs_and_passes_its_acceptance_checks() -> None:
    demo = REPO_ROOT / "examples" / "queue_governance_demo.py"
    assert demo.exists()
    result = subprocess.run(
        [sys.executable, str(demo)],
        capture_output=True,
        text=True,
        timeout=30,
        cwd=str(REPO_ROOT),
    )
    assert result.returncode == 0, result.stderr
    assert "ACCEPTANCE OK" in result.stdout
    assert "rules-v1" in result.stdout
    assert "rules-v2" in result.stdout
