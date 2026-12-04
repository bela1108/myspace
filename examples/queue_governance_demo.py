#!/usr/bin/env python3
"""End-to-end demo: audit decisions carried across an in-memory QueueHandler.

This mirrors the acceptance scenario:

1. The business process creates a producer-side field governance policy at
   revision rules-v1.
2. The first record is emitted to a stdlib queue.Queue through
   SnapshotQueueHandler; the snapshot freezes the v1 decisions.
3. The governance rules are immediately revised to rules-v2.
4. A second record is emitted and frozen under the new rules.
5. A QueueListener plus GovernedJsonFormatter (the downstream publishing
   policy) encodes both records on the consumer side. Every JSON line carries
   an _audit block explaining, field by field, which side the final privacy
   decision came from.

Run with the project virtualenv:

    .venv/bin/python examples/queue_governance_demo.py
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import queue
import sys

from pythonjsonlogger.governance import (
    CONSUMER_SIDE,
    MASK,
    PRODUCER_SIDE,
    REDACT,
    GovernanceConfig,
    GovernanceRule,
    GovernedJsonFormatter,
    SnapshotQueueHandler,
    format_audit_explanation,
)


def build_producer_v1() -> GovernanceConfig:
    return GovernanceConfig(
        name="business-field-governance",
        version="rules-v1",
        rules=[
            GovernanceRule(
                fields=("email",),
                action=MASK,
                rule_id="prod-email-mask-v1",
                reason="v1 masks email weakly",
                keep_prefix=1,
                keep_suffix=3,
            ),
        ],
    )


def build_producer_v2() -> list[GovernanceRule]:
    return [
        GovernanceRule(
            fields=("phone",),
            action=REDACT,
            rule_id="prod-phone-redact-v2",
            reason="v2 adds full phone redaction",
            replacement="***",
        ),
        GovernanceRule(
            fields=("email",),
            action=MASK,
            rule_id="prod-email-mask-v2",
            reason="v2 strengthens email masking",
            keep_prefix=2,
            keep_suffix=4,
        ),
    ]


def build_consumer_policy() -> GovernanceConfig:
    # The downstream publish policy is stricter: it redacts phone and email
    # regardless of the producer snapshot decisions.
    return GovernanceConfig(
        name="downstream-publish-policy",
        version="publish-v1",
        rules=[
            GovernanceRule(
                fields=("phone",),
                action=REDACT,
                rule_id="pub-phone-redact",
                reason="publish side mandates phone redaction",
                replacement="***",
            ),
            GovernanceRule(
                fields=("email",),
                action=REDACT,
                rule_id="pub-email-redact",
                reason="publish side mandates email redaction",
                replacement="***",
            ),
        ],
    )


class CollectHandler(logging.Handler):
    """Collects formatted JSON lines from the QueueListener thread."""

    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


def chinese_provenance_summary(audit: dict) -> str:
    side_names = {
        PRODUCER_SIDE: "生产端（queue 交界固化的记录快照）",
        CONSUMER_SIDE: "消费端（下游发布策略）",
        "none": "默认放行（无隐私动作）",
    }
    lines = []
    for field_name, field_audit in audit.get("fields", {}).items():
        producer = field_audit.get("producer_decision") or {}
        consumer = field_audit.get("consumer_decision") or {}
        source = field_audit.get("decision_source", "none")
        lines.append(
            f"  - 字段 {field_name}: 最终动作={field_audit.get('final_action')}，"
            f"隐私决定来自【{side_names.get(source, source)}】；"
            f"生产端决策={producer.get('action')}@{producer.get('policy_version')}"
            f"（规则 {producer.get('rule_id') or '默认'}），"
            f"消费端决策={consumer.get('action')}@{consumer.get('policy_version')}"
            f"（规则 {consumer.get('rule_id') or '默认'}），"
            f"合并关系={field_audit.get('merge')}"
        )
    return "\n".join(lines)


def main() -> int:
    producer_policy = build_producer_v1()
    consumer_policy = build_consumer_policy()

    log_queue: queue.Queue[logging.LogRecord] = queue.Queue()
    producer_logger = logging.getLogger("queue-governance-demo.producer")
    producer_logger.setLevel(logging.INFO)
    producer_logger.propagate = False
    producer_handler = SnapshotQueueHandler(log_queue, producer_policy)
    producer_logger.addHandler(producer_handler)

    collector = CollectHandler()
    collector.setFormatter(GovernedJsonFormatter(consumer_policy=consumer_policy))
    listener = logging.handlers.QueueListener(log_queue, collector)
    listener.start()

    print("=== record 1: emitted under rules-v1 into the in-memory QueueHandler ===")
    producer_logger.info("user login", extra={"phone": "13812345678", "email": "alice@example.com"})

    print("=== rules updated immediately while record 1 is queued: rules-v1 -> rules-v2 ===")
    producer_policy.update_rules(build_producer_v2(), version="rules-v2")

    print("=== record 2: emitted under rules-v2 ===")
    producer_logger.info("user login", extra={"phone": "13987654321", "email": "bob@example.org"})

    listener.stop()
    producer_logger.removeHandler(producer_handler)
    producer_handler.close()

    payloads = [json.loads(line) for line in collector.lines]
    if len(payloads) != 2:
        print(f"expected 2 encoded records, got {len(payloads)}", file=sys.stderr)
        return 1

    expectations = [
        {
            "producer_version": "rules-v1",
            "phone_source": CONSUMER_SIDE,
            "email_source": CONSUMER_SIDE,
        },
        {
            "producer_version": "rules-v2",
            "phone_source": PRODUCER_SIDE,
            "email_source": CONSUMER_SIDE,
        },
    ]

    for index, (payload, expected) in enumerate(zip(payloads, expectations, strict=True), start=1):
        audit = payload["_audit"]
        print(f"\n--- consumer encoded output: record {index} ---")
        visible = {key: value for key, value in payload.items() if key != "_audit"}
        print(json.dumps(visible, ensure_ascii=False, indent=2))
        print("--- audit provenance (explained) ---")
        print(format_audit_explanation(audit))
        print("--- privacy decision side summary ---")
        print(chinese_provenance_summary(audit))

        assert audit["producer_policy"]["version"] == expected["producer_version"]
        assert audit["decision_sources"]["phone"] == expected["phone_source"]
        assert audit["decision_sources"]["email"] == expected["email_source"]
        assert payload["phone"] == "***"
        assert payload["email"] == "***"

    print(
        "\nACCEPTANCE OK: record 1 is frozen under rules-v1 (consumer stricter "
        "policy enforces redaction); record 2 carries the rules-v2 snapshot "
        "(phone decision attributed to the producer); the consumer explains "
        "the provenance of every field decision for each record."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
