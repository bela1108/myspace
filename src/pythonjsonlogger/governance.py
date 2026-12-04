"""Audit-aware record snapshots for the logging queue boundary.

When logs travel through logging.handlers.QueueHandler the LogRecord is
created in the business process but the JSON formatter runs later, on the
consumer side. Field governance rules (which fields are allowed, masked,
redacted or dropped) may be revised in between. This module makes the privacy
decision travel with the record as an immutable RecordSnapshot and lets the
consumer explain which side produced the final decision.

Queue boundary contract
-----------------------

At the boundary (inside SnapshotQueueHandler.prepare, while still on the
producer side) the following values are frozen into the snapshot:

* Record metadata scalars: record_id, sequence, created, logger name, level
  name/number and the already rendered message string (or a copied dictionary
  when record.msg is a dict).
* Every business field value that is JSON-data-like (str/int/float/bool/None
  and recursively copied dict/list/tuple/set containers). Mutating the
  caller's structures after enqueue cannot change the snapshot.
* The producer-side FieldDecision for every business field together with the
  PolicyRef (name, version and content fingerprint) of the governance
  configuration that produced it. Decisions are the contractual part of the
  snapshot: later rule updates never rewrite them.

Values wrapped in LazyValue are not evaluated at the boundary by default. The
deferred factory is kept as a handle and evaluated exactly once on the
consumer side while the governed formatter builds the log data
(lazy_mode='defer', the default). Set lazy_mode='boundary' on the handler to
evaluate lazy factories while snapshotting and freeze their materialised
results instead. Arbitrary non-data objects (for example datetime instances)
remain referenced and are encoded by the JSON encoder on the consumer side,
exactly as with a normal formatter.

Downstream publishing policy
----------------------------

GovernedJsonFormatter applies the frozen producer decisions and then the
consumer-side GovernanceConfig (the publishing policy). In the default
merge_mode='strict' the two decisions are merged monotonically by strictness
(allow < mask/hash < redact < drop): the downstream policy may only make a
record more private, never loosen a decision frozen by the producer. Every
field carries a per-side decision and a decision_source (producer or consumer)
in the embedded audit block, so the consumer can always explain where the
privacy decision came from.

Only the standard library queue/logging.handlers machinery is used; no
message-queue dependency is required.
"""

### IMPORTS
### ============================================================================
## Future
from __future__ import annotations

## Standard Library
from contextvars import ContextVar
import copy
import fnmatch
import hashlib
import itertools
import json
import logging
import logging.handlers
import re
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Generic, TypeVar
from collections.abc import Callable, Mapping, Sequence

## Application
from .core import RESERVED_ATTRS
from .json import JsonFormatter

### CONSTANTS
### ============================================================================
GOVERNANCE_SCHEMA_VERSION = "python-json-logger.governance/v1"
"""Version of the audit block schema emitted by GovernedJsonFormatter."""

SNAPSHOT_ATTR = "_pythonjsonlogger_record_snapshot"
"""Attribute used to attach a RecordSnapshot to a queued LogRecord.

The name starts with an underscore so merge_record_extra never serialises it
as a log field.
"""

PRODUCER_SIDE = "producer"
"""Decision was made at the queue boundary by the business process."""

CONSUMER_SIDE = "consumer"
"""Decision was made by the downstream formatter/publishing policy."""

ALLOW = "allow"
"""Publish the field unchanged."""

MASK = "mask"
"""Replace the middle of the value with mask characters."""

REDACT = "redact"
"""Replace the whole value with a fixed replacement string."""

HASH = "hash"
"""Replace the value with a truncated cryptographic hash."""

DROP = "drop"
"""Remove the field from the output entirely."""

ACTIONS: frozenset[str] = frozenset({ALLOW, MASK, REDACT, HASH, DROP})

ACTION_STRICTNESS: dict[str, int] = {ALLOW: 0, MASK: 1, HASH: 1, REDACT: 2, DROP: 3}
"""Relative privacy strictness used by the strict merge."""

LAZY_MODE_DEFER = "defer"
LAZY_MODE_BOUNDARY = "boundary"

MERGE_MODE_STRICT = "strict"
MERGE_MODE_CONSUMER = "consumer"
MERGE_MODE_PRODUCER = "producer"

_UNRESOLVED: Any = object()

T = TypeVar("T")


### LAZY VALUES AND FREEZING
### ============================================================================
class LazyValue(Generic[T]):
    """A field value whose evaluation is deferred until formatting.

    Wrap a zero-argument factory that produces the real value (for example a
    callable that reads a request-scoped object). The factory is called at
    most once; resolve is idempotent.

    The queue snapshot keeps the LazyValue handle itself rather than the
    produced value, so evaluation happens on the consumer side by default
    (see the module docstring for the boundary/lazy_mode contract).
    """

    def __init__(self, factory: Callable[[], T], *, name: str | None = None) -> None:
        if not callable(factory):
            raise TypeError("LazyValue factory must be callable")
        self._factory = factory
        self._name = name or getattr(factory, "__name__", "lazy_value")
        self._value: Any = _UNRESOLVED
        self._evaluated_side: str | None = None

    @property
    def name(self) -> str:
        """Human readable name of the deferred value."""
        return self._name

    @property
    def is_resolved(self) -> bool:
        """Whether the factory has already been evaluated."""
        return self._value is not _UNRESOLVED

    @property
    def evaluated_side(self) -> str | None:
        """Side (producer/consumer) that evaluated the factory."""
        return self._evaluated_side

    def resolve(self, *, side: str = CONSUMER_SIDE) -> T:
        """Evaluate the factory once and return the materialised value."""
        if self._value is _UNRESOLVED:
            self._value = self._factory()
            self._evaluated_side = side
        return self._value

    def __repr__(self) -> str:
        state = "resolved" if self.is_resolved else "pending"
        return f"<LazyValue {self._name!r} [{state}]>"


def lazy_value(factory: Callable[[], T], *, name: str | None = None) -> LazyValue[T]:
    """Create a LazyValue from a zero-argument factory."""
    return LazyValue(factory, name=name)


def is_lazy_value(value: Any) -> bool:
    """Return whether value is a LazyValue."""
    return isinstance(value, LazyValue)


def freeze_value(value: Any) -> Any:
    """Return a frozen copy of a log field value.

    JSON-data-like containers are recursively copied so later mutation of
    the caller's objects cannot affect the snapshot. LazyValue handles are
    preserved (their evaluation is governed by lazy_mode). Other objects are
    deep-copied best effort; if copying fails the original reference is
    retained for the JSON encoder to handle on the consumer side.
    """
    if isinstance(value, LazyValue):
        return value
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, Mapping):
        return {key: freeze_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [freeze_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(freeze_value(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(freeze_value(item) for item in value)
    try:
        return copy.deepcopy(value)
    except Exception:  # pragma: no cover - defensive: arbitrary log objects
        return value


def resolve_lazy_values(value: Any, *, side: str = CONSUMER_SIDE) -> Any:
    """Resolve every LazyValue found in value (recursively).

    Containers are rebuilt with resolved leaves. A LazyValue itself is
    resolved via LazyValue.resolve, so its factory runs at most once.
    """
    if isinstance(value, LazyValue):
        return value.resolve(side=side)
    if isinstance(value, Mapping):
        return {key: resolve_lazy_values(item, side=side) for key, item in value.items()}
    if isinstance(value, list):
        return [resolve_lazy_values(item, side=side) for item in value]
    if isinstance(value, tuple):
        return tuple(resolve_lazy_values(item, side=side) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(resolve_lazy_values(item, side=side) for item in value)
    return value


def contains_lazy(value: Any) -> bool:
    """Return whether a value tree contains at least one LazyValue."""
    if isinstance(value, LazyValue):
        return True
    if isinstance(value, Mapping):
        return any(contains_lazy(item) for item in value.values())
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(contains_lazy(item) for item in value)
    return False


### TRANSFORMS
### ============================================================================
def mask_value(
    value: Any,
    *,
    mask_char: str = "*",
    keep_prefix: int = 0,
    keep_suffix: int = 0,
) -> str:
    """Mask the middle of value while keeping prefix/suffix characters."""
    text = value if isinstance(value, str) else str(value)
    if keep_prefix < 0 or keep_suffix < 0:
        raise ValueError("keep_prefix and keep_suffix must be non-negative")
    if not text or keep_prefix + keep_suffix >= len(text):
        return mask_char * len(text)
    middle_length = len(text) - keep_prefix - keep_suffix
    suffix = text[len(text) - keep_suffix :] if keep_suffix else ""
    return text[:keep_prefix] + mask_char * middle_length + suffix


def hash_value(value: Any, *, length: int = 16, prefix: str = "sha256:") -> str:
    """Return a stable truncated SHA-256 placeholder for value."""
    digest = hashlib.sha256(str(value).encode("utf-8")).hexdigest()
    return f"{prefix}{digest[: max(1, length)]}"


def apply_decision_transform(action: str, value: Any, params: Mapping[str, Any]) -> Any:
    """Apply the transform described by a merged decision to a field value."""
    if action == REDACT:
        return params.get("replacement", "***")
    if action == MASK:
        return mask_value(
            value,
            mask_char=params.get("mask_char", "*"),
            keep_prefix=int(params.get("keep_prefix", 0)),
            keep_suffix=int(params.get("keep_suffix", 0)),
        )
    if action == HASH:
        return hash_value(
            value,
            length=int(params.get("hash_length", 16)),
            prefix=str(params.get("hash_prefix", "sha256:")),
        )
    return value


### GOVERNANCE CONFIGURATION AND DECISIONS
### ============================================================================
@dataclass(frozen=True)
class PolicyRef:
    """Immutable reference to a governance policy version."""

    name: str
    version: str
    fingerprint: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "version": self.version, "fingerprint": self.fingerprint}


@dataclass(frozen=True)
class GovernanceRule:
    """A single field governance rule.

    fields are field names or fnmatch glob patterns (e.g. '*phone*'). The
    first enabled matching rule wins.
    """

    fields: Sequence[str]
    action: str
    rule_id: str | None = None
    reason: str = ""
    enabled: bool = True
    replacement: str = "***"
    mask_char: str = "*"
    keep_prefix: int = 0
    keep_suffix: int = 0
    hash_length: int = 16
    hash_prefix: str = "sha256:"

    def __post_init__(self) -> None:
        if self.action not in ACTIONS:
            raise ValueError(
                f"Unknown governance action {self.action!r}; expected one of {sorted(ACTIONS)}"
            )
        if not self.fields:
            raise ValueError("GovernanceRule.fields must contain at least one field name")
        if self.keep_prefix < 0 or self.keep_suffix < 0:
            raise ValueError("keep_prefix and keep_suffix must be non-negative")
        object.__setattr__(self, "fields", tuple(self.fields))

    def matches(self, field_name: str) -> bool:
        """Return whether this rule applies to field_name."""
        if not self.enabled:
            return False
        return any(fnmatch.fnmatchcase(field_name, pattern) for pattern in self.fields)

    def decision_params(self) -> dict[str, Any]:
        """Transform parameters to freeze alongside the decision."""
        if self.action == MASK:
            return {
                "mask_char": self.mask_char,
                "keep_prefix": self.keep_prefix,
                "keep_suffix": self.keep_suffix,
            }
        if self.action == REDACT:
            return {"replacement": self.replacement}
        if self.action == HASH:
            return {"hash_length": self.hash_length, "hash_prefix": self.hash_prefix}
        return {}


@dataclass(frozen=True)
class FieldDecision:
    """The privacy decision for one field made by one side."""

    field: str
    action: str
    side: str
    policy_version: str | None
    rule_id: str | None = None
    reason: str = ""
    params: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "action": self.action,
            "side": self.side,
            "policy_version": self.policy_version,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "params": dict(self.params),
        }


class GovernanceConfig:
    """Thread-safe field governance configuration.

    A configuration is the mutable rule set used by one side of the queue
    boundary (the producer's field governance or the consumer's publishing
    policy). Each revision exposes a version and a content fingerprint;
    snapshots freeze the PolicyRef and per-field decisions so later
    update_rules calls cannot change records that are already queued.
    """

    def __init__(
        self,
        rules: Sequence[GovernanceRule] = (),
        *,
        name: str = "field-governance",
        version: str | int | None = "v1",
        default_action: str = ALLOW,
    ) -> None:
        if default_action not in ACTIONS:
            raise ValueError(f"Unknown default action {default_action!r}")
        self.name = name
        self.default_action = default_action
        self._lock = threading.RLock()
        self._rules: tuple[GovernanceRule, ...] = tuple(rules)
        self._revision = 0
        self._version = str(version) if version is not None else "v1"
        self._fingerprint = self._compute_fingerprint()

    @property
    def version(self) -> str:
        """Current rule revision label."""
        return self._version

    @property
    def fingerprint(self) -> str:
        """Stable hash of the current rule content."""
        return self._fingerprint

    @property
    def rules(self) -> tuple[GovernanceRule, ...]:
        """Current rules in evaluation order."""
        return self._rules

    def ref(self) -> PolicyRef:
        """Return an immutable reference to this configuration revision."""
        return PolicyRef(name=self.name, version=self._version, fingerprint=self._fingerprint)

    def _canonical_payload(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "default_action": self.default_action,
            "rules": [
                {
                    "fields": list(rule.fields),
                    "action": rule.action,
                    "rule_id": rule.rule_id,
                    "reason": rule.reason,
                    "enabled": rule.enabled,
                    "replacement": rule.replacement,
                    "mask_char": rule.mask_char,
                    "keep_prefix": rule.keep_prefix,
                    "keep_suffix": rule.keep_suffix,
                    "hash_length": rule.hash_length,
                    "hash_prefix": rule.hash_prefix,
                }
                for rule in self._rules
            ],
        }

    def _compute_fingerprint(self) -> str:
        payload = json.dumps(
            self._canonical_payload(),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]

    @staticmethod
    def _bump_version(version: str, revision: int) -> str:
        match = re.search(r"(d+)$", version)
        if match:
            return version[: match.start(1)] + str(int(match.group(1)) + 1)
        return f"{version}-r{revision}"

    def update_rules(
        self, rules: Sequence[GovernanceRule], *, version: str | int | None = None
    ) -> None:
        """Replace all rules and advance the revision.

        Pass version to label the revision explicitly (recommended for audit
        trails); otherwise a trailing numeric suffix is incremented.
        """
        with self._lock:
            self._rules = tuple(rules)
            self._revision += 1
            self._version = (
                str(version)
                if version is not None
                else self._bump_version(self._version, self._revision)
            )
            self._fingerprint = self._compute_fingerprint()

    def add_rule(self, rule: GovernanceRule, *, version: str | int | None = None) -> None:
        """Append a rule and advance the revision."""
        with self._lock:
            self._rules = (*self._rules, rule)
            self._revision += 1
            self._version = (
                str(version)
                if version is not None
                else self._bump_version(self._version, self._revision)
            )
            self._fingerprint = self._compute_fingerprint()

    def decide(self, field_name: str, value: Any = None, *, side: str) -> FieldDecision:
        """Evaluate field_name against the current rules.

        value is accepted for future value-aware rules; field governance is
        name based so the decision is stable without materialising lazy
        values.
        """
        with self._lock:
            rules = self._rules
            version = self._version
            default_action = self.default_action
        for rule in rules:
            if rule.matches(field_name):
                return FieldDecision(
                    field=field_name,
                    action=rule.action,
                    side=side,
                    policy_version=version,
                    rule_id=rule.rule_id,
                    reason=rule.reason or f"matched rule {rule.rule_id or rule.action}",
                    params=rule.decision_params(),
                )
        return FieldDecision(
            field=field_name,
            action=default_action,
            side=side,
            policy_version=version,
            rule_id=None,
            reason=f"no rule matched; default action {default_action}",
        )


### RECORD SNAPSHOT AND AUDIT TRAIL
### ============================================================================
@dataclass
class RecordSnapshot:
    """Frozen state of a log record at the queue boundary.

    Instances are attached to the queued LogRecord under SNAPSHOT_ATTR (or
    enqueued directly) and consumed by GovernedJsonFormatter.
    """

    record_id: str
    sequence: int
    created: float
    created_utc: str | None
    logger_name: str
    levelname: str
    levelno: int
    message: str | None
    message_data: dict[str, Any] | None
    extra: dict[str, Any]
    decisions: dict[str, FieldDecision]
    producer_policy: PolicyRef | None
    lazy_mode: str
    lazy_fields: tuple[str, ...] = ()
    schema_version: str = GOVERNANCE_SCHEMA_VERSION
    boundary_side: str = PRODUCER_SIDE

    def business_field_names(self) -> list[str]:
        """Return governed business field names in capture order."""
        names: list[str] = []
        for source in (self.message_data or {}, self.extra):
            for key in source:
                if key not in names:
                    names.append(key)
        return names

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly inspection representation of the snapshot."""
        return {
            "schema_version": self.schema_version,
            "record_id": self.record_id,
            "sequence": self.sequence,
            "created": self.created,
            "created_utc": self.created_utc,
            "logger_name": self.logger_name,
            "levelname": self.levelname,
            "levelno": self.levelno,
            "message": self.message,
            "message_data": _jsonable(self.message_data),
            "extra": _jsonable(self.extra),
            "decisions": {key: decision.to_dict() for key, decision in self.decisions.items()},
            "producer_policy": self.producer_policy.to_dict() if self.producer_policy else None,
            "lazy_mode": self.lazy_mode,
            "lazy_fields": list(self.lazy_fields),
            "boundary_side": self.boundary_side,
        }


def _jsonable(value: Any) -> Any:
    if isinstance(value, LazyValue):
        return {
            "$lazy_value": value.name,
            "resolved": value.is_resolved,
            "evaluated_side": value.evaluated_side,
        }
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return repr(value)


def build_record_snapshot(
    record: logging.LogRecord,
    producer_policy: GovernanceConfig | None = None,
    *,
    sequence: int = 0,
    lazy_mode: str = LAZY_MODE_DEFER,
    record_id: str | None = None,
) -> RecordSnapshot:
    """Capture a RecordSnapshot from a live LogRecord.

    This is the queue-boundary freeze step used by SnapshotQueueHandler; it
    can also be called directly in tests or custom handlers.
    """
    if lazy_mode not in (LAZY_MODE_DEFER, LAZY_MODE_BOUNDARY):
        raise ValueError(f"lazy_mode must be {LAZY_MODE_DEFER!r} or {LAZY_MODE_BOUNDARY!r}")

    snapshot_id = record_id or uuid.uuid4().hex

    extra: dict[str, Any] = {}
    for key, value in record.__dict__.items():
        if not isinstance(key, str):
            continue
        if key in RESERVED_ATTRS or key.startswith("_"):
            continue
        extra[key] = freeze_value(value)

    message_data: dict[str, Any] | None = None
    message: str | None = None
    if isinstance(record.msg, Mapping):
        message_data = freeze_value(dict(record.msg))
    else:
        try:
            message = record.getMessage()
        except Exception:
            message = str(record.msg)

    fields: dict[str, Any] = {}
    if message_data:
        fields.update(message_data)
    fields.update(extra)  # extra attributes take precedence, matching add_fields

    lazy_fields = tuple(
        key for key, value in fields.items() if isinstance(value, LazyValue) or contains_lazy(value)
    )

    if lazy_mode == LAZY_MODE_BOUNDARY:
        # Evaluate deferred factories on the producer side and freeze the
        # materialised values into the sources used to restore the record.
        extra = resolve_lazy_values(extra, side=PRODUCER_SIDE)
        if message_data is not None:
            message_data = resolve_lazy_values(message_data, side=PRODUCER_SIDE)
        fields = {}
        if message_data:
            fields.update(message_data)
        fields.update(extra)

    producer_ref = producer_policy.ref() if producer_policy is not None else None
    decisions: dict[str, FieldDecision] = {}
    for field_name, value in fields.items():
        if producer_policy is not None:
            decisions[field_name] = producer_policy.decide(field_name, value, side=PRODUCER_SIDE)
        else:
            decisions[field_name] = FieldDecision(
                field=field_name,
                action=ALLOW,
                side=PRODUCER_SIDE,
                policy_version=None,
                reason="no producer governance policy attached to the queue handler",
            )

    created = float(record.created)
    created_utc = datetime.fromtimestamp(created, tz=timezone.utc).isoformat()

    return RecordSnapshot(
        record_id=snapshot_id,
        sequence=sequence,
        created=created,
        created_utc=created_utc,
        logger_name=record.name,
        levelname=record.levelname,
        levelno=record.levelno,
        message=message,
        message_data=message_data,
        extra=extra,
        decisions=decisions,
        producer_policy=producer_ref,
        lazy_mode=lazy_mode,
        lazy_fields=lazy_fields,
    )


@dataclass
class FieldPrivacyAudit:
    """Per-field provenance and outcome of the merged privacy decision."""

    field: str
    final_action: str
    decision_source: str
    merge: str
    producer: dict[str, Any] | None = None
    consumer: dict[str, Any] | None = None
    lazy_evaluated_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "producer_decision": self.producer,
            "consumer_decision": self.consumer,
            "final_action": self.final_action,
            "decision_source": self.decision_source,
            "merge": self.merge,
            "lazy_evaluated_at": self.lazy_evaluated_at,
        }


@dataclass
class RecordAudit:
    """Audit block embedded in each encoded JSON record."""

    record_id: str
    sequence: int
    producer: PolicyRef | None
    consumer: PolicyRef | None
    fields: dict[str, FieldPrivacyAudit]
    decision_sources: dict[str, str]
    merge_mode: str = MERGE_MODE_STRICT
    schema_version: str = GOVERNANCE_SCHEMA_VERSION
    boundary: str = "queue-handler"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "record_id": self.record_id,
            "sequence": self.sequence,
            "boundary": self.boundary,
            "merge_mode": self.merge_mode,
            "producer_policy": self.producer.to_dict() if self.producer else None,
            "consumer_policy": self.consumer.to_dict() if self.consumer else None,
            "decision_sources": dict(self.decision_sources),
            "fields": {name: audit.to_dict() for name, audit in self.fields.items()},
        }


@dataclass(frozen=True)
class MergeResult:
    """Outcome of merging two side decisions."""

    action: str
    params: Mapping[str, Any]
    source: str
    relation: str


def merge_field_decisions(
    producer: FieldDecision | None,
    consumer: FieldDecision | None,
    *,
    mode: str = MERGE_MODE_STRICT,
) -> MergeResult:
    """Merge the frozen producer decision with the downstream consumer decision."""
    producer_action = producer.action if producer is not None else ALLOW
    consumer_action = consumer.action if consumer is not None else ALLOW
    producer_params = producer.params if producer is not None else {}
    consumer_params = consumer.params if consumer is not None else {}

    if mode == MERGE_MODE_CONSUMER:
        if consumer is not None:
            return MergeResult(consumer_action, consumer_params, CONSUMER_SIDE, "consumer_override")
        if producer is not None:
            return MergeResult(producer_action, producer_params, PRODUCER_SIDE, "producer_snapshot")
        return MergeResult(ALLOW, {}, "none", "default_allow")

    if mode == MERGE_MODE_PRODUCER:
        if producer is not None:
            return MergeResult(producer_action, producer_params, PRODUCER_SIDE, "producer_snapshot")
        if consumer is not None:
            return MergeResult(consumer_action, consumer_params, CONSUMER_SIDE, "consumer_decision")
        return MergeResult(ALLOW, {}, "none", "default_allow")

    producer_rank = ACTION_STRICTNESS[producer_action]
    consumer_rank = ACTION_STRICTNESS[consumer_action]

    if consumer_rank > producer_rank:
        return MergeResult(consumer_action, consumer_params, CONSUMER_SIDE, "consumer_stricter")
    if producer_rank > consumer_rank:
        return MergeResult(producer_action, producer_params, PRODUCER_SIDE, "producer_stricter")

    if producer_action == ALLOW:
        return MergeResult(ALLOW, {}, "none", "default_allow")

    producer_explicit = producer is not None and producer.rule_id is not None
    consumer_explicit = consumer is not None and consumer.rule_id is not None
    if producer_explicit and consumer_explicit:
        return MergeResult(producer_action, producer_params, PRODUCER_SIDE, "agreement")
    if producer_explicit:
        return MergeResult(producer_action, producer_params, PRODUCER_SIDE, "producer_decision")
    if consumer_explicit:
        return MergeResult(consumer_action, consumer_params, CONSUMER_SIDE, "consumer_decision")
    return MergeResult(producer_action, producer_params, PRODUCER_SIDE, "same_action")


def format_audit_explanation(audit: Mapping[str, Any] | RecordAudit) -> str:
    """Render a human-readable explanation of an audit block's provenance.

    Accepts either a RecordAudit or the _audit dictionary parsed from an
    encoded JSON log line. The output states per field whether the final
    privacy action was driven by the producer snapshot or the consumer
    publishing policy.
    """
    data = audit.to_dict() if isinstance(audit, RecordAudit) else dict(audit)
    producer = data.get("producer_policy") or {}
    consumer = data.get("consumer_policy") or {}

    lines = [
        f"record {str(data.get('record_id', '?'))[:12]} (seq={data.get('sequence', 0)}) "
        f"boundary={data.get('boundary', '?')} merge={data.get('merge_mode', 'strict')}",
        f"  producer side: {producer.get('name', '-')}@{producer.get('version', '-')} "
        f"fingerprint={str(producer.get('fingerprint', '-'))[:8]}",
        f"  consumer side: {consumer.get('name', '-')}@{consumer.get('version', '-')} "
        f"fingerprint={str(consumer.get('fingerprint', '-'))[:8]}",
    ]
    for field_name, field_audit in (data.get("fields") or {}).items():
        producer_decision = field_audit.get("producer_decision") or {}
        consumer_decision = field_audit.get("consumer_decision") or {}
        line = (
            f"  - {field_name}: final={field_audit.get('final_action')} "
            f"decided_by={field_audit.get('decision_source')} merge={field_audit.get('merge')} "
            f"| producer={producer_decision.get('action', '-')}@"
            f"{producer_decision.get('policy_version', '-')} "
            f"rule={producer_decision.get('rule_id') or 'default'} "
            f"| consumer={consumer_decision.get('action', '-')}@"
            f"{consumer_decision.get('policy_version', '-')} "
            f"rule={consumer_decision.get('rule_id') or 'default'}"
        )
        if field_audit.get("lazy_evaluated_at"):
            line += f" | lazy evaluated at={field_audit['lazy_evaluated_at']}"
        lines.append(line)

    sources = data.get("decision_sources") or {}
    if sources:
        lines.append(
            "  provenance: " + ", ".join(f"{name} <- {source}" for name, source in sources.items())
        )
    return "\n".join(lines)


### QUEUE BOUNDARY HANDLER AND CONSUMER FORMATTER
### ============================================================================
class SnapshotQueueHandler(logging.handlers.QueueHandler):
    """QueueHandler that freezes a RecordSnapshot at the boundary.

    The snapshot is built in prepare while the record is still on the producer
    side and attached to the shallow-copied record that is enqueued. The
    producer policy decisions are frozen into the snapshot; rule updates
    after the logger.info call cannot affect queued records.
    """

    def __init__(
        self,
        queue: Any,
        producer_policy: GovernanceConfig | None = None,
        *,
        lazy_mode: str = LAZY_MODE_DEFER,
        record_id_factory: Callable[[], str] | None = None,
    ) -> None:
        super().__init__(queue)
        self.producer_policy = producer_policy
        self.lazy_mode = lazy_mode
        self._record_id_factory = record_id_factory
        self._sequence = itertools.count(1)

    def build_snapshot(self, record: logging.LogRecord) -> RecordSnapshot:
        """Build the snapshot that will travel with record."""
        return build_record_snapshot(
            record,
            self.producer_policy,
            sequence=next(self._sequence),
            lazy_mode=self.lazy_mode,
            record_id=self._record_id_factory() if self._record_id_factory else None,
        )

    def prepare(self, record: logging.LogRecord) -> logging.LogRecord:
        """Freeze the snapshot and return the record copy to enqueue."""
        snapshot = self.build_snapshot(record)
        prepared = copy.copy(record)
        if snapshot.message_data is not None:
            prepared.msg = snapshot.message_data
            prepared.message = ""
        else:
            prepared.msg = snapshot.message if snapshot.message is not None else record.msg
            prepared.message = snapshot.message or ""
        prepared.args = None
        prepared.__dict__[SNAPSHOT_ATTR] = snapshot
        return prepared


_ACTIVE_SNAPSHOT: ContextVar[RecordSnapshot | None] = ContextVar(
    "pythonjsonlogger_governance_active_snapshot", default=None
)


class GovernedJsonFormatter(JsonFormatter):
    """JSON formatter applying snapshot decisions and a downstream policy.

    Works with records carrying a RecordSnapshot attached by
    SnapshotQueueHandler (the normal queue deployment), with RecordSnapshot
    objects enqueued directly, or with plain LogRecord objects when
    consumer_policy is used standalone.
    """

    def __init__(
        self,
        *args: Any,
        consumer_policy: GovernanceConfig | None = None,
        audit_field: str | None = "_audit",
        merge_mode: str = MERGE_MODE_STRICT,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        if consumer_policy is not None and not isinstance(consumer_policy, GovernanceConfig):
            raise TypeError("consumer_policy must be a GovernanceConfig instance")
        if merge_mode not in (
            MERGE_MODE_STRICT,
            MERGE_MODE_CONSUMER,
            MERGE_MODE_PRODUCER,
        ):
            raise ValueError(
                "merge_mode must be one of "
                f"{MERGE_MODE_STRICT!r}, {MERGE_MODE_CONSUMER!r}, {MERGE_MODE_PRODUCER!r}"
            )
        self.consumer_policy = consumer_policy
        self.audit_field = audit_field
        self.merge_mode = merge_mode

    def format(self, record: logging.LogRecord) -> str:
        """Restore frozen snapshot values, then format and govern as usual."""
        if isinstance(record, RecordSnapshot):
            snapshot = record
            record = self._log_record_from_snapshot(snapshot)
        else:
            snapshot = record.__dict__.get(SNAPSHOT_ATTR)
            if snapshot is not None:
                self._restore_snapshot(record, snapshot)
        token = _ACTIVE_SNAPSHOT.set(snapshot)
        try:
            return super().format(record)
        finally:
            _ACTIVE_SNAPSHOT.reset(token)

    def _restore_snapshot(self, record: logging.LogRecord, snapshot: RecordSnapshot) -> None:
        """Replace live record state with the frozen snapshot state."""
        if snapshot.message_data is not None:
            record.msg = snapshot.message_data
            record.message = ""
        else:
            record.msg = snapshot.message if snapshot.message is not None else record.msg
            record.message = snapshot.message or ""
        record.args = None
        for key, value in snapshot.extra.items():
            record.__dict__[key] = value

    def _log_record_from_snapshot(self, snapshot: RecordSnapshot) -> logging.LogRecord:
        """Adapt a directly-enqueued RecordSnapshot to a LogRecord."""
        msg: Any = (
            snapshot.message_data
            if snapshot.message_data is not None
            else (snapshot.message if snapshot.message is not None else "")
        )
        record = logging.LogRecord(
            name=snapshot.logger_name,
            level=snapshot.levelno,
            pathname="",
            lineno=0,
            msg=msg,
            args=None,
            exc_info=None,
        )
        record.created = snapshot.created
        record.msecs = int((snapshot.created - int(snapshot.created)) * 1000)
        record.__dict__[SNAPSHOT_ATTR] = snapshot
        self._restore_snapshot(record, snapshot)
        return record

    def process_log_record(self, log_data: dict[str, Any]) -> dict[str, Any]:
        """Apply merged privacy decisions and attach the audit block."""
        snapshot = _ACTIVE_SNAPSHOT.get()
        audits: dict[str, FieldPrivacyAudit] = {}
        sources: dict[str, str] = {}
        processed: set[str] = set()

        if snapshot is not None:
            for original_field in snapshot.business_field_names():
                output_field = self._get_rename(original_field)
                if output_field not in log_data:
                    continue
                producer_decision = snapshot.decisions.get(original_field)
                audit = self._process_field(
                    log_data,
                    output_field,
                    producer_decision,
                    is_lazy_field=original_field in snapshot.lazy_fields,
                    lazy_mode=snapshot.lazy_mode,
                )
                audits[output_field] = audit
                sources[output_field] = audit.decision_source
                processed.add(output_field)

        # The downstream policy may also govern fields not captured as
        # business fields (static fields, required formatter fields, ...).
        if self.consumer_policy is not None:
            for output_field, value in list(log_data.items()):
                if output_field == self.audit_field or output_field in processed:
                    continue
                decision = self.consumer_policy.decide(output_field, value, side=CONSUMER_SIDE)
                if decision.rule_id is None:
                    continue
                audit = self._process_field(log_data, output_field, None)
                audits[output_field] = audit
                sources[output_field] = audit.decision_source
                processed.add(output_field)

        audit = RecordAudit(
            record_id=snapshot.record_id if snapshot is not None else f"direct-{uuid.uuid4().hex}",
            sequence=snapshot.sequence if snapshot is not None else 0,
            producer=snapshot.producer_policy if snapshot is not None else None,
            consumer=self.consumer_policy.ref() if self.consumer_policy is not None else None,
            fields=audits,
            decision_sources=sources,
            merge_mode=self.merge_mode,
            boundary="queue-handler" if snapshot is not None else "in-process",
        )
        if self.audit_field:
            log_data[self.audit_field] = audit.to_dict()
        return log_data

    def _process_field(
        self,
        log_data: dict[str, Any],
        output_field: str,
        producer_decision: FieldDecision | None,
        *,
        is_lazy_field: bool = False,
        lazy_mode: str = LAZY_MODE_DEFER,
    ) -> FieldPrivacyAudit:
        """Resolve lazies, merge decisions, transform the value and audit."""
        raw_value = log_data[output_field]
        lazy_evaluated_at: str | None = None
        if isinstance(raw_value, LazyValue) or contains_lazy(raw_value):
            log_data[output_field] = resolve_lazy_values(raw_value, side=CONSUMER_SIDE)
            lazy_evaluated_at = CONSUMER_SIDE
        elif is_lazy_field and lazy_mode == LAZY_MODE_BOUNDARY:
            lazy_evaluated_at = PRODUCER_SIDE

        value = log_data[output_field]
        if self.consumer_policy is not None:
            consumer_decision: FieldDecision | None = self.consumer_policy.decide(
                output_field, value, side=CONSUMER_SIDE
            )
        else:
            consumer_decision = FieldDecision(
                field=output_field,
                action=ALLOW,
                side=CONSUMER_SIDE,
                policy_version=None,
                reason="no downstream publish policy attached to the formatter",
            )

        merged = merge_field_decisions(producer_decision, consumer_decision, mode=self.merge_mode)
        if merged.action == DROP:
            log_data.pop(output_field, None)
        elif merged.action != ALLOW:
            log_data[output_field] = apply_decision_transform(merged.action, value, merged.params)

        return FieldPrivacyAudit(
            field=output_field,
            producer=producer_decision.to_dict() if producer_decision is not None else None,
            consumer=consumer_decision.to_dict(),
            final_action=merged.action,
            decision_source=merged.source,
            merge=merged.relation,
            lazy_evaluated_at=lazy_evaluated_at,
        )


### COMPATIBILITY ALIASES
### ============================================================================
# Short, specification-facing alternative names for the same public API.
GovernancePolicy = GovernanceConfig
AuditDecision = FieldDecision
PrivacyDecision = FieldDecision
DeferredValue = LazyValue
AuditJsonFormatter = GovernedJsonFormatter
SnapshotJsonFormatter = GovernedJsonFormatter


### PUBLIC API
### ============================================================================
__all__ = [
    "GOVERNANCE_SCHEMA_VERSION",
    "SNAPSHOT_ATTR",
    "PRODUCER_SIDE",
    "CONSUMER_SIDE",
    "ALLOW",
    "MASK",
    "REDACT",
    "HASH",
    "DROP",
    "ACTIONS",
    "ACTION_STRICTNESS",
    "LAZY_MODE_DEFER",
    "LAZY_MODE_BOUNDARY",
    "MERGE_MODE_STRICT",
    "MERGE_MODE_CONSUMER",
    "MERGE_MODE_PRODUCER",
    "LazyValue",
    "lazy_value",
    "is_lazy_value",
    "freeze_value",
    "resolve_lazy_values",
    "contains_lazy",
    "mask_value",
    "hash_value",
    "apply_decision_transform",
    "PolicyRef",
    "GovernanceRule",
    "GovernanceConfig",
    "FieldDecision",
    "RecordSnapshot",
    "FieldPrivacyAudit",
    "RecordAudit",
    "MergeResult",
    "merge_field_decisions",
    "build_record_snapshot",
    "format_audit_explanation",
    "SnapshotQueueHandler",
    "GovernedJsonFormatter",
    "GovernancePolicy",
    "AuditDecision",
    "PrivacyDecision",
    "DeferredValue",
    "AuditJsonFormatter",
    "SnapshotJsonFormatter",
]
