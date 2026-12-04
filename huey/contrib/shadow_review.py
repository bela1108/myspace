"""
Explicit shadow review mode for material-grading policy migration.

This module adds a shadow review layer around a Huey queue used by a
material disposition pipeline.  A task keeps using the adopted (current
production) grading policy, while a candidate (next-week) policy is
evaluated in parallel on the same consumed input.  Every comparison is
recorded together with the Huey task id, the execution attempt (and retry
signal) and the task's terminal return status.

Safety contract
---------------
Shadow rulings are review-only.  The candidate verdict never replaces the
adopted verdict, never changes a task's return value, retry behaviour or
queue state, and never affects business results.

The review path is defensive: any error in the shadow layer is logged and
swallowed; a review problem can never break a Huey task.

Raw task arguments / raw payloads are never stored or forwarded.  The
recorder only receives an allow-listed, normalised MaterialFeatures view of
the consumed input plus a SHA-256 fingerprint of that view.

The mode is opt-in: ShadowReview only attaches signal receivers when
enabled=True (or when HUEY_SHADOW_REVIEW / MATERIAL_GRADING_SHADOW is set to
a truthy value via ShadowReview.from_env).

Retry-change attribution
-----------------------
When a Huey task is retried and its adopted classification changes between
attempts, attribute_retry_transitions separates the possible causes:

input_change - the fingerprint of the consumed (redacted) input changed
between attempts (e.g. the upstream record was corrected);
policy_change - the adopted policy version changed between attempts;
input_and_policy_change - both happened;
unchanged / deterministic_rerun - no verdict change, or the same input plus
policy produced a different result (a rule defect to investigate).

The adopted-vs-candidate comparison on a single attempt is the separate
policy divergence axis that the security team reviews before switching.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import logging
import os
import threading
from datetime import datetime
from datetime import timezone
from pathlib import Path
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Sequence
from typing import Tuple

from huey import signals as huey_signals

logger = logging.getLogger('huey.shadow_review')

# Backtick is built from chr(96) so report rendering stays explicit without
# embedding literal markdown fences in this source.
BT = chr(96)


def code(value: Any) -> str:
    """Wrap a value as an inline Markdown code span."""
    return BT + str(value) + BT


# --- Verdict vocabulary ---------------------------------------------------

VERDICT_PASS = 'pass'
VERDICT_MANUAL_REVIEW = 'manual_review'
VERDICT_RESTRICT = 'restrict'
VERDICT_BLOCK = 'block'

VERDICT_LABELS_ZH: Dict[str, str] = {
    VERDICT_PASS: '放行',
    VERDICT_MANUAL_REVIEW: '人工复核',
    VERDICT_RESTRICT: '限制处置',
    VERDICT_BLOCK: '拦截',
}

# Higher severity means a stricter disposition.
VERDICT_SEVERITY: Dict[str, int] = {
    VERDICT_PASS: 0,
    VERDICT_MANUAL_REVIEW: 1,
    VERDICT_RESTRICT: 2,
    VERDICT_BLOCK: 3,
}

# --- Task / record return statuses ----------------------------------------

STATUS_RUNNING = 'running'
STATUS_SUCCEEDED = 'succeeded'
STATUS_FAILED = 'failed'
STATUS_RETRYING = 'retrying'
STATUS_ERROR_THEN_RETRY = 'error_then_retry'
STATUS_REVOKED = 'revoked'
STATUS_EXPIRED = 'expired'
STATUS_CANCELED = 'canceled'

STATUS_LABELS_ZH: Dict[str, str] = {
    STATUS_RUNNING: '执行中',
    STATUS_SUCCEEDED: '成功返回',
    STATUS_FAILED: '失败终态',
    STATUS_RETRYING: '等待重试',
    STATUS_ERROR_THEN_RETRY: '首次失败后重试',
    STATUS_REVOKED: '已撤销',
    STATUS_EXPIRED: '已过期',
    STATUS_CANCELED: '已取消',
}

# --- Change attribution vocabulary ----------------------------------------

CAUSE_UNCHANGED = 'unchanged'
CAUSE_INPUT_CHANGE = 'input_change'
CAUSE_POLICY_CHANGE = 'policy_change'
CAUSE_BOTH = 'input_and_policy_change'
CAUSE_NON_DETERMINISTIC = 'deterministic_rerun'

CAUSE_LABELS_ZH: Dict[str, str] = {
    CAUSE_UNCHANGED: '分类未变化',
    CAUSE_INPUT_CHANGE: '输入变化',
    CAUSE_POLICY_CHANGE: '策略变化',
    CAUSE_BOTH: '输入与策略同时变化',
    CAUSE_NON_DETERMINISTIC: '同输入同策略结果漂移（规则异常）',
}

SHIFT_SAME = 'same'
SHIFT_STRICTER = 'candidate_stricter'
SHIFT_LOOSER = 'candidate_looser'


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def verdict_label(code: Optional[str]) -> str:
    if not code:
        return '（候选裁决缺失）'
    return VERDICT_LABELS_ZH.get(code, code)


def status_label(status: Optional[str]) -> str:
    if not status:
        return '未知'
    return STATUS_LABELS_ZH.get(status, status)


# --- Redacted material features -------------------------------------------

CATEGORY_CODES: Tuple[str, ...] = (
    'chemical', 'battery', 'electronic', 'textile', 'food', 'other',
)
VALUE_BANDS: Tuple[str, ...] = ('low', 'medium', 'high')

# Allow-listed rule inputs.  Anything else in a consumed payload (sender,
# tracking number, free-text notes, internal ids, ...) is deliberately
# dropped before the shadow layer sees it.
FEATURE_KEYS: Tuple[str, ...] = (
    'category', 'hazard_class', 'flammable', 'toxic', 'corrosive',
    'battery_packed', 'temperature_sensitive', 'value_band',
)


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value).strip().lower()
    return text in ('1', 'true', 'yes', 'y', 'on', '是', '真')


@dataclasses.dataclass(frozen=True)
class MaterialFeatures:
    """Minimal, non-sensitive grading signals derived from a consumed input."""

    category: str = 'other'
    hazard_class: int = 0  # 0 = none .. 3 = severe
    flammable: bool = False
    toxic: bool = False
    corrosive: bool = False
    battery_packed: bool = False
    temperature_sensitive: bool = False
    value_band: str = 'low'

    def __post_init__(self) -> None:
        if self.category not in CATEGORY_CODES:
            object.__setattr__(self, 'category', 'other')
        try:
            hazard = int(self.hazard_class)
        except (TypeError, ValueError):
            hazard = 0
        object.__setattr__(self, 'hazard_class', max(0, min(3, hazard)))
        if self.value_band not in VALUE_BANDS:
            object.__setattr__(self, 'value_band', 'low')
        for flag in ('flammable', 'toxic', 'corrosive',
                     'battery_packed', 'temperature_sensitive'):
            object.__setattr__(self, flag, _as_bool(getattr(self, flag)))

    def as_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)

    def fingerprint(self) -> str:
        """Stable SHA-256 fingerprint of the redacted feature view."""
        blob = json.dumps(self.as_dict(), sort_keys=True,
                          separators=(',', ':'), ensure_ascii=False)
        return hashlib.sha256(blob.encode('utf-8')).hexdigest()


def features_from_payload(payload: Any) -> MaterialFeatures:
    """Project a raw consumed payload onto allow-listed grading features.

    Unknown fields are ignored and never reach the review recorder.  The
    function is tolerant of malformed input because the shadow path must
    never raise into the task.
    """
    if not isinstance(payload, dict):
        return MaterialFeatures()
    kwargs: Dict[str, Any] = {}
    for key in FEATURE_KEYS:
        if key in payload:
            kwargs[key] = payload[key]
    return MaterialFeatures(**kwargs)


# --- Policies and verdicts ------------------------------------------------

@dataclasses.dataclass(frozen=True)
class Verdict:
    code: str
    policy_version: str
    reasons: Tuple[str, ...] = ()

    @property
    def label_zh(self) -> str:
        return verdict_label(self.code)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'code': self.code,
            'label_zh': self.label_zh,
            'reasons': list(self.reasons),
            'policy_version': self.policy_version,
        }


class GradingPolicy:
    """Ordered rule table; the first matching rule determines the verdict."""

    def __init__(self, version: str, display_name_zh: str,
                 rules: Sequence[Tuple[str, str, Any]]):
        self.version = version
        self.display_name_zh = display_name_zh
        self.rules = list(rules)

    def classify(self, features: MaterialFeatures) -> Verdict:
        for code, reason, predicate in self.rules:
            try:
                matched = predicate(features)
            except Exception:
                logger.exception('Grading rule %s raised; skipping', reason)
                matched = False
            if matched:
                return Verdict(code, self.version, (reason,))
        return Verdict(VERDICT_PASS, self.version, ('default_pass',))


#: Policy currently adopted by the production material pipeline.
ADOPTED_POLICY_V1 = GradingPolicy(
    version='material-grading-v1',
    display_name_zh='现行材料分级规则 v1（实际已采用）',
    rules=[
        (VERDICT_BLOCK, 'v1.block.hazard_class_3',
         lambda f: f.hazard_class >= 3),
        (VERDICT_BLOCK, 'v1.block.toxic_or_corrosive_hazard_2',
         lambda f: (f.toxic or f.corrosive) and f.hazard_class >= 2),
        (VERDICT_RESTRICT, 'v1.restrict.hazard_class_2',
         lambda f: f.hazard_class == 2),
        (VERDICT_RESTRICT, 'v1.restrict.flammable_with_hazard_1',
         lambda f: f.flammable and f.hazard_class >= 1),
        (VERDICT_RESTRICT, 'v1.restrict.toxic_or_corrosive',
         lambda f: f.toxic or f.corrosive),
        (VERDICT_MANUAL_REVIEW, 'v1.review.battery_packed',
         lambda f: f.battery_packed),
        (VERDICT_MANUAL_REVIEW, 'v1.review.temperature_sensitive',
         lambda f: f.temperature_sensitive),
        (VERDICT_MANUAL_REVIEW, 'v1.review.high_value_band',
         lambda f: f.value_band == 'high'),
        (VERDICT_MANUAL_REVIEW, 'v1.review.hazard_class_1',
         lambda f: f.hazard_class == 1),
    ],
)

#: Candidate policy scheduled for next week; evaluated only in shadow mode.
CANDIDATE_POLICY_V2 = GradingPolicy(
    version='material-grading-v2-candidate',
    display_name_zh='候选材料分级规则 v2（下周拟切换·仅影子审阅）',
    rules=[
        (VERDICT_BLOCK, 'v2.block.hazard_class_3',
         lambda f: f.hazard_class >= 3),
        (VERDICT_BLOCK, 'v2.block.toxic_or_corrosive_hazard_2',
         lambda f: (f.toxic or f.corrosive) and f.hazard_class >= 2),
        (VERDICT_BLOCK, 'v2.block.flammable_hazard_2',
         lambda f: f.flammable and f.hazard_class >= 2),
        (VERDICT_BLOCK, 'v2.block.battery_high_value',
         lambda f: f.battery_packed and f.value_band == 'high'),
        (VERDICT_RESTRICT, 'v2.restrict.hazard_class_2',
         lambda f: f.hazard_class == 2),
        (VERDICT_RESTRICT, 'v2.restrict.any_flammable',
         lambda f: f.flammable),
        (VERDICT_RESTRICT, 'v2.restrict.toxic_or_corrosive',
         lambda f: f.toxic or f.corrosive),
        (VERDICT_RESTRICT, 'v2.restrict.battery_medium_value',
         lambda f: f.battery_packed and f.value_band == 'medium'),
        (VERDICT_RESTRICT, 'v2.restrict.temperature_medium_high',
         lambda f: f.temperature_sensitive and f.value_band in ('medium', 'high')),
        (VERDICT_MANUAL_REVIEW, 'v2.review.battery_any',
         lambda f: f.battery_packed),
        (VERDICT_MANUAL_REVIEW, 'v2.review.high_value_band',
         lambda f: f.value_band == 'high'),
        (VERDICT_MANUAL_REVIEW, 'v2.review.hazard_class_1',
         lambda f: f.hazard_class == 1),
    ],
)


def shift_between(adopted_code: Optional[str],
                  candidate_code: Optional[str]) -> Optional[str]:
    if not adopted_code or not candidate_code:
        return None
    delta = VERDICT_SEVERITY[candidate_code] - VERDICT_SEVERITY[adopted_code]
    if delta == 0:
        return SHIFT_SAME
    return SHIFT_STRICTER if delta > 0 else SHIFT_LOOSER


# --- Review records --------------------------------------------------------

@dataclasses.dataclass
class ReviewRecord:
    record_id: str
    sequence: int
    created_at: str
    task_id: str
    task_name: str
    attempt: int
    retry_index: int
    return_status: str
    adopted_policy_version: str
    adopted_verdict: Dict[str, Any]
    candidate_policy_version: str
    candidate_verdict: Optional[Dict[str, Any]]
    agreement: Optional[bool]
    shift: Optional[str]
    severity_delta: Optional[int]
    input_fingerprint: str
    redacted_features: Optional[Dict[str, Any]] = None
    error_type: Optional[str] = None
    candidate_error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'ReviewRecord':
        fields = {f.name for f in dataclasses.fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in fields})


class ShadowReviewRecorder:
    """In-memory + JSONL sink for shadow review records.

    The sink is append-only.  Writing failures are contained: records stay
    available in memory and the task is never affected.
    """

    def __init__(self,
                 adopted_policy: GradingPolicy = ADOPTED_POLICY_V1,
                 candidate_policy: GradingPolicy = CANDIDATE_POLICY_V2,
                 sink_path: Optional[os.PathLike] = None,
                 store_features: bool = True):
        self.adopted_policy = adopted_policy
        self.candidate_policy = candidate_policy
        self.sink_path = Path(sink_path) if sink_path else None
        self.store_features = store_features
        self._records: List[ReviewRecord] = []
        self._lock = threading.RLock()
        self._sequence = 0
        if self.sink_path is not None:
            self.sink_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def records(self) -> List[ReviewRecord]:
        with self._lock:
            return list(self._records)

    def _next_sequence(self) -> int:
        with self._lock:
            self._sequence += 1
            return self._sequence

    def evaluate(self,
                 *,
                 task_id: str,
                 task_name: str,
                 attempt: int,
                 features: MaterialFeatures,
                 adopted: Any,
                 return_status: str = STATUS_RUNNING,
                 error_type: Optional[str] = None) -> ReviewRecord:
        adopted_verdict = self._coerce_verdict(adopted, self.adopted_policy,
                                               features)
        candidate_dict: Optional[Dict[str, Any]] = None
        candidate_code: Optional[str] = None
        candidate_error: Optional[str] = None
        try:
            candidate_verdict = self.candidate_policy.classify(features)
            candidate_dict = candidate_verdict.to_dict()
            candidate_code = candidate_verdict.code
        except Exception as exc:  # defensive guard for the shadow path
            candidate_error = type(exc).__name__
            logger.exception('Candidate shadow policy evaluation failed')

        agreement = (adopted_verdict.code == candidate_code
                     if candidate_code is not None else None)
        shift = shift_between(adopted_verdict.code, candidate_code)
        severity_delta = (
            VERDICT_SEVERITY[candidate_code]
            - VERDICT_SEVERITY[adopted_verdict.code]
            if candidate_code is not None else None)

        sequence = self._next_sequence()
        record = ReviewRecord(
            record_id='sr_%s' % hashlib.sha1(
                ('%s-%s-%s-%s' % (task_id, attempt, sequence,
                                  utc_now_iso())).encode('utf-8')).hexdigest()[:16],
            sequence=sequence,
            created_at=utc_now_iso(),
            task_id=task_id,
            task_name=task_name,
            attempt=max(1, int(attempt or 1)),
            retry_index=max(0, int(attempt or 1) - 1),
            return_status=return_status,
            adopted_policy_version=adopted_verdict.policy_version,
            adopted_verdict=adopted_verdict.to_dict(),
            candidate_policy_version=self.candidate_policy.version,
            candidate_verdict=candidate_dict,
            agreement=agreement,
            shift=shift,
            severity_delta=severity_delta,
            input_fingerprint=features.fingerprint(),
            redacted_features=(features.as_dict() if self.store_features
                               else None),
            error_type=error_type,
            candidate_error=candidate_error,
        )
        self._append(record)
        return record

    @staticmethod
    def _coerce_verdict(adopted: Any, policy: GradingPolicy,
                         features: MaterialFeatures) -> Verdict:
        if isinstance(adopted, Verdict):
            return adopted
        if isinstance(adopted, str):
            return Verdict(adopted, policy.version, ('external_adopted_code',))
        if isinstance(adopted, dict) and 'code' in adopted:
            return Verdict(adopted['code'],
                           adopted.get('policy_version', policy.version),
                           tuple(adopted.get('reasons', ())))
        return policy.classify(features)

    def _append(self, record: ReviewRecord) -> None:
        with self._lock:
            self._records.append(record)
        if self.sink_path is None:
            return
        try:
            with self.sink_path.open('a', encoding='utf-8') as handle:
                handle.write(json.dumps(record.to_dict(),
                                         ensure_ascii=False,
                                         sort_keys=True) + '\n')
                handle.flush()
        except Exception:
            logger.warning('Failed to append shadow review record to %s; '
                           'keeping record in memory only', self.sink_path,
                           exc_info=True)

    def finalize(self, task_id: str, attempt: int,
                 **changes: Any) -> List[ReviewRecord]:
        updated: List[ReviewRecord] = []
        with self._lock:
            for record in self._records:
                if record.task_id != task_id:
                    continue
                if attempt is not None and record.attempt != attempt:
                    continue
                for key, value in changes.items():
                    if hasattr(record, key):
                        setattr(record, key, value)
                updated.append(record)
        # Rewrite the JSONL sink so status transitions are persisted.
        if self.sink_path is not None and updated:
            self._rewrite_sink()
        return updated

    def _rewrite_sink(self) -> None:
        try:
            with self.sink_path.open('w', encoding='utf-8') as handle:
                for record in self._records:
                    handle.write(json.dumps(record.to_dict(),
                                             ensure_ascii=False,
                                             sort_keys=True) + '\n')
        except Exception:
            logger.warning('Failed to rewrite shadow review sink %s',
                           self.sink_path, exc_info=True)

    def records_for_task(self, task_id: str) -> List[ReviewRecord]:
        with self._lock:
            return [r for r in self._records if r.task_id == task_id]

    def disagreements(self) -> List[ReviewRecord]:
        with self._lock:
            return [r for r in self._records if r.agreement is False]

    def build_report(self) -> Dict[str, Any]:
        with self._lock:
            records = list(self._records)
        return build_report(
            records,
            adopted_policy=self.adopted_policy,
            candidate_policy=self.candidate_policy,
        )


def load_jsonl(path: os.PathLike | str) -> List[ReviewRecord]:
    records: List[ReviewRecord] = []
    with Path(path).open('r', encoding='utf-8') as handle:
        for line in handle:
            line = line.strip()
            if line:
                records.append(ReviewRecord.from_dict(json.loads(line)))
    return records


# --- Attribution and reporting --------------------------------------------

def attribute_retry_transitions(
        records: Sequence[ReviewRecord]) -> List[Dict[str, Any]]:
    """Compare consecutive attempts of one task and attribute the change."""
    ordered = sorted(records, key=lambda r: r.attempt)
    transitions: List[Dict[str, Any]] = []
    for previous, current in zip(ordered, ordered[1:]):
        adopted_from = previous.adopted_verdict.get('code')
        adopted_to = current.adopted_verdict.get('code')
        input_changed = previous.input_fingerprint != current.input_fingerprint
        policy_changed = (
            previous.adopted_policy_version != current.adopted_policy_version)
        classification_changed = adopted_from != adopted_to

        if not classification_changed:
            cause = CAUSE_UNCHANGED
        elif input_changed and policy_changed:
            cause = CAUSE_BOTH
        elif input_changed:
            cause = CAUSE_INPUT_CHANGE
        elif policy_changed:
            cause = CAUSE_POLICY_CHANGE
        else:
            # Deterministic policies cannot change verdict on identical
            # features + version; reaching here means a rule/version bug.
            cause = CAUSE_NON_DETERMINISTIC

        candidate_to = current.candidate_verdict or {}
        candidate_code = candidate_to.get('code')
        transitions.append({
            'task_id': current.task_id,
            'task_name': current.task_name,
            'from_attempt': previous.attempt,
            'to_attempt': current.attempt,
            'from_return_status': previous.return_status,
            'to_return_status': current.return_status,
            'adopted_policy_from': previous.adopted_policy_version,
            'adopted_policy_to': current.adopted_policy_version,
            'adopted_from': adopted_from,
            'adopted_to': adopted_to,
            'adopted_from_label_zh': verdict_label(adopted_from),
            'adopted_to_label_zh': verdict_label(adopted_to),
            'candidate_policy_version': current.candidate_policy_version,
            'fingerprint_from': previous.input_fingerprint,
            'fingerprint_to': current.input_fingerprint,
            'input_changed': input_changed,
            'adopted_policy_changed': policy_changed,
            'classification_changed': classification_changed,
            'cause': cause,
            'cause_label_zh': CAUSE_LABELS_ZH[cause],
            'candidate_at_to': candidate_code,
            'candidate_at_to_label_zh': verdict_label(candidate_code),
            'candidate_divergence_at_to': (
                candidate_code is not None and candidate_code != adopted_to),
            'shift_at_to': current.shift,
        })
    return transitions


def _short_fp(fingerprint: Optional[str]) -> str:
    if not fingerprint:
        return '-'
    return fingerprint[:12] + '...'


def build_report(records: Sequence[ReviewRecord],
                 adopted_policy: Optional[GradingPolicy] = None,
                 candidate_policy: Optional[GradingPolicy] = None,
                 generated_at: Optional[str] = None) -> Dict[str, Any]:
    records = list(records)
    task_ids: List[str] = []
    for record in records:
        if record.task_id not in task_ids:
            task_ids.append(record.task_id)

    agreements = sum(1 for r in records if r.agreement is True)
    disagreements = sum(1 for r in records if r.agreement is False)
    missing_candidate = sum(1 for r in records if r.agreement is None)
    stricter = sum(1 for r in records if r.shift == SHIFT_STRICTER)
    looser = sum(1 for r in records if r.shift == SHIFT_LOOSER)

    status_counts: Dict[str, int] = {}
    matrix: Dict[str, Dict[str, int]] = {}
    for record in records:
        status_counts[record.return_status] = +            status_counts.get(record.return_status, 0) + 1
        adopted_code = record.adopted_verdict.get('code', 'unknown')
        candidate_code = (record.candidate_verdict or {}).get('code', 'missing')
        matrix.setdefault(adopted_code, {})
        matrix[adopted_code][candidate_code] = +            matrix[adopted_code].get(candidate_code, 0) + 1

    task_reviews: List[Dict[str, Any]] = []
    retry_changes: List[Dict[str, Any]] = []
    for task_id in task_ids:
        task_records = [r for r in records if r.task_id == task_id]
        transitions = attribute_retry_transitions(task_records)
        retry_changes.extend(transitions)
        latest = task_records[-1]
        task_reviews.append({
            'task_id': task_id,
            'task_name': latest.task_name,
            'execution_count': len(task_records),
            'attempts': [r.to_dict() for r in sorted(
                task_records, key=lambda r: r.attempt)],
            'retry_transitions': transitions,
            'latest_return_status': latest.return_status,
            'latest_adopted': latest.adopted_verdict,
            'latest_candidate': latest.candidate_verdict,
            'latest_agreement': latest.agreement,
        })

    disagreement_records = [
        r.to_dict() for r in records if r.agreement is False]

    return {
        'mode': 'explicit_shadow_review',
        'generated_at': generated_at or utc_now_iso(),
        'safety': {
            'candidate_influences_task': False,
            'candidate_influences_business_result': False,
            'raw_parameters_recorded': False,
            'recorded_input': 'allow-listed redacted features + sha256 fingerprint',
        },
        'adopted_policy': {
            'version': (adopted_policy.version if adopted_policy
                        else (records[0].adopted_policy_version if records else None)),
            'display_name_zh': adopted_policy.display_name_zh if adopted_policy else None,
        },
        'candidate_policy': {
            'version': (candidate_policy.version if candidate_policy
                        else (records[0].candidate_policy_version if records else None)),
            'display_name_zh': candidate_policy.display_name_zh if candidate_policy else None,
        },
        'totals': {
            'records': len(records),
            'tasks': len(task_ids),
            'agreements': agreements,
            'disagreements': disagreements,
            'candidate_missing': missing_candidate,
            'candidate_stricter': stricter,
            'candidate_looser': looser,
        },
        'return_status_counts': status_counts,
        'verdict_matrix': matrix,
        'disagreements': disagreement_records,
        'task_reviews': task_reviews,
        'retry_changes': retry_changes,
    }


def render_transition_explanation(transition: Dict[str, Any]) -> str:
    """Human-readable Chinese attribution for one retry transition."""
    cause = transition['cause']
    parts: List[str] = []
    parts.append(
        '任务 ' + code(transition['task_name']) + '（'
        + code(transition['task_id'][:8])
        + '）第 ' + str(transition['to_attempt'])
        + ' 次执行（重试索引 ' + str(transition['to_attempt'] - 1)
        + '）分类由「' + transition['adopted_from_label_zh']
        + '」变为「' + transition['adopted_to_label_zh'] + '」；'
        + '两次消费输入指纹为 ' + code(_short_fp(transition['fingerprint_from']))
        + ' → ' + code(_short_fp(transition['fingerprint_to']))
        + '；各次返回状态为 ' + status_label(transition['from_return_status'])
        + ' → ' + status_label(transition['to_return_status']) + '。')

    if cause == CAUSE_INPUT_CHANGE:
        parts.append(
            '两次输入指纹不同而现行策略版本相同，且裁决随脱敏特征变化，'
            '因此本次重试后分类变化的差异属于 **输入变化（input_change）**：'
            '重试时实际消费的输入与首次执行不是同一份内容。')
    elif cause == CAUSE_POLICY_CHANGE:
        parts.append(
            '两次输入指纹相同但现行策略版本不同，因此分类变化属于 '
            '**策略变化（policy_change）**。')
    elif cause == CAUSE_BOTH:
        parts.append(
            '输入指纹与现行策略版本在两次执行间都发生了变化，归因属于 '
            '**输入与策略同时变化（input_and_policy_change）**，'
            '需分别评估输入更正与规则切换的贡献。')
    elif cause == CAUSE_UNCHANGED:
        parts.append('两次裁决相同，分类未发生变化。')
    else:
        parts.append(
            '输入指纹与策略版本均相同但裁决不同，属于规则不确定性异常，'
            '需要排查分级规则实现。')

    if transition.get('candidate_divergence_at_to'):
        parts.append(
            '影子候选策略 ' + code(transition.get('candidate_policy_version',
                                                  'candidate'))
            + ' 在第 ' + str(transition['to_attempt'])
            + ' 次（当前）输入上裁决为「'
            + transition['candidate_at_to_label_zh'] + '」，与现行裁决「'
            + transition['adopted_to_label_zh']
            + '」不一致——这是同一输入下的 **策略变化预览**，'
            '仅写入审阅台账，未参与任务执行或业务结果。')
    return '\n'.join(parts)


def render_markdown(report: Dict[str, Any]) -> str:
    totals = report['totals']
    adopted = report['adopted_policy']
    candidate = report['candidate_policy']
    lines: List[str] = []
    lines.append('# 材料分级规则切换 · 影子审阅报告')
    lines.append('')
    lines.append('- 生成时间（UTC）：' + code(report['generated_at']))
    lines.append('- 审阅模式：**显式影子审阅（explicit shadow review）**，候选裁决仅作审阅')
    lines.append('- 现行已采用策略：' + code(adopted.get('version'))
                 + '（' + str(adopted.get('display_name_zh') or '') + '）')
    lines.append('- 候选策略：' + code(candidate.get('version'))
                 + '（' + str(candidate.get('display_name_zh') or '') + '）')
    lines.append('- 安全边界：候选不影响任务与业务结果；不记录原始参数，仅记录白名单脱敏特征与 SHA-256 指纹')
    lines.append('')

    lines.append('## 1. 总体分歧')
    lines.append('')
    lines.append('| 指标 | 数量 |')
    lines.append('| --- | ---: |')
    lines.append('| 审阅记录（执行次数） | %d |' % totals['records'])
    lines.append('| 关联 Huey 任务 | %d |' % totals['tasks'])
    lines.append('| 裁决一致 | %d |' % totals['agreements'])
    lines.append('| 处置分歧 | **%d** |' % totals['disagreements'])
    lines.append('| 其中候选更严 | %d |' % totals['candidate_stricter'])
    lines.append('| 其中候选更松 | %d |' % totals['candidate_looser'])
    if totals.get('candidate_missing'):
        lines.append('| 候选裁决缺失 | %d |' % totals['candidate_missing'])
    lines.append('')
    status_counts = report.get('return_status_counts', {})
    if status_counts:
        status_text = '，'.join(
            code(status) + ' %d（%s）' % (count, status_label(status))
            for status, count in sorted(status_counts.items()))
        lines.append('返回状态分布：' + status_text)
        lines.append('')

    lines.append('## 2. 裁决迁移矩阵（现行 → 候选）')
    lines.append('')
    matrix = report.get('verdict_matrix', {})
    candidate_codes = sorted({c for row in matrix.values() for c in row})
    header_cells = ['现行 \\ 候选'] + [
        '%s（%s）' % (candidate_code, verdict_label(candidate_code))
        for candidate_code in candidate_codes]
    lines.append('| ' + ' | '.join(header_cells) + ' |')
    lines.append('| ' + ' | '.join(['---'] * (len(candidate_codes) + 1)) + ' |')
    for adopted_code in sorted(matrix):
        row = matrix[adopted_code]
        cells = [str(row.get(candidate_code, 0))
                 for candidate_code in candidate_codes]
        lines.append('| %s（%s） | %s |' % (
            adopted_code, verdict_label(adopted_code), ' | '.join(cells)))
    lines.append('')

    lines.append('## 3. 处置分歧明细')
    lines.append('')
    if not report['disagreements']:
        lines.append('本次消费输入上未发现分歧。')
    else:
        lines.append('| 任务 | task_id | 尝试 | 返回状态 | 现行裁决 | 候选裁决 | 方向 | 输入指纹 |')
        lines.append('| --- | --- | ---: | --- | --- | --- | --- | --- |')
        for record in report['disagreements']:
            cand = record.get('candidate_verdict') or {}
            shift_text = {
                SHIFT_STRICTER: '候选更严',
                SHIFT_LOOSER: '候选更松',
            }.get(record.get('shift'), record.get('shift') or '-')
            cells = [
                code(record['task_name']),
                code(record['task_id'][:12]),
                str(record['attempt']),
                status_label(record['return_status']),
                '%s（%s）' % (record['adopted_verdict'].get('code'),
                             record['adopted_verdict'].get('label_zh')),
                '%s（%s）' % (cand.get('code'), cand.get('label_zh')),
                shift_text,
                code(_short_fp(record['input_fingerprint'])),
            ]
            lines.append('| ' + ' | '.join(cells) + ' |')
    lines.append('')

    lines.append('## 4. 重试任务分类变化归因')
    lines.append('')
    changes = report.get('retry_changes', [])
    if not changes:
        lines.append('没有发生跨尝试的重试分类变化。')
    for transition in changes:
        lines.append(render_transition_explanation(transition))
        lines.append('')

    lines.append('## 5. 任务-重试-返回状态关联台账')
    lines.append('')
    lines.append('| 任务 | task_id | 执行次数 | 末次返回状态 | 末次现行裁决 | 末次候选裁决 | 一致 |')
    lines.append('| --- | --- | ---: | --- | --- | --- | --- |')
    for task_review in report['task_reviews']:
        latest_adopted = task_review.get('latest_adopted') or {}
        latest_candidate = task_review.get('latest_candidate') or {}
        agreement = task_review.get('latest_agreement')
        agreement_text = ('一致' if agreement is True
                          else ('分歧' if agreement is False else '缺失'))
        cells = [
            code(task_review['task_name']),
            code(task_review['task_id'][:12]),
            str(task_review['execution_count']),
            status_label(task_review['latest_return_status']),
            '%s（%s）' % (latest_adopted.get('code'),
                         latest_adopted.get('label_zh')),
            '%s（%s）' % (latest_candidate.get('code'),
                         latest_candidate.get('label_zh')),
            agreement_text,
        ]
        lines.append('| ' + ' | '.join(cells) + ' |')
    lines.append('')

    lines.append('## 6. 安全与使用说明')
    lines.append('')
    lines.append('- 本报告由显式开启的影子审阅模式生成；关闭开关时不连接任何 Huey 信号、不写记录。')
    lines.append('- 候选策略仅在影子层计算，其裁决不会回写任务结果、不会触发重试或改变返回状态。')
    lines.append('- 记录中的 ' + code('redacted_features')
                 + ' 是分级规则的白名单输入；任务原始参数（如寄件人、运单号、备注、内部单号）不进入台账。')
    lines.append('- ' + code('input_fingerprint')
                 + ' 为脱敏特征视图的 SHA-256，用于判断两次消费的输入是否同一内容。')
    lines.append('- 完整逐次记录见 JSONL 台账；本 Markdown 由报告数据渲染，可直接交安全组评审。')
    lines.append('')
    return '\n'.join(lines)


def write_report_files(report: Dict[str, Any], out_dir: os.PathLike | str,
                       basename: str = 'shadow_review_report') -> Dict[str, Path]:
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    json_path = out_path / ('%s.json' % basename)
    md_path = out_path / ('%s.md' % basename)
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2),
                         encoding='utf-8')
    md_path.write_text(render_markdown(report), encoding='utf-8')
    return {'json': json_path, 'markdown': md_path}


# --- Explicit mode facade --------------------------------------------------

class ShadowReview:
    """Explicit shadow review mode bound to a Huey instance.

    Typical usage inside a Huey task created with context=True::

        shadow = ShadowReview(ADOPTED_POLICY_V1, CANDIDATE_POLICY_V2,
                              sink_path='shadow_review.jsonl', enabled=True)
        shadow.attach(huey)

        @huey.task(retries=2, context=True)
        def grade_material(material_id, task=None):
            raw = intake.fetch(material_id)
            features = features_from_payload(raw)
            adopted = ADOPTED_POLICY_V1.classify(features)
            shadow.review(features=features, adopted=adopted, task=task)
            return adopted.code  # business result uses adopted policy only
    """

    def __init__(self,
                 adopted_policy: GradingPolicy = ADOPTED_POLICY_V1,
                 candidate_policy: GradingPolicy = CANDIDATE_POLICY_V2,
                 sink_path: Optional[os.PathLike] = None,
                 enabled: bool = True,
                 store_features: bool = True,
                 recorder: Optional[ShadowReviewRecorder] = None):
        self.enabled = bool(enabled)
        self.adopted_policy = adopted_policy
        self.candidate_policy = candidate_policy
        self.recorder = recorder or ShadowReviewRecorder(
            adopted_policy=adopted_policy,
            candidate_policy=candidate_policy,
            sink_path=sink_path,
            store_features=store_features,
        )
        self._attempts: Dict[str, int] = {}
        self._lock = threading.Lock()
        self._attached = False

    @classmethod
    def from_env(cls,
                 adopted_policy: GradingPolicy = ADOPTED_POLICY_V1,
                 candidate_policy: GradingPolicy = CANDIDATE_POLICY_V2,
                 sink_path: Optional[os.PathLike] = None,
                 **kwargs: Any) -> 'ShadowReview':
        flag = (os.environ.get('HUEY_SHADOW_REVIEW')
                or os.environ.get('MATERIAL_GRADING_SHADOW') or '')
        enabled = flag.strip().lower() in ('1', 'true', 'yes', 'on', 'enabled')
        resolved_sink = sink_path or os.environ.get('HUEY_SHADOW_REVIEW_SINK')
        return cls(adopted_policy=adopted_policy,
                   candidate_policy=candidate_policy,
                   sink_path=resolved_sink,
                   enabled=enabled,
                   **kwargs)

    def attach(self, huey: Any) -> 'ShadowReview':
        """Connect Huey signal receivers that link records to task/status."""
        if not self.enabled:
            logger.info('Shadow review mode is disabled; no Huey signals attached.')
            return self
        huey.signal(huey_signals.SIGNAL_EXECUTING)(self._on_executing)
        huey.signal(huey_signals.SIGNAL_COMPLETE)(self._on_complete)
        huey.signal(huey_signals.SIGNAL_ERROR)(self._on_error)
        huey.signal(huey_signals.SIGNAL_RETRYING)(self._on_retrying)
        huey.signal(huey_signals.SIGNAL_REVOKED)(self._on_revoked)
        huey.signal(huey_signals.SIGNAL_EXPIRED)(self._on_expired)
        huey.signal(huey_signals.SIGNAL_CANCELED)(self._on_canceled)
        self._attached = True
        return self

    @property
    def attached(self) -> bool:
        return self._attached

    def attempt_for(self, task_id: str) -> int:
        with self._lock:
            return self._attempts.get(task_id, 0)

    def review(self,
               *,
               features: MaterialFeatures,
               adopted: Any,
               task: Any = None,
               task_id: Optional[str] = None,
               task_name: Optional[str] = None,
               attempt: Optional[int] = None,
               return_status: str = STATUS_RUNNING) -> Optional[ReviewRecord]:
        """Evaluate the candidate and persist one linked review record.

        Never raises: the shadow observation must not perturb the task.
        """
        if not self.enabled:
            return None
        try:
            if task is not None:
                task_id = getattr(task, 'id', task_id)
                task_name = getattr(task, 'name', task_name)
            if not task_id:
                raise ValueError('ShadowReview.review requires a Huey task '
                                 'instance or an explicit task_id')
            if attempt is None:
                attempt = self.attempt_for(task_id) or 1
            return self.recorder.evaluate(
                task_id=task_id,
                task_name=task_name or 'unknown_task',
                attempt=attempt,
                features=features,
                adopted=adopted,
                return_status=return_status,
            )
        except Exception:
            logger.exception('Shadow review observation failed; '
                             'task execution and business result are unaffected')
            return None

    def _on_executing(self, signal: str, task: Any) -> None:
        with self._lock:
            self._attempts[task.id] = self._attempts.get(task.id, 0) + 1

    def _finalize_current(self, task: Any, status: str,
                          **changes: Any) -> None:
        attempt = self.attempt_for(task.id)
        self.recorder.finalize(task.id, attempt,
                               return_status=status, **changes)

    def _on_complete(self, signal: str, task: Any) -> None:
        self._finalize_current(task, STATUS_SUCCEEDED)

    def _on_error(self, signal: str, task: Any,
                  exc: Optional[BaseException] = None) -> None:
        error_type = type(exc).__name__ if exc is not None else None
        self._finalize_current(task, STATUS_FAILED, error_type=error_type)

    def _on_retrying(self, signal: str, task: Any) -> None:
        # ERROR already recorded the exception type; this marks the attempt
        # as a failure that led to a Huey retry.
        self._finalize_current(task, STATUS_ERROR_THEN_RETRY)

    def _on_revoked(self, signal: str, task: Any) -> None:
        self._finalize_current(task, STATUS_REVOKED)

    def _on_expired(self, signal: str, task: Any) -> None:
        self._finalize_current(task, STATUS_EXPIRED)

    def _on_canceled(self, signal: str, task: Any) -> None:
        self._finalize_current(task, STATUS_CANCELED)

    @property
    def records(self) -> List[ReviewRecord]:
        return self.recorder.records

    def build_report(self) -> Dict[str, Any]:
        return self.recorder.build_report()

    def write_report(self, out_dir: os.PathLike | str,
                     basename: str = 'shadow_review_report') -> Dict[str, Path]:
        return write_report_files(self.build_report(), out_dir, basename)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description='Render a shadow-review JSONL ledger into JSON + Markdown.')
    parser.add_argument('--records', required=True,
                        help='Path to the shadow_review_records.jsonl ledger')
    parser.add_argument('--out-dir', default='.',
                        help='Directory for report files (default: current dir)')
    parser.add_argument('--basename', default='shadow_review_report',
                        help='Report file basename')
    args = parser.parse_args(argv)

    records = load_jsonl(args.records)
    report = build_report(records)
    paths = write_report_files(report, args.out_dir, args.basename)
    print('Loaded %d shadow records from %s' % (len(records), args.records))
    print('Wrote %s' % paths['json'])
    print('Wrote %s' % paths['markdown'])
    for transition in report['retry_changes']:
        print()
        print(render_transition_explanation(transition))
    return 0


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(main())
