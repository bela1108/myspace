#!/usr/bin/env python3
"""End-to-end demo for the explicit Huey shadow review mode.

Scenario (Chinese product requirement)
--------------------------------------
The Huey queue is about to switch from the adopted material-grading policy
(material-grading-v1) to a candidate policy (material-grading-v2-candidate).
The security team wants a preview of disposition disagreements on the inputs
the queue actually consumes, without the candidate touching tasks or business
results and without the review ledger carrying raw task parameters.

This script runs a real in-process Huey queue (MemoryHuey in immediate mode,
so the real task execution, signal and retry code paths are exercised):

1. A headline task grade_demo_material retries once.  Its first attempt
   consumes a not-yet-corrected upstream record (chemical, hazard 3 -> block).
   On the Huey RETRYING signal the upstream intake store is corrected, so the
   retry consumes a different input (electronic with packed battery, hazard 1
   + high value -> manual review under the adopted v1 policy).  The review
   ledger attributes the classification change to input_change, while the
   shadow candidate v2 ruling on the corrected input (block) is recorded as a
   separate policy_change preview.
2. Seven additional materials are graded as ordinary one-shot tasks to show
   the disagreement mix (candidate stricter and looser).
3. One task grades successfully and then fails in a downstream archive step;
   its shadow record is linked to the failed return status.

Artifacts are written next to this script under output/:
  shadow_review_records.jsonl  (one linked record per task attempt, rewritten
                               as statuses finalise)
  shadow_review_report.json    (structured report)
  shadow_review_report.md      (Chinese review memo for the security team)

Run:  .venv/bin/python examples/shadow_review/demo.py
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any
from typing import Dict
from typing import List

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from huey import MemoryHuey  # noqa: E402
from huey import signals as huey_signals  # noqa: E402
from huey.contrib.shadow_review import (  # noqa: E402
    ADOPTED_POLICY_V1,
    CANDIDATE_POLICY_V2,
    CAUSE_INPUT_CHANGE,
    SHIFT_LOOSER,
    SHIFT_STRICTER,
    STATUS_ERROR_THEN_RETRY,
    STATUS_SUCCEEDED,
    ShadowReview,
    features_from_payload,
    render_transition_explanation,
)

OUT_DIR = HERE / 'output'
LEDGER_NAME = 'shadow_review_records.jsonl'
REPORT_BASENAME = 'shadow_review_report'
HEADLINE_ID = 'MAT-DEMO-001'
ARCHIVE_FAIL_ID = 'MAT-DEMO-008'

# The script intentionally triggers a few expected task failures; silence
# Huey's traceback logging so the demo narration stays readable.  The review
# layer still records error types via the ERROR signal.
_huey_logger = logging.getLogger('huey')
_huey_logger.addHandler(logging.NullHandler())
_huey_logger.propagate = False


class IntakeStore:
    """Simulated upstream material intake that tasks consume by material id.

    The queue message only carries the material reference; the task reads the
    current snapshot at execution time, which is why a correction applied at
    the retry boundary changes the actually consumed input.
    """

    def __init__(self) -> None:
        self._records: Dict[str, Dict[str, Any]] = {}
        self.corrections: List[Dict[str, Any]] = []

    def seed(self, material_id: str, raw: Dict[str, Any]) -> None:
        self._records[material_id] = dict(raw)

    def fetch(self, material_id: str) -> Dict[str, Any]:
        if material_id not in self._records:
            raise KeyError(material_id)
        return dict(self._records[material_id])

    def correct(self, material_id: str, raw: Dict[str, Any]) -> None:
        self._records[material_id] = dict(raw)
        self.corrections.append({'material_id': material_id,
                                 'revision': raw.get('revision')})


def headline_first_payload() -> Dict[str, Any]:
    return {
        'material_id': HEADLINE_ID,
        'revision': 1,
        'record_state': 'pending_correction',
        # Sensitive / irrelevant raw parameters that must never reach the
        # shadow ledger.
        'sender_name': '宁波港 Secret 化工有限公司',
        'tracking_no': 'SF-DEMO-8848-0001',
        'intake_note': '原始申报为化学品，应急标签疑似错贴',
        # Allow-listed grading signals.
        'category': 'chemical',
        'hazard_class': 3,
        'flammable': True,
        'toxic': True,
        'corrosive': True,
        'battery_packed': False,
        'temperature_sensitive': False,
        'value_band': 'high',
    }


def headline_corrected_payload() -> Dict[str, Any]:
    return {
        'material_id': HEADLINE_ID,
        'revision': 2,
        'record_state': 'corrected',
        'sender_name': '宁波港 Secret 化工有限公司',
        'tracking_no': 'SF-DEMO-8848-0001',
        'intake_note': '更正：实为带内置电池的电子产品，非危险化学品',
        'category': 'electronic',
        'hazard_class': 1,
        'flammable': False,
        'toxic': False,
        'corrosive': False,
        'battery_packed': True,
        'temperature_sensitive': False,
        'value_band': 'high',
    }


def batch_payloads() -> List[Dict[str, Any]]:
    """Seven realistic consumed inputs covering agreement and both shifts."""
    return [
        {  # B1 clean textile -> pass / pass (agree)
            'material_id': 'MAT-DEMO-1001', 'revision': 1,
            'sender_name': '绍兴 Secret 纺织厂', 'tracking_no': 'SF-1001',
            'intake_note': '普通成衣面料',
            'category': 'textile', 'hazard_class': 0,
            'flammable': False, 'toxic': False, 'corrosive': False,
            'battery_packed': False, 'temperature_sensitive': False,
            'value_band': 'low',
        },
        {  # B2 flammable hazard-2 chemical -> v1 restrict / v2 block
            'material_id': 'MAT-DEMO-1002', 'revision': 1,
            'sender_name': '上海 Secret 涂料公司', 'tracking_no': 'SF-1002',
            'intake_note': '易燃溶剂，闪点偏低',
            'category': 'chemical', 'hazard_class': 2,
            'flammable': True, 'toxic': False, 'corrosive': False,
            'battery_packed': False, 'temperature_sensitive': False,
            'value_band': 'medium',
        },
        {  # B3 temperature-sensitive food medium -> v1 review / v2 restrict
            'material_id': 'MAT-DEMO-1003', 'revision': 1,
            'sender_name': '冷链 Secret 食品', 'tracking_no': 'SF-1003',
            'intake_note': '冷链巧克力，夏季需温控',
            'category': 'food', 'hazard_class': 0,
            'flammable': False, 'toxic': False, 'corrosive': False,
            'battery_packed': False, 'temperature_sensitive': True,
            'value_band': 'medium',
        },
        {  # B4 battery electronics medium value -> v1 review / v2 restrict
            'material_id': 'MAT-DEMO-1004', 'revision': 1,
            'sender_name': '深圳 Secret 数码', 'tracking_no': 'SF-1004',
            'intake_note': '带锂电池的蓝牙耳机',
            'category': 'electronic', 'hazard_class': 0,
            'flammable': False, 'toxic': False, 'corrosive': False,
            'battery_packed': True, 'temperature_sensitive': False,
            'value_band': 'medium',
        },
        {  # B5 high-value textile -> review / review (agree)
            'material_id': 'MAT-DEMO-1005', 'revision': 1,
            'sender_name': '苏州 Secret 丝绸', 'tracking_no': 'SF-1005',
            'intake_note': '高值真丝面料',
            'category': 'textile', 'hazard_class': 0,
            'flammable': False, 'toxic': False, 'corrosive': False,
            'battery_packed': False, 'temperature_sensitive': False,
            'value_band': 'high',
        },
        {  # B6 toxic hazard-1 chemical -> restrict / restrict (agree)
            'material_id': 'MAT-DEMO-1006', 'revision': 1,
            'sender_name': '天津 Secret 试剂', 'tracking_no': 'SF-1006',
            'intake_note': '低危有毒试剂',
            'category': 'chemical', 'hazard_class': 1,
            'flammable': False, 'toxic': True, 'corrosive': False,
            'battery_packed': False, 'temperature_sensitive': False,
            'value_band': 'low',
        },
        {  # B7 low-value temp-sensitive food -> v1 review / v2 pass (looser)
            'material_id': 'MAT-DEMO-1007', 'revision': 1,
            'sender_name': '杭州 Secret 烘焙', 'tracking_no': 'SF-1007',
            'intake_note': '短期温控糕点，货值低',
            'category': 'food', 'hazard_class': 0,
            'flammable': False, 'toxic': False, 'corrosive': False,
            'battery_packed': False, 'temperature_sensitive': True,
            'value_band': 'low',
        },
    ]


def archive_fail_payload() -> Dict[str, Any]:
    return {
        'material_id': ARCHIVE_FAIL_ID,
        'revision': 1,
        'sender_name': '成都 Secret 电子',
        'tracking_no': 'SF-1008',
        'intake_note': '分级完成后归档步骤模拟故障',
        'category': 'electronic',
        'hazard_class': 0,
        'flammable': False,
        'toxic': False,
        'corrosive': False,
        'battery_packed': True,
        'temperature_sensitive': False,
        'value_band': 'low',
    }


def _print_record_line(material_id: str, attempt: int, task_id: str,
                       features: Any, adopted: Any, record: Any) -> None:
    candidate = (record.candidate_verdict if record is not None else None) or {}
    if record is None:
        agreement_text = 'n/a'
    elif record.agreement:
        agreement_text = '一致'
    else:
        agreement_text = '分歧'
    print('    - %s 第%d次执行 task=%s 指纹=%s'
          % (material_id, attempt, task_id[:8], features.fingerprint()[:12]))
    print('      实际采用 %s 裁决: %s / %s（规则 %s）'
          % (ADOPTED_POLICY_V1.version, adopted.code, adopted.label_zh,
             ','.join(adopted.reasons) or 'default'))
    print('      影子候选 %s 裁决: %s / %s | 对照=%s 方向=%s'
          % (CANDIDATE_POLICY_V2.version, candidate.get('code'),
             candidate.get('label_zh'), agreement_text,
             record.shift if record is not None else 'n/a'))


def run_demo(out_dir: Path) -> Dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    for filename in (LEDGER_NAME,
                     REPORT_BASENAME + '.json',
                     REPORT_BASENAME + '.md'):
        stale = out_dir / filename
        if stale.exists():
            stale.unlink()

    huey = MemoryHuey(name='material-grading-shadow-demo',
                      immediate=True, utc=False)
    shadow = ShadowReview(
        adopted_policy=ADOPTED_POLICY_V1,
        candidate_policy=CANDIDATE_POLICY_V2,
        sink_path=out_dir / LEDGER_NAME,
        enabled=True,
    )
    shadow.attach(huey)

    intake = IntakeStore()
    intake.seed(HEADLINE_ID, headline_first_payload())
    for payload in batch_payloads():
        intake.seed(payload['material_id'], payload)
    intake.seed(ARCHIVE_FAIL_ID, archive_fail_payload())

    business_outcomes: List[Dict[str, Any]] = []
    correction_applied = {'done': False}

    def apply_upstream_correction(signal: str, task: Any) -> None:
        # Huey emits SIGNAL_RETRYING after attempt 1 failed and before the
        # retry is re-enqueued.  Simulate the upstream correction landing in
        # that boundary so the retry consumes a different input.
        if task.name == 'grade_demo_material' and not correction_applied['done']:
            correction_applied['done'] = True
            intake.correct(HEADLINE_ID, headline_corrected_payload())
            print('    [上游输入变更] 收到更正回执：%s 消费记录更新为 '
                  'revision=2（首次申报为危险化学品，更正为带电池电子产品）'
                  % HEADLINE_ID)

    huey.signal(huey_signals.SIGNAL_RETRYING)(apply_upstream_correction)

    @huey.task(retries=1, retry_delay=0, context=True)
    def grade_demo_material(material_id: str, task: Any = None) -> Dict[str, Any]:
        raw = intake.fetch(material_id)  # actual consumed input at run time
        features = features_from_payload(raw)
        adopted = ADOPTED_POLICY_V1.classify(features)  # business decision
        record = shadow.review(features=features, adopted=adopted, task=task)
        attempt = shadow.attempt_for(task.id)
        _print_record_line(material_id, attempt, task.id, features, adopted, record)
        business_outcomes.append({
            'material_id': material_id,
            'attempt': attempt,
            'policy_version': adopted.policy_version,
            'verdict': adopted.code,
        })
        if raw.get('record_state') == 'pending_correction':
            # Scripted transient failure so Huey performs its real retry path.
            raise RuntimeError('material record is pending upstream correction')
        return {'material_id': material_id,
                'policy_version': adopted.policy_version,
                'verdict': adopted.code}

    @huey.task(retries=0, context=True)
    def grade_material(material_id: str, task: Any = None) -> Dict[str, Any]:
        raw = intake.fetch(material_id)
        features = features_from_payload(raw)
        adopted = ADOPTED_POLICY_V1.classify(features)
        record = shadow.review(features=features, adopted=adopted, task=task)
        attempt = shadow.attempt_for(task.id)
        _print_record_line(material_id, attempt, task.id, features, adopted, record)
        business_outcomes.append({
            'material_id': material_id,
            'attempt': attempt,
            'policy_version': adopted.policy_version,
            'verdict': adopted.code,
        })
        return {'material_id': material_id,
                'policy_version': adopted.policy_version,
                'verdict': adopted.code}

    @huey.task(retries=0, context=True)
    def grade_then_archive(material_id: str, task: Any = None) -> Dict[str, Any]:
        raw = intake.fetch(material_id)
        features = features_from_payload(raw)
        adopted = ADOPTED_POLICY_V1.classify(features)
        record = shadow.review(features=features, adopted=adopted, task=task)
        attempt = shadow.attempt_for(task.id)
        _print_record_line(material_id, attempt, task.id, features, adopted, record)
        business_outcomes.append({
            'material_id': material_id,
            'attempt': attempt,
            'policy_version': adopted.policy_version,
            'verdict': adopted.code,
        })
        # Classification (and the shadow record) is complete; a downstream
        # business step then fails to demonstrate return-status linkage.
        raise RuntimeError('simulated downstream archive failure')

    print('=' * 78)
    print('Huey 材料分级规则切换 · 显式影子审阅演示')
    print('现行策略: %s | 候选策略: %s'
          % (ADOPTED_POLICY_V1.version, CANDIDATE_POLICY_V2.version))
    print('队列: MemoryHuey(immediate=True)，使用真实任务执行/信号/重试链路')
    print('=' * 78)

    print()
    print('[场景 1] 演示任务 %s：首次消费待更正输入，触发 Huey 重试' % HEADLINE_ID)
    headline_result = grade_demo_material(HEADLINE_ID)
    try:
        headline_value = headline_result.get()
        print('    Huey 最终业务返回值（只可能来自现行策略）: %s'
              % json.dumps(headline_value, ensure_ascii=False))
    except Exception as exc:  # pragma: no cover - demo narration fallback
        print('    Huey 结果句柄读取: %s' % type(exc).__name__)

    print()
    print('[场景 2] 批量实际消费输入上的现行/候选裁决对照（7 个材料）')
    for payload in batch_payloads():
        grade_material(payload['material_id'])

    print()
    print('[场景 3] 分级完成后下游失败：复核记录关联失败返回状态')
    grade_then_archive(ARCHIVE_FAIL_ID)

    report = shadow.build_report()
    paths = shadow.write_report(out_dir, REPORT_BASENAME)
    ledger_path = out_dir / LEDGER_NAME

    print()
    print('=' * 78)
    print('[复核归因] 重试任务分类变化（详见 Markdown 报告第 4 节）')
    for transition in report['retry_changes']:
        print()
        print(render_transition_explanation(transition))

    totals = report['totals']
    print()
    print('=' * 78)
    print('[汇总] 记录 %d 条 / 任务 %d 个 / 分歧 %d（候选更严 %d，候选更松 %d）'
          % (totals['records'], totals['tasks'], totals['disagreements'],
             totals['candidate_stricter'], totals['candidate_looser']))
    print('[产物] JSONL 台账: %s' % ledger_path)
    print('[产物] 结构化报告: %s' % paths['json'])
    print('[产物] 安全组复核备忘: %s' % paths['markdown'])

    checks = self_check(report, shadow.records, ledger_path, business_outcomes,
                        correction_applied['done'])
    print()
    print('[自检]')
    for label, ok, detail in checks:
        print('    [%s] %s%s' % ('PASS' if ok else 'FAIL', label,
                                 (' — ' + detail) if detail and not ok else ''))
    if not all(ok for _, ok, _ in checks):
        raise SystemExit('demo self-check failed')
    print('[自检] 全部通过：影子候选未影响任务与业务结果，原始参数未出现在台账。')
    return {'report': report, 'paths': paths, 'ledger': ledger_path,
            'business_outcomes': business_outcomes}


def self_check(report: Dict[str, Any], records: List[Any], ledger_path: Path,
               business_outcomes: List[Dict[str, Any]],
               correction_applied: bool) -> List[tuple]:
    checks: List[tuple] = []

    headline = sorted((r for r in records if r.task_name == 'grade_demo_material'),
                      key=lambda r: r.attempt)
    checks.append(('演示任务产生 2 次尝试记录', len(headline) == 2,
                   'got %d' % len(headline)))
    if len(headline) == 2:
        first, second = headline
        checks.append(('两次记录关联同一 Huey task_id',
                       first.task_id == second.task_id, ''))
        checks.append(('第 1 次返回状态为 error_then_retry',
                       first.return_status == STATUS_ERROR_THEN_RETRY,
                       first.return_status))
        checks.append(('第 2 次返回状态为 succeeded',
                       second.return_status == STATUS_SUCCEEDED,
                       second.return_status))
        checks.append(('两次消费输入指纹不同（输入确已变化）',
                       first.input_fingerprint != second.input_fingerprint, ''))
        checks.append(('第 1 次现行裁决为 block（拦截）',
                       first.adopted_verdict.get('code') == 'block',
                       first.adopted_verdict.get('code')))
        checks.append(('第 2 次现行裁决为 manual_review（人工复核）',
                       second.adopted_verdict.get('code') == 'manual_review',
                       second.adopted_verdict.get('code')))
        checks.append(('第 2 次影子候选裁决为 block（策略分歧预览）',
                       (second.candidate_verdict or {}).get('code') == 'block',
                       str(second.candidate_verdict)))

    transitions = [t for t in report['retry_changes']
                   if t['task_name'] == 'grade_demo_material']
    checks.append(('归因引擎识别到 1 个重试转换', len(transitions) == 1,
                   'got %d' % len(transitions)))
    if transitions:
        transition = transitions[0]
        checks.append(('重试分类变化归因 = input_change',
                       transition['cause'] == CAUSE_INPUT_CHANGE,
                       transition['cause']))
        checks.append(('归因证据：指纹变化且现行策略版本不变',
                       transition['input_changed'] is True
                       and transition['adopted_policy_changed'] is False, ''))
        checks.append(('归因同时标注同输入下的候选策略分歧',
                       transition['candidate_divergence_at_to'] is True, ''))

    checks.append(('上游更正确实在重试边界发生', correction_applied, ''))

    ledger_text = ledger_path.read_text(encoding='utf-8')
    leaked = [secret for secret in (
        'SF-DEMO-8848-0001', '宁波港 Secret', '错贴',
        'MAT-DEMO-001', 'SF-1001', '冷链巧克力')
        if secret in ledger_text]
    checks.append(('JSONL 台账不含任何原始参数/敏感字符串', not leaked,
                   'leaked: %s' % ','.join(leaked)))

    headline_final = [o for o in business_outcomes
                      if o['material_id'] == HEADLINE_ID and o['attempt'] == 2]
    checks.append(('重试后业务结果采用现行 v1 裁决 manual_review（非候选 block）',
                    bool(headline_final)
                    and headline_final[0]['verdict'] == 'manual_review'
                    and headline_final[0]['policy_version']
                    == ADOPTED_POLICY_V1.version,
                    str(headline_final)))
    checks.append(('所有业务结果均来自现行策略版本',
                   all(o['policy_version'] == ADOPTED_POLICY_V1.version
                       for o in business_outcomes), ''))

    archive_records = [r for r in records
                       if r.task_name == 'grade_then_archive']
    checks.append(('下游失败任务的复核记录关联 failed 状态',
                   bool(archive_records)
                   and archive_records[-1].return_status == 'failed'
                   and archive_records[-1].error_type == 'RuntimeError',
                   str([(r.return_status, r.error_type) for r in archive_records])))

    totals = report['totals']
    checks.append(('分歧统计覆盖更严/更松两个方向',
                   totals['disagreements'] == 5
                   and totals['candidate_stricter'] == 4
                   and totals['candidate_looser'] == 1,
                   str(totals)))
    return checks


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Run the Huey material-grading shadow review demo.')
    parser.add_argument('--out', default=str(OUT_DIR),
                        help='Directory for JSONL/JSON/Markdown artifacts')
    args = parser.parse_args(argv)
    run_demo(Path(args.out))
    return 0


if __name__ == '__main__':
    sys.exit(main())
