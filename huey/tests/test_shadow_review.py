import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from huey import MemoryHuey
from huey import signals as huey_signals
from huey.contrib.shadow_review import ADOPTED_POLICY_V1
from huey.contrib.shadow_review import CANDIDATE_POLICY_V2
from huey.contrib.shadow_review import CAUSE_BOTH
from huey.contrib.shadow_review import CAUSE_INPUT_CHANGE
from huey.contrib.shadow_review import CAUSE_NON_DETERMINISTIC
from huey.contrib.shadow_review import CAUSE_POLICY_CHANGE
from huey.contrib.shadow_review import CAUSE_UNCHANGED
from huey.contrib.shadow_review import FEATURE_KEYS
from huey.contrib.shadow_review import SHIFT_LOOSER
from huey.contrib.shadow_review import SHIFT_STRICTER
from huey.contrib.shadow_review import STATUS_ERROR_THEN_RETRY
from huey.contrib.shadow_review import STATUS_FAILED
from huey.contrib.shadow_review import STATUS_SUCCEEDED
from huey.contrib.shadow_review import MaterialFeatures
from huey.contrib.shadow_review import ShadowReview
from huey.contrib.shadow_review import ShadowReviewRecorder
from huey.contrib.shadow_review import Verdict
from huey.contrib.shadow_review import attribute_retry_transitions
from huey.contrib.shadow_review import build_report
from huey.contrib.shadow_review import features_from_payload
from huey.contrib.shadow_review import load_jsonl
from huey.contrib.shadow_review import render_markdown
from huey.contrib.shadow_review import shift_between
from huey.contrib.shadow_review import write_report_files

REPO_ROOT = Path(__file__).resolve().parents[2]
DEMO_SCRIPT = REPO_ROOT / 'examples' / 'shadow_review' / 'demo.py'


def f_headline_first():
    return MaterialFeatures(
        category='chemical', hazard_class=3, flammable=True, toxic=True,
        corrosive=True, value_band='high')


def f_headline_corrected():
    return MaterialFeatures(
        category='electronic', hazard_class=1, battery_packed=True,
        value_band='high')


class PolicyAndFeaturesTests(unittest.TestCase):
    def test_feature_coercion_and_fingerprint(self):
        features = MaterialFeatures(
            category='weird-category', hazard_class='9',
            flammable='yes', toxic='false', value_band='ultra')
        self.assertEqual(features.category, 'other')
        self.assertEqual(features.hazard_class, 3)  # clamped
        self.assertTrue(features.flammable)
        self.assertFalse(features.toxic)
        self.assertEqual(features.value_band, 'low')

        same = MaterialFeatures(
            category='electronic', hazard_class=1, battery_packed=True,
            value_band='high')
        again = MaterialFeatures(
            category='electronic', hazard_class=1, battery_packed=True,
            value_band='high')
        self.assertEqual(same.fingerprint(), again.fingerprint())
        self.assertEqual(len(same.fingerprint()), 64)
        changed = MaterialFeatures(
            category='electronic', hazard_class=1, battery_packed=False,
            value_band='high')
        self.assertNotEqual(same.fingerprint(), changed.fingerprint())

    def test_features_from_payload_is_allow_list_projection(self):
        raw = {
            'material_id': 'SECRET-ID-9',
            'sender_name': '秘密寄件人',
            'tracking_no': 'ZZ-999',
            'intake_note': '备注里的机密内容',
            'category': 'food',
            'hazard_class': 0,
            'temperature_sensitive': True,
            'extra_unknown_field': 'dropped',
        }
        features = features_from_payload(raw)
        self.assertEqual(set(features.as_dict().keys()), set(FEATURE_KEYS))
        self.assertEqual(features.category, 'food')
        self.assertTrue(features.temperature_sensitive)
        self.assertEqual(features_from_payload(None), MaterialFeatures())

    def test_built_in_policies_match_demo_expectations(self):
        first = f_headline_first()
        corrected = f_headline_corrected()

        self.assertEqual(ADOPTED_POLICY_V1.classify(first).code, 'block')
        self.assertEqual(CANDIDATE_POLICY_V2.classify(first).code, 'block')

        self.assertEqual(ADOPTED_POLICY_V1.classify(corrected).code,
                         'manual_review')
        self.assertEqual(CANDIDATE_POLICY_V2.classify(corrected).code, 'block')

        flammable_h2 = MaterialFeatures(category='chemical', hazard_class=2,
                                        flammable=True, value_band='medium')
        self.assertEqual(ADOPTED_POLICY_V1.classify(flammable_h2).code,
                         'restrict')
        self.assertEqual(CANDIDATE_POLICY_V2.classify(flammable_h2).code,
                         'block')

        low_temp_food = MaterialFeatures(category='food',
                                          temperature_sensitive=True,
                                          value_band='low')
        self.assertEqual(ADOPTED_POLICY_V1.classify(low_temp_food).code,
                         'manual_review')
        self.assertEqual(CANDIDATE_POLICY_V2.classify(low_temp_food).code,
                         'pass')

        clean = MaterialFeatures(category='textile')
        self.assertEqual(ADOPTED_POLICY_V1.classify(clean).code, 'pass')
        self.assertEqual(CANDIDATE_POLICY_V2.classify(clean).code, 'pass')

    def test_shift_between_directions(self):
        self.assertEqual(shift_between('manual_review', 'block'),
                         SHIFT_STRICTER)
        self.assertEqual(shift_between('manual_review', 'pass'), SHIFT_LOOSER)
        self.assertEqual(shift_between('block', 'block'), 'same')
        self.assertIsNone(shift_between(None, 'block'))


class RecorderAndReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _recorder(self, sink_name='records.jsonl'):
        return ShadowReviewRecorder(sink_path=self.tmpdir / sink_name)

    def test_record_jsonl_roundtrip(self):
        recorder = self._recorder()
        record = recorder.evaluate(
            task_id='task-1', task_name='grade', attempt=1,
            features=f_headline_corrected(),
            adopted=ADOPTED_POLICY_V1.classify(f_headline_corrected()))
        self.assertEqual(record.sequence, 1)
        self.assertFalse(record.agreement)
        self.assertEqual(record.shift, SHIFT_STRICTER)

        ledger = self.tmpdir / 'records.jsonl'
        lines = ledger.read_text(encoding='utf-8').strip().splitlines()
        self.assertEqual(len(lines), 1)
        loaded = load_jsonl(ledger)
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded[0].task_id, 'task-1')
        self.assertEqual(loaded[0].adopted_verdict['code'], 'manual_review')
        self.assertEqual(loaded[0].candidate_verdict['code'], 'block')
        self.assertEqual(json.loads(lines[0])['record_id'], record.record_id)

    def test_raw_parameters_never_reach_ledger(self):
        raw = {
            'material_id': 'MAT-SECRET-999',
            'sender_name': 'Secret Sender Co',
            'tracking_no': 'TRACK-SECRET-000',
            'intake_note': 'do not leak this note',
            'category': 'chemical',
            'hazard_class': 3,
        }
        recorder = self._recorder('leak.jsonl')
        features = features_from_payload(raw)
        record = recorder.evaluate(
            task_id='t', task_name='grade', attempt=1, features=features,
            adopted=ADOPTED_POLICY_V1.classify(features))
        ledger_text = (self.tmpdir / 'leak.jsonl').read_text(encoding='utf-8')
        for secret in ('MAT-SECRET-999', 'Secret Sender Co',
                       'TRACK-SECRET-000', 'do not leak this note'):
            self.assertNotIn(secret, ledger_text)
        self.assertEqual(set(record.redacted_features.keys()), set(FEATURE_KEYS))

    def test_sink_failure_is_contained(self):
        # A directory at the sink path makes open(...,'a') fail.
        sink_dir = self.tmpdir / 'ledger_as_dir'
        sink_dir.mkdir()
        recorder = ShadowReviewRecorder(sink_path=sink_dir)
        record = recorder.evaluate(
            task_id='t', task_name='grade', attempt=1,
            features=MaterialFeatures(), adopted='pass')
        self.assertEqual(len(recorder.records), 1)
        self.assertEqual(record.task_id, 't')
        recorder.finalize('t', 1, return_status=STATUS_SUCCEEDED)
        self.assertEqual(recorder.records[0].return_status,
                         STATUS_SUCCEEDED)

    def test_report_and_markdown_files(self):
        recorder = self._recorder('report.jsonl')
        first = recorder.evaluate(
            task_id='task-x', task_name='grade_demo', attempt=1,
            features=f_headline_first(),
            adopted=ADOPTED_POLICY_V1.classify(f_headline_first()),
            return_status=STATUS_ERROR_THEN_RETRY, error_type='RuntimeError')
        second = recorder.evaluate(
            task_id='task-x', task_name='grade_demo', attempt=2,
            features=f_headline_corrected(),
            adopted=ADOPTED_POLICY_V1.classify(f_headline_corrected()),
            return_status=STATUS_SUCCEEDED)
        report = build_report([first, second], ADOPTED_POLICY_V1,
                              CANDIDATE_POLICY_V2)
        self.assertEqual(report['totals']['records'], 2)
        self.assertEqual(report['totals']['tasks'], 1)
        self.assertEqual(len(report['retry_changes']), 1)
        self.assertEqual(report['retry_changes'][0]['cause'],
                         CAUSE_INPUT_CHANGE)
        markdown = render_markdown(report)
        self.assertIn('影子审阅报告', markdown)
        self.assertIn('输入变化（input_change）', markdown)
        self.assertIn('策略变化预览', markdown)

        paths = write_report_files(report, self.tmpdir / 'report')
        self.assertTrue(paths['json'].exists())
        self.assertTrue(paths['markdown'].exists())
        on_disk = json.loads(paths['json'].read_text(encoding='utf-8'))
        self.assertEqual(on_disk['mode'], 'explicit_shadow_review')
        self.assertFalse(on_disk['safety']['raw_parameters_recorded'])


class AttributionTests(unittest.TestCase):
    def _transition(self, r1, r2):
        transitions = attribute_retry_transitions([r1, r2])
        self.assertEqual(len(transitions), 1)
        return transitions[0]

    def test_input_change_attribution(self):
        recorder = ShadowReviewRecorder()
        r1 = recorder.evaluate(
            task_id='t', task_name='g', attempt=1,
            features=f_headline_first(),
            adopted=ADOPTED_POLICY_V1.classify(f_headline_first()))
        r2 = recorder.evaluate(
            task_id='t', task_name='g', attempt=2,
            features=f_headline_corrected(),
            adopted=ADOPTED_POLICY_V1.classify(f_headline_corrected()))
        transition = self._transition(r1, r2)
        self.assertTrue(transition['input_changed'])
        self.assertFalse(transition['adopted_policy_changed'])
        self.assertTrue(transition['classification_changed'])
        self.assertEqual(transition['cause'], CAUSE_INPUT_CHANGE)

    def test_policy_change_attribution_same_input(self):
        recorder = ShadowReviewRecorder()
        features = MaterialFeatures(category='textile')
        r1 = recorder.evaluate(
            task_id='t', task_name='g', attempt=1, features=features,
            adopted=Verdict('pass', 'policy-old'))
        r2 = recorder.evaluate(
            task_id='t', task_name='g', attempt=2, features=features,
            adopted=Verdict('manual_review', 'policy-new'))
        transition = self._transition(r1, r2)
        self.assertFalse(transition['input_changed'])
        self.assertTrue(transition['adopted_policy_changed'])
        self.assertEqual(transition['cause'], CAUSE_POLICY_CHANGE)

    def test_both_input_and_policy_change(self):
        recorder = ShadowReviewRecorder()
        r1 = recorder.evaluate(
            task_id='t', task_name='g', attempt=1,
            features=MaterialFeatures(category='chemical', hazard_class=3),
            adopted=Verdict('block', 'policy-old'))
        r2 = recorder.evaluate(
            task_id='t', task_name='g', attempt=2,
            features=MaterialFeatures(category='textile'),
            adopted=Verdict('pass', 'policy-new'))
        transition = self._transition(r1, r2)
        self.assertEqual(transition['cause'], CAUSE_BOTH)

    def test_unchanged_and_non_deterministic(self):
        recorder = ShadowReviewRecorder()
        features = MaterialFeatures(category='textile')
        r1 = recorder.evaluate(
            task_id='t', task_name='g', attempt=1, features=features,
            adopted=Verdict('pass', 'policy-v1'))
        r2 = recorder.evaluate(
            task_id='t', task_name='g', attempt=2, features=features,
            adopted=Verdict('pass', 'policy-v1'))
        self.assertEqual(self._transition(r1, r2)['cause'], CAUSE_UNCHANGED)

        r3 = recorder.evaluate(
            task_id='t2', task_name='g', attempt=1, features=features,
            adopted=Verdict('pass', 'policy-v1'))
        r4 = recorder.evaluate(
            task_id='t2', task_name='g', attempt=2, features=features,
            adopted=Verdict('block', 'policy-v1'))
        self.assertEqual(self._transition(r3, r4)['cause'],
                         CAUSE_NON_DETERMINISTIC)


class ShadowHueyIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmpdir = Path(self.tmp.name)
        self.huey = MemoryHuey(name='shadow-review-test', immediate=True,
                                utc=False)
        self.sink = self.tmpdir / 'shadow_records.jsonl'
        self.shadow = ShadowReview(
            adopted_policy=ADOPTED_POLICY_V1,
            candidate_policy=CANDIDATE_POLICY_V2,
            sink_path=self.sink, enabled=True)
        self.shadow.attach(self.huey)

    def tearDown(self):
        self.tmp.cleanup()

    def _headline_scenario(self):
        store = {
            'state': 'pending',
            'raw': {
                'material_id': 'M1',
                'category': 'chemical', 'hazard_class': 3,
                'flammable': True, 'toxic': True, 'corrosive': True,
                'value_band': 'high',
            },
        }

        def correct_on_retry(signal, task):
            if task.name == 'grade_demo':
                store['state'] = 'corrected'
                store['raw'] = {
                    'material_id': 'M1',
                    'category': 'electronic', 'hazard_class': 1,
                    'battery_packed': True, 'value_band': 'high',
                }

        self.huey.signal(huey_signals.SIGNAL_RETRYING)(correct_on_retry)

        @self.huey.task(retries=1, retry_delay=0, context=True)
        def grade_demo(material_id, task=None):
            raw = store['raw']
            features = features_from_payload(raw)
            adopted = ADOPTED_POLICY_V1.classify(features)
            self.shadow.review(features=features, adopted=adopted, task=task)
            if store['state'] == 'pending':
                raise RuntimeError('pending upstream correction')
            return {'verdict': adopted.code,
                    'policy': adopted.policy_version}

        return grade_demo

    def test_headline_retry_links_task_attempts_and_status(self):
        grade_demo = self._headline_scenario()
        result = grade_demo('M1')
        business_value = result.get()

        self.assertEqual(business_value['verdict'], 'manual_review')
        self.assertEqual(business_value['policy'], ADOPTED_POLICY_V1.version)

        records = self.shadow.records
        self.assertEqual(len(records), 2)
        first, second = sorted(records, key=lambda r: r.attempt)
        self.assertEqual(first.task_id, second.task_id)
        self.assertEqual([r.attempt for r in records], [1, 2])
        self.assertEqual(first.return_status, STATUS_ERROR_THEN_RETRY)
        self.assertEqual(first.error_type, 'RuntimeError')
        self.assertEqual(second.return_status, STATUS_SUCCEEDED)
        self.assertNotEqual(first.input_fingerprint, second.input_fingerprint)
        self.assertEqual(first.adopted_verdict['code'], 'block')
        self.assertEqual(second.adopted_verdict['code'], 'manual_review')
        self.assertEqual(second.candidate_verdict['code'], 'block')

        report = self.shadow.build_report()
        transition = report['retry_changes'][0]
        self.assertEqual(transition['cause'], CAUSE_INPUT_CHANGE)
        self.assertTrue(transition['candidate_divergence_at_to'])
        self.assertEqual(report['totals']['tasks'], 1)

        loaded = load_jsonl(self.sink)
        self.assertEqual(
            [r.return_status for r in sorted(loaded, key=lambda r: r.attempt)],
            [STATUS_ERROR_THEN_RETRY, STATUS_SUCCEEDED])

        paths = self.shadow.write_report(self.tmpdir / 'report')
        markdown = paths['markdown'].read_text(encoding='utf-8')
        self.assertIn('input_change', markdown)

    def test_disabled_mode_attaches_nothing_and_writes_nothing(self):
        huey = MemoryHuey(name='disabled-shadow', immediate=True, utc=False)
        sink = self.tmpdir / 'disabled.jsonl'
        shadow = ShadowReview(sink_path=sink, enabled=False)
        shadow.attach(huey)
        self.assertFalse(shadow.attached)

        @huey.task(retries=0, context=True)
        def plain_task(task=None):
            shadow.review(features=MaterialFeatures(),
                          adopted=ADOPTED_POLICY_V1.classify(MaterialFeatures()),
                          task=task)
            return 'business-ok'

        result = plain_task()
        self.assertEqual(result.get(), 'business-ok')
        self.assertEqual(shadow.records, [])
        self.assertFalse(sink.exists())

    def test_shadow_failures_never_affect_task(self):
        class BrokenCandidatePolicy:
            version = 'broken-candidate'
            display_name_zh = 'broken'

            def classify(self, features):
                raise RuntimeError('candidate rule exploded')

        broken_shadow = ShadowReview(
            adopted_policy=ADOPTED_POLICY_V1,
            candidate_policy=BrokenCandidatePolicy(),
            sink_path=self.tmpdir / 'broken.jsonl', enabled=True)
        broken_shadow.attach(self.huey)
        features = f_headline_corrected()

        @self.huey.task(retries=0, context=True)
        def grade_with_broken_shadow(task=None):
            adopted = ADOPTED_POLICY_V1.classify(features)
            record = broken_shadow.review(features=features, adopted=adopted,
                                          task=task)
            self.assertIsNotNone(record)
            return adopted.code

        result = grade_with_broken_shadow()
        self.assertEqual(result.get(), 'manual_review')
        record = broken_shadow.records[0]
        self.assertIsNone(record.agreement)
        self.assertEqual(record.candidate_error, 'RuntimeError')
        self.assertEqual(record.return_status, STATUS_SUCCEEDED)

        def exploding_evaluate(**kwargs):
            raise RuntimeError('recorder exploded')

        self.shadow.recorder.evaluate = exploding_evaluate

        @self.huey.task(retries=0, context=True)
        def grade_with_exploding_recorder(task=None):
            self.shadow.review(features=features,
                               adopted=ADOPTED_POLICY_V1.classify(features),
                               task=task)
            return 'still-business-ok'

        self.assertEqual(grade_with_exploding_recorder().get(),
                         'still-business-ok')

    def test_terminal_failure_links_failed_status(self):
        @self.huey.task(retries=0, context=True)
        def grade_then_fail(task=None):
            features = MaterialFeatures(category='electronic',
                                         battery_packed=True)
            adopted = ADOPTED_POLICY_V1.classify(features)
            self.shadow.review(features=features, adopted=adopted, task=task)
            raise ValueError('downstream boom')

        result = grade_then_fail()
        from huey.exceptions import TaskException
        with self.assertRaises(TaskException):
            result.get()

        record = self.shadow.records[-1]
        self.assertEqual(record.return_status, STATUS_FAILED)
        self.assertEqual(record.error_type, 'ValueError')

    def test_from_env_opt_in(self):
        env = {
            'HUEY_SHADOW_REVIEW': '1',
            'HUEY_SHADOW_REVIEW_SINK': str(self.tmpdir / 'env.jsonl'),
        }
        with mock.patch.dict(os.environ, env, clear=False):
            configured = ShadowReview.from_env()
        self.assertTrue(configured.enabled)
        self.assertEqual(configured.recorder.sink_path,
                         self.tmpdir / 'env.jsonl')

        with mock.patch.dict(os.environ, {'HUEY_SHADOW_REVIEW': 'false'},
                             clear=False):
            disabled = ShadowReview.from_env()
        self.assertFalse(disabled.enabled)

    def test_demo_script_self_checks_pass(self):
        out_dir = self.tmpdir / 'demo-out'
        env = dict(os.environ)
        env['TMPDIR'] = str(self.tmpdir)
        proc = subprocess.run(
            [sys.executable, str(DEMO_SCRIPT), '--out', str(out_dir)],
            cwd=str(REPO_ROOT), capture_output=True, text=True,
            timeout=90, env=env)
        self.assertEqual(
            proc.returncode, 0,
            'demo failed rc=%s stdout-tail=%s stderr-tail=%s'
            % (proc.returncode, proc.stdout[-2000:], proc.stderr[-2000:]))
        self.assertIn('全部通过', proc.stdout)
        self.assertTrue((out_dir / 'shadow_review_report.md').exists())
        self.assertTrue((out_dir / 'shadow_review_records.jsonl').exists())


__all__ = [
    'PolicyAndFeaturesTests',
    'RecorderAndReportTests',
    'AttributionTests',
    'ShadowHueyIntegrationTests',
]
