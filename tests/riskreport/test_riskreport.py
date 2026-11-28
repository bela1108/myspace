"""Tests for versioned, reproducible OleID risk reports."""

import json
import os
import shutil
import tempfile
import unittest

from oletools import riskreport
from tests.test_utils import DATA_BASE_DIR


BASELINE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            'baseline')
BASELINE_DOCS = ('harmless-clean.doc', 'harmless-clean.docx',
                 'harmless-clean.docm')


class TestRiskReport(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix='oletools-riskreport-')

    def tearDown(self):
        shutil.rmtree(self.temp_dir)

    def _sample(self, name):
        return os.path.join(DATA_BASE_DIR, 'msodde', name)

    def _baseline(self, name):
        return riskreport.load_report(
            os.path.join(BASELINE_DIR, name + '.report.json'))

    def test_three_baseline_reports_are_preserved(self):
        for name in BASELINE_DOCS:
            report = self._baseline(name)
            self.assertEqual(report.schema_version, riskreport.SCHEMA_VERSION)
            self.assertEqual(report.decision['level'], 'none')
            self.assertEqual(report.decision['contributors'], [])
            self.assertTrue(report.policy.fingerprint)
            self.assertTrue(report.fingerprint())

    def test_rebuild_matches_archived_baseline(self):
        for name in BASELINE_DOCS:
            with open(os.path.join(BASELINE_DIR,
                                   name + '.report.json')) as handle:
                archived = json.load(handle)
            rebuilt = riskreport.build_report(self._sample(name)).to_dict()
            self.assertEqual(rebuilt, archived,
                             'Report for %s is no longer reproducible' % name)

    def test_decision_lists_only_contributing_observations(self):
        report = riskreport.build_report(
            os.path.join(DATA_BASE_DIR, 'oleform', 'oleform-PR314.docm'))
        self.assertEqual(report.decision['level'], 'medium')
        self.assertEqual([item['id'] for item in
                          report.decision['contributors']], ['vba'])
        self.assertGreater(len(report.observations), 1)

    def test_policy_change_attributes_decision_change(self):
        filename = os.path.join(DATA_BASE_DIR, 'oleform',
                                'oleform-PR314.docm')
        old = riskreport.build_report(filename)

        rules = riskreport.default_rules()
        for rule in rules:
            if rule.id == 'oleid.vba.macros_present':
                rule.severity = 'high'
        new = riskreport.build_report(
            filename,
            policy=riskreport.Policy('oleid-offline', '1.1.0', rules))

        diff = riskreport.compare_reports(old, new)
        self.assertEqual(diff['decision']['old'], 'medium')
        self.assertEqual(diff['decision']['new'], 'high')
        self.assertTrue(diff['decision']['level_changed'])
        self.assertEqual(diff['observations']['changed'][0]['id'], 'vba')
        self.assertEqual(
            diff['policy']['rules']['changed'][0]['rule'],
            'oleid.vba.macros_present')
        self.assertTrue(any(item['kind'] == 'observation'
                            for item in diff['attribution']))
        self.assertTrue(any(item['kind'] == 'policy_rule'
                            for item in diff['attribution']))
        self.assertIn('Decision: medium -> high',
                      riskreport.format_diff(diff))

    def test_rule_change_without_version_bump_is_detected(self):
        filename = os.path.join(DATA_BASE_DIR, 'oleform',
                                'oleform-PR314.docm')
        old = riskreport.build_report(filename)
        rules = riskreport.default_rules()
        for rule in rules:
            if rule.id == 'oleid.vba.macros_present':
                rule.severity = 'none'
        new = riskreport.build_report(
            filename,
            policy=riskreport.Policy('oleid-offline', '1.0.0', rules))
        diff = riskreport.compare_reports(old, new)
        self.assertFalse(diff['policy']['version_changed'])
        self.assertTrue(diff['policy']['content_changed'])
        self.assertTrue(diff['decision']['level_changed'])
        self.assertIn('rule snapshot changed', riskreport.format_diff(diff))

    def test_archive_never_overwrites_an_existing_report(self):
        filename = os.path.join(DATA_BASE_DIR, 'msodde', 'harmless-clean.docx')
        report = riskreport.build_report(filename)
        first_path, first_created = riskreport.archive_report(
            report, self.temp_dir)
        self.assertTrue(first_created)
        with open(first_path, 'rb') as handle:
            first_bytes = handle.read()

        second_path, second_created = riskreport.archive_report(
            report, self.temp_dir)
        self.assertFalse(second_created)
        self.assertEqual(first_path, second_path)
        with open(first_path, 'rb') as handle:
            self.assertEqual(handle.read(), first_bytes)

        rules = riskreport.default_rules()
        for rule in rules:
            if rule.id == 'oleid.metadata.author':
                rule.severity = 'low'
                rule.decisive = True
        changed = riskreport.build_report(
            filename,
            policy=riskreport.Policy('oleid-offline', '2.0.0', rules))
        third_path, third_created = riskreport.archive_report(
            changed, self.temp_dir)
        self.assertTrue(third_created)
        self.assertNotEqual(first_path, third_path)
        self.assertEqual(
            len([name for name in os.listdir(self.temp_dir)
                 if name.endswith('.json')]), 3)

    def test_legacy_report_is_migrated_without_mutating_source(self):
        legacy = {
            'filename': 'legacy-document.doc',
            'indicators': [
                {'id': 'vba_macros', 'value': 'Yes, suspicious',
                 'risk': 'HIGH', 'description': 'suspicious keywords'},
                {'id': 'object_pool', 'value': True, 'risk': 'low'},
                ['ftype', 'MS Word', 'info', 'file format'],
            ],
        }
        before = json.dumps(legacy, sort_keys=True)
        report = riskreport.migrate_report(legacy)
        self.assertEqual(json.dumps(legacy, sort_keys=True), before)
        self.assertEqual(report.schema_version, riskreport.SCHEMA_VERSION)
        self.assertEqual(report.migration['from'], 'legacy')
        self.assertEqual(report.decision['level'], 'high')
        ids = [item.id for item in report.observations]
        self.assertIn('vba', ids)
        self.assertIn('ObjectPool', ids)
        vba = next(item for item in report.observations if item.id == 'vba')
        self.assertEqual(vba.rule, 'oleid.vba.suspicious_macros')

    def test_old_schema_keeps_policy_snapshot(self):
        report = riskreport.build_report(
            os.path.join(DATA_BASE_DIR, 'oleform', 'oleform-PR314.docm'))
        old_data = report.to_dict()
        old_data['schema_version'] = '0.9.0'
        del old_data['schema']
        migrated = riskreport.migrate_report(old_data)
        self.assertEqual(migrated.schema_version, riskreport.SCHEMA_VERSION)
        self.assertTrue(migrated.migration['policy_preserved'])
        self.assertEqual(migrated.policy.version, report.policy.version)
        self.assertEqual(migrated.decision['level'], 'medium')
        vba = next(item for item in migrated.observations
                   if item.id == 'vba')
        self.assertEqual(vba.rule, 'oleid.vba.macros_present')

    def test_identical_reports_have_no_attribution(self):
        report = riskreport.build_report(
            os.path.join(DATA_BASE_DIR, 'msodde', 'harmless-clean.doc'))
        diff = riskreport.compare_reports(report, report.to_dict())
        self.assertFalse(diff['changed'])
        self.assertEqual(diff['attribution'], [])
        self.assertIn('No changes.', riskreport.format_diff(diff))


if __name__ == '__main__':
    unittest.main()
