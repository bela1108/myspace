import json
import os
import shutil
import tempfile
import unittest

from pcapcorrelate import fixtures
from pcapcorrelate.correlate import correlate, estimate_skew
from pcapcorrelate.flows import load_flows
from pcapcorrelate.report import (build_report, diff_reports,
                                  format_diff)


class CorrelateTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix='pcapcorrelate-test-')
        cls.path_a, cls.path_b = fixtures.generate(cls.tmpdir)
        cls.flows_a = load_flows(cls.path_a)
        cls.flows_b = load_flows(cls.path_b)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def test_fixture_flow_counts(self):
        # Four connections on side A; the client-only one is outside
        # side B's mirror port, so B sees only three.
        self.assertEqual(4, len(self.flows_a))
        self.assertEqual(3, len(self.flows_b))

    def test_retransmissions_collapse(self):
        # conn1 retransmits once on both sides and is mirror-duplicated
        # once more on side B: A sees 1 duplicate, B sees 2.
        flow_a = self.flows_a['10.0.0.1:49152-10.0.0.2:80']
        flow_b = self.flows_b['10.0.0.1:49152-10.0.0.2:80']
        self.assertEqual(1, flow_a.duplicates)
        self.assertEqual(2, flow_b.duplicates)
        # Unique payload bytes are identical despite the duplicates.
        bytes_a = sum(d.unique_bytes for d in flow_a.data_directions)
        bytes_b = sum(d.unique_bytes for d in flow_b.data_directions)
        self.assertEqual(bytes_a, bytes_b)

    def test_skew_estimation(self):
        skew, samples, _ = estimate_skew(self.flows_a, self.flows_b)
        expected = fixtures.CLOCK_SKEW_SECONDS + fixtures.MIRROR_DELAY_SECONDS
        self.assertAlmostEqual(expected, skew, places=3)
        # The ambiguous shared-content connections must not be used.
        used = {s['a_flow'] for s in samples}
        self.assertNotIn('10.0.0.1:49200-10.0.0.3:8080', used)
        self.assertNotIn('10.0.0.1:49300-10.0.0.3:8080', used)

    def test_ambiguous_candidates_retained(self):
        result = correlate(self.flows_a, self.flows_b)
        assoc = {a['a_flow']: a for a in result['associations']}

        unique = assoc['10.0.0.1:49152-10.0.0.2:80']
        self.assertEqual('unique', unique['status'])
        self.assertEqual('high', unique['candidates'][0]['confidence'])

        for key in ('10.0.0.1:49200-10.0.0.3:8080',
                    '10.0.0.1:49300-10.0.0.3:8080'):
            entry = assoc[key]
            self.assertEqual('ambiguous', entry['status'])
            self.assertEqual(2, len(entry['candidates']))
            # The endpoint-matching candidate ranks first with
            # high confidence; the other is retained with evidence.
            self.assertEqual(key, entry['candidates'][0]['b_flow'])
            self.assertEqual('high', entry['candidates'][0]['confidence'])
            self.assertFalse(
                entry['candidates'][1]['endpoints_match'])

        client_only = assoc['10.0.0.2:443-10.0.0.9:51000']
        self.assertEqual('unmatched', client_only['status'])

    def test_time_ranges_cover_skew(self):
        result = correlate(self.flows_a, self.flows_b)
        assoc = {a['a_flow']: a for a in result['associations']}
        entry = assoc['10.0.0.1:49152-10.0.0.2:80']
        flow_b = self.flows_b['10.0.0.1:49152-10.0.0.2:80']
        lo, hi = entry['b_predicted_range']
        self.assertLessEqual(lo, flow_b.first_ts)
        self.assertGreaterEqual(hi, flow_b.last_ts)

    def test_recompute_diff(self):
        report1 = build_report(self.path_a, self.path_b, 1.0)
        report2 = build_report(self.path_a, self.path_b, 1.0)
        self.assertEqual([], diff_reports(report1, report2))
        self.assertIn('no differences', format_diff([]))

        # Perturb the archived copy: drop one candidate and confirm
        # the diff surfaces it as a reviewable change.
        tampered = json.loads(json.dumps(report1))
        for assoc in tampered['associations']:
            if assoc['status'] == 'ambiguous':
                assoc['candidates'] = assoc['candidates'][:1]
                assoc['status'] = 'unique'
        changes = diff_reports(tampered, report2)
        kinds = {c['kind'] for c in changes}
        self.assertIn('status_changed', kinds)
        self.assertIn('candidates_changed', kinds)


if __name__ == '__main__':
    unittest.main()
