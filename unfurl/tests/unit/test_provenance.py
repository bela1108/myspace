import io
import contextlib
import urllib.parse
import unittest
from unittest import mock

from unfurl import cli, provenance
from unfurl.core import Unfurl


def safe_links(inner, ticks='638400000000000000'):
    return (
        'https://nam04.safelinks.protection.outlook.com/?url='
        + urllib.parse.quote(inner, safe='')
        + f'&data=05%7C02%7Calice%40contoso.com%7Cg%7Ct%7C0%7C0%7C{ticks}'
          '%7CUnknown%7CTWFpbGZsb3d8&reserved=0')


class TestTimeDecoding(unittest.TestCase):

    def test_explicit_zone_is_high_confidence(self):
        decoded = provenance.decode_iso8601('2026-11-28T10:00:00+08:00')
        self.assertEqual('2026-11-28 10:00:00+08:00', decoded['timestamp_value'])
        self.assertEqual('explicit', decoded['timezone_basis'])
        self.assertEqual('high', decoded['timezone_confidence'])

    def test_zone_less_value_is_displayed_as_utc_but_not_claimed_as_explicit(self):
        decoded = provenance.decode_iso8601('2026-11-28T10:00:00')
        self.assertEqual('2026-11-28 10:00:00+00:00', decoded['timestamp_value'])
        self.assertIsNone(decoded['timezone'])
        self.assertEqual('assumed-utc', decoded['timezone_basis'])
        self.assertEqual('low', decoded['timezone_confidence'])

    def test_epoch_zone_is_known_by_format(self):
        decoded = provenance.decode_time_value('1700000000', parameter='ts')
        self.assertEqual('utc-by-format', decoded['timezone_basis'])
        self.assertEqual('high', decoded['timezone_confidence'])

    def test_a_number_without_a_time_name_is_not_guessed_to_be_a_time(self):
        self.assertIsNone(provenance.decode_time_value('1700000000', parameter='id'))


class TestOverlappingCopies(unittest.TestCase):

    def setUp(self):
        self.target = (
            'https://example.com/phish?id=42&ts=2026-11-28T10:00:00%2B08:00')
        self.rewritten = safe_links(self.target)
        self.observations = provenance.extract_observations([
            {'source': 'Safe Links copy', 'url': self.rewritten},
            {'source': 'user-saved original', 'url': self.target},
        ])

    def test_both_copies_survive_even_though_the_snapshot_overlaps(self):
        self.assertEqual(2, len(self.observations))
        self.assertEqual(
            {'obs-1', 'obs-2'},
            {observation.observation_id for observation in self.observations})
        self.assertEqual(
            self.observations[0].snapshot, self.observations[1].snapshot)
        self.assertEqual(
            {'Safe Links copy', 'user-saved original'},
            {observation.source for observation in self.observations})

    def test_wrapper_time_and_target_time_are_distinct(self):
        rewritten, saved = self.observations
        self.assertEqual('wrapper-rewrite', rewritten.wrapper_rewrite_time.role)
        self.assertEqual(1, rewritten.wrapper_rewrite_time.layer)
        self.assertEqual('target', rewritten.target_time.role)
        self.assertEqual('high', rewritten.target_time.timezone_confidence)

        self.assertIsNone(saved.wrapper_rewrite_time)
        self.assertEqual('target', saved.target_time.role)

    def test_click_time_stays_unknown(self):
        for observation in self.observations:
            self.assertIsNone(observation.click_time)
            self.assertEqual('unknown', observation.click_time_status)
            self.assertIn('unknown', observation.click_time_label)

    def test_comparison_does_not_merge_the_overlap(self):
        comparison = provenance.compare_observations(self.observations)
        data = comparison.to_dict()
        self.assertTrue(data['unmerged'])
        self.assertEqual(2, len(data['rows']))
        self.assertIn(self.observations[0].snapshot, data['overlaps'])
        self.assertEqual(
            ['obs-1', 'obs-2'], data['overlaps'][self.observations[0].snapshot])

    def test_render_names_the_snapshot_rewrite_and_click_columns(self):
        rendered = provenance.compare_observations(
            self.observations).render_side_by_side()
        self.assertIn('Original URL snapshot', rendered)
        self.assertIn('Wrapper rewrite time', rendered)
        self.assertIn('Click time', rendered)
        self.assertIn('unknown', rendered)
        self.assertIn('kept as separate testimony', rendered)


class TestZoneLessTargetTime(unittest.TestCase):

    def test_naive_target_time_keeps_low_timezone_confidence(self):
        observation = provenance.observe_url(
            'https://example.com/report?created=2026-11-28T10:00:00')
        self.assertEqual('low', observation.target_time.timezone_confidence)
        self.assertEqual('assumed-utc', observation.target_time.timezone_basis)
        self.assertIsNone(observation.target_time.timezone)


class TestOffline(unittest.TestCase):

    def test_comparison_never_makes_a_request(self):
        target = 'https://example.com/a?ts=2026-11-28T10:00:00Z'
        with mock.patch('requests.get') as get:
            provenance.compare_observations([
                {'source': 'rewritten', 'url': safe_links(target)},
                {'source': 'saved', 'url': target},
            ]).render_side_by_side()
        get.assert_not_called()


class TestThirdLayerTestimony(unittest.TestCase):

    def test_three_layers_and_a_repeated_reference_are_not_merged(self):
        target = 'https://example.com/landing?ts=2026-11-28T10:00:00Z'
        layer1 = safe_links(target, '638400000000000001')
        layer2 = safe_links(layer1, '638400000000000002')
        layer3 = safe_links(layer2, '638400000000000003')

        observations = provenance.extract_observations([
            {'source': 'gateway copy', 'url': layer3},
            {'source': 'mailbox copy', 'url': layer3},
        ])

        self.assertEqual(2, len(observations))
        for observation in observations:
            self.assertEqual(3, observation.wrapper_depth)
            self.assertEqual([1, 2, 3, 0],
                             [layer.layer for layer in observation.layers])
            self.assertEqual(
                {1, 2, 3},
                {time.layer for time in observation.wrapper_times})

        self.assertNotEqual(
            observations[0].observation_id, observations[1].observation_id)
        self.assertNotEqual(observations[0].source, observations[1].source)
        comparison = provenance.compare_observations(observations)
        self.assertEqual(2, len(comparison.rows()))
        self.assertEqual(1, len(comparison.overlaps))


class TestGraphProvenance(unittest.TestCase):

    def _parse(self, url):
        instance = Unfurl(remote_lookups=False)
        instance.add_to_queue(data_type='url', key=None, value=url)
        instance.parse_queue()
        return instance

    def test_safe_links_field7_is_labelled_wrapper_time(self):
        target = 'https://example.com/a?ts=2026-11-28T10:00:00Z'
        instance = self._parse(safe_links(target))

        wrapper_node = next(
            node for node in instance.nodes.values()
            if 'Wrapper time — Timestamp (Field 7)' in (node.label or ''))
        self.assertIn('wrapper layer', wrapper_node.hover)

        converted = [
            node for node in instance.nodes.values()
            if node.data_type == 'timestamp.datetime-ticks']
        self.assertEqual(1, len(converted))
        self.assertEqual('wrapper', converted[0].provenance['role'])
        self.assertEqual('wrapper-time', converted[0].provenance['kind'])

        click_nodes = [
            node for node in instance.nodes.values()
            if node.data_type == 'evidence.click-time']
        self.assertEqual(1, len(click_nodes))
        self.assertIn('unknown', click_nodes[0].label)

    def test_target_iso_time_is_marked_as_target_time(self):
        instance = self._parse('https://example.com/a?ts=2026-11-28T10:00:00Z')
        target_time = next(
            node for node in instance.nodes.values()
            if node.data_type == 'timestamp.iso8601')
        self.assertEqual('target', target_time.provenance['role'])
        self.assertEqual('target-time', target_time.provenance['kind'])
        self.assertEqual('high', target_time.provenance['timezone_confidence'])

    def test_naive_target_iso_time_reports_low_timezone_confidence(self):
        instance = self._parse('https://example.com/a?ts=2026-11-28T10:00:00')
        target_time = next(
            node for node in instance.nodes.values()
            if node.data_type == 'timestamp.iso8601')
        self.assertEqual('low', target_time.provenance['timezone_confidence'])
        self.assertEqual('assumed-utc', target_time.provenance['timezone_basis'])


class TestEvidenceCli(unittest.TestCase):

    def test_compare_accepts_two_labelled_urls(self):
        target = 'https://example.com/a?ts=2026-11-28T10:00:00Z'
        argv = [
            'unfurl', '--compare',
            f'Safe Links copy={safe_links(target)}',
            f'Saved original={target}',
        ]
        output = io.StringIO()
        with mock.patch.object(cli.sys, 'argv', argv), \
                contextlib.redirect_stdout(output):
            cli.command_line_interface()

        rendered = output.getvalue()
        self.assertIn('Safe Links copy', rendered)
        self.assertIn('Saved original', rendered)
        self.assertIn('Wrapper rewrite time', rendered)
        self.assertIn('Click time', rendered)
        self.assertIn('unknown', rendered)


if __name__ == '__main__':
    unittest.main()
