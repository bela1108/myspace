import json
import tempfile
import unittest
from pathlib import Path

from unfurl.core import Unfurl
from unfurl.corrections import ObservationGraph, load_corrections


REPO_ROOT = Path(__file__).resolve().parents[3]
ACCEPTANCE_GRAPH = REPO_ROOT / 'acceptance' / 'five_node_graph.json'


def _build_five_node_graph():
    graph = ObservationGraph()
    graph.add_observation('submission:first', kind='submission',
                          value='mail://message-1')
    graph.add_observation('submission:second', kind='submission',
                          value='mail://message-2')
    graph.add_observation('target:legacy', kind='target',
                          value='https://legacy.example/landing')
    graph.add_observation('target:corrected', kind='target',
                          value='https://corrected.example/landing')
    graph.add_observation('domain:legacy.example', kind='domain',
                          value='legacy.example')
    graph.add_dependency('submission:first', 'target:legacy',
                         edge_id='edge:first-target')
    graph.add_dependency('target:legacy', 'domain:legacy.example',
                         edge_id='edge:legacy-domain')
    graph.add_dependency('submission:first', 'target:corrected',
                         edge_id='edge:first-corrected')
    return graph


class TestAcceptanceGraph(unittest.TestCase):

    def setUp(self):
        self.graph = ObservationGraph.load(ACCEPTANCE_GRAPH)

    def test_the_acceptance_graph_has_exactly_five_observations(self):
        self.assertEqual(5, len(self.graph.nodes))

    def test_validity_matches_the_acceptance_file(self):
        expected = json.loads(ACCEPTANCE_GRAPH.read_text(encoding='utf-8'))['expected']

        self.assertEqual(expected['valid_nodes'], list(self.graph.active_nodes))
        self.assertEqual(expected['invalid_nodes'], list(self.graph.invalid_nodes))
        self.assertEqual(expected['valid_edges'], list(self.graph.active_edges))
        self.assertEqual(
            expected['invalid_edges'],
            [edge_id for edge_id, edge in self.graph.edges.items() if not edge.valid])

    def test_the_late_independent_edge_survives_correction_replays(self):
        correction = load_corrections(ACCEPTANCE_GRAPH)[0]

        for _ in range(2):
            result = self.graph.apply_correction(correction)
            self.assertTrue(result.duplicate)
            self.assertFalse(result.applied)

        self.assertTrue(self.graph.is_valid('domain:legacy.example'))
        self.assertTrue(self.graph.is_valid('edge:second-domain'))
        self.assertTrue(self.graph.is_valid('target:corrected'))
        self.assertFalse(self.graph.is_valid('target:legacy'))


class TestPropagation(unittest.TestCase):

    def test_retraction_invalidates_a_solely_derived_observation(self):
        graph = _build_five_node_graph()
        result = graph.apply_correction({
            'id': 'correction:legacy',
            'target_type': 'observation',
            'target_id': 'target:legacy',
        })

        self.assertTrue(result.applied)
        self.assertIn('domain:legacy.example', result.invalidated)
        self.assertFalse(graph.is_valid('domain:legacy.example'))
        self.assertFalse(graph.is_valid('edge:legacy-domain'))
        self.assertTrue(graph.is_valid('target:corrected'))

    def test_independent_source_keeps_the_observation_valid(self):
        graph = _build_five_node_graph()
        graph.add_dependency('submission:second', 'domain:legacy.example',
                             edge_id='edge:second-domain')
        result = graph.apply_correction({
            'id': 'correction:legacy',
            'target_type': 'observation',
            'target_id': 'target:legacy',
        })

        self.assertTrue(graph.is_valid('domain:legacy.example'))
        self.assertIn('domain:legacy.example', result.surviving_independent)
        self.assertFalse(graph.is_valid('target:legacy'))

    def test_the_same_correction_twice_does_not_remove_a_late_edge(self):
        graph = _build_five_node_graph()
        correction = {
            'id': 'correction:legacy',
            'target_type': 'observation',
            'target_id': 'target:legacy',
        }
        graph.apply_correction(correction)
        self.assertFalse(graph.is_valid('domain:legacy.example'))

        graph.add_dependency('submission:second', 'domain:legacy.example',
                             edge_id='edge:second-domain')
        self.assertTrue(graph.is_valid('domain:legacy.example'))

        first_replay = graph.apply_correction(correction)
        second_replay = graph.apply_correction(correction)
        self.assertTrue(first_replay.duplicate)
        self.assertTrue(second_replay.duplicate)
        self.assertTrue(graph.is_valid('edge:second-domain'))
        self.assertTrue(graph.is_valid('domain:legacy.example'))

    def test_an_endpoint_correction_binds_the_edge_seen_first(self):
        graph = ObservationGraph()
        graph.add_observation('a')
        graph.add_observation('b')
        graph.add_dependency('a', 'b', edge_id='edge:first')

        correction = {
            'id': 'correction:a-b',
            'target_type': 'dependency',
            'source': 'a',
            'target': 'b',
        }
        result = graph.apply_correction(correction)
        self.assertEqual('edge:first', result.target_id)

        graph.add_dependency('a', 'b', edge_id='edge:confirmed-later')
        replay = graph.apply_correction(correction)
        self.assertTrue(replay.duplicate)
        same_correction_new_id = {**correction, 'id': 'correction:a-b-again'}
        replay_new_id = graph.apply_correction(same_correction_new_id)
        self.assertTrue(replay_new_id.duplicate)
        self.assertFalse(graph.is_valid('edge:first'))
        self.assertTrue(graph.is_valid('edge:confirmed-later'))

    def test_a_pending_correction_applies_when_its_target_arrives(self):
        graph = ObservationGraph()
        pending = graph.apply_correction({
            'id': 'correction:late-target',
            'target_type': 'observation',
            'target_id': 'target:later',
        })
        self.assertTrue(pending.pending)

        graph.add_observation('target:later')
        replayed = graph.replay_pending()
        self.assertEqual(1, len(replayed))
        self.assertTrue(replayed[0].applied)
        self.assertFalse(graph.is_valid('target:later'))


class TestSerialisation(unittest.TestCase):

    def test_graph_and_corrections_round_trip(self):
        graph = ObservationGraph.load(ACCEPTANCE_GRAPH)
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / 'graph.json'
            graph.save(path)
            reloaded = ObservationGraph.load(path)

        self.assertEqual(5, len(reloaded.nodes))
        self.assertEqual(list(graph.active_nodes), list(reloaded.active_nodes))
        self.assertEqual(list(graph.active_edges), list(reloaded.active_edges))


class TestUnfurlIntegration(unittest.TestCase):

    def setUp(self):
        self.unfurl = Unfurl(remote_lookups=False)
        self.first = self.unfurl.create_node(
            'submission', None, 'mail-1', 'mail-1', None)
        self.second = self.unfurl.create_node(
            'submission', None, 'mail-2', 'mail-2', None)
        self.legacy = self.unfurl.create_node(
            'target', None, 'legacy', 'legacy', None, parent_id=self.first)
        self.corrected = self.unfurl.create_node(
            'target', None, 'corrected', 'corrected', None, parent_id=self.first)
        self.domain = self.unfurl.create_node(
            'domain', None, 'legacy.example', 'legacy.example', None,
            parent_id=self.legacy)

    def _correct_legacy_target(self):
        return self.unfurl.apply_correction({
            'id': 'correction:legacy',
            'target_type': 'observation',
            'target_id': self.legacy,
        })

    def test_corrected_graph_prunes_stale_nodes_and_edges(self):
        result = self._correct_legacy_target()

        self.assertTrue(result.applied)
        self.assertFalse(self.unfurl.is_valid(self.legacy))
        self.assertFalse(self.unfurl.is_valid(self.domain))
        node_ids = [node['node_id'] for node in self.unfurl.generate_full_json()['nodes']]
        self.assertEqual([self.first, self.second, self.corrected], node_ids)
        edge_pairs = [(source.node_id, target.node_id)
                      for source, target in self.unfurl.generate_full_json()['edges']]
        self.assertEqual([(self.first, self.corrected)], edge_pairs)

    def test_late_independent_support_and_duplicate_replay(self):
        self._correct_legacy_target()
        self.unfurl.graph.add_edge(
            self.unfurl.nodes[self.second], self.unfurl.nodes[self.domain])
        self.unfurl.recompute_validity()
        self.assertTrue(self.unfurl.is_valid(self.domain))

        replay = self._correct_legacy_target()
        self.assertTrue(replay.duplicate)
        self.assertTrue(self.unfurl.is_valid(self.domain))
        self.assertTrue(self.unfurl.is_valid((self.second, self.domain)))


if __name__ == '__main__':
    unittest.main()
