import json
import types
import unittest

from unfurl.core import Unfurl
from unfurl.review import (
    AmbiguousBranch, ExplanationStep, Observation, ReviewQueue)


INPUT = 'https://history.example/search?q=cats&source=browser'


def offline_parser(module_name, value, hover):
    """A tiny parser that adds one differently-explained ``q`` observation."""
    module = types.ModuleType(module_name)

    def run(unfurl, node):
        if node.node_id != 1 or node.data_type != 'url':
            return
        unfurl.add_to_queue(
            data_type='url.query.pair', key='q', value=value,
            label=f'q: {value}', hover=hover, parent_id=node.node_id)

    module.run = run
    return module


HISTORY_PARSER = offline_parser(
    'offline_history', 'cats', 'Entered into the browser search box')
REDIRECT_PARSER = offline_parser(
    'offline_redirect', 'cats', 'Decoded from a redirect parameter')


def run_fixture(parser_order):
    """Run the same browser-history input through parsers in a given order."""
    unfurl = Unfurl(remote_lookups=False, parsers=parser_order)
    unfurl.add_to_queue(data_type='url', key=None, value=INPUT)
    unfurl.parse_queue()

    observations = unfurl.collect_review_candidates(
        data_type='url.query.pair', key='q')
    for observation in observations:
        unfurl.review_queue.submit(observation)
    return unfurl, observations


def by_parser(observations, parser_name):
    return next(item for item in observations if item.parser == parser_name)


class TestObservationIdentity(unittest.TestCase):

    def test_same_field_same_value_different_evidence_stays_separate(self):
        unfurl, observations = run_fixture([HISTORY_PARSER, REDIRECT_PARSER])
        history = by_parser(observations, 'offline_history')
        redirect = by_parser(observations, 'offline_redirect')

        self.assertEqual('url.query.pair', history.data_type)
        self.assertEqual(history.data_type, redirect.data_type)
        self.assertEqual(history.key, redirect.key)
        self.assertEqual(history.value, redirect.value)
        self.assertNotEqual(history.content_id, redirect.content_id)
        self.assertEqual(1, history.parent_id)
        self.assertEqual(INPUT, history.original_input.value)
        self.assertIn('browser search box',
                      history.explanation_path[-1].explanation)
        self.assertIn('redirect parameter',
                      redirect.explanation_path[-1].explanation)
        self.assertEqual(2, len(unfurl.review_queue.candidates()))

    def test_parent_identity_is_part_of_content_identity(self):
        step = ExplanationStep(data_type='url', value=INPUT)
        first = Observation(
            data_type='descriptor', key='Kind', value='search', parent_id=1,
            parent_content_id='sha256:first-parent', explanation_path=(step,))
        second = Observation(
            data_type='descriptor', key='Kind', value='search', parent_id=1,
            parent_content_id='sha256:second-parent', explanation_path=(step,))

        self.assertNotEqual(first.content_id, second.content_id)

    def test_identical_content_from_two_nodes_merges_but_history_remains(self):
        step = ExplanationStep(data_type='url', value=INPUT)
        first = Observation(
            data_type='url.query.pair', key='q', value='cats', parent_id=1,
            parent_content_id='sha256:parent', explanation_path=(step,),
            parser='offline_history', node_id=2)
        second = Observation(
            data_type='url.query.pair', key='q', value='cats', parent_id=1,
            parent_content_id='sha256:parent', explanation_path=(step,),
            parser='offline_history', node_id=9)

        queue = ReviewQueue()
        queue.submit(first)
        queue.submit(second)

        self.assertEqual(1, len(queue.candidates()))
        self.assertEqual((2, 9), queue.candidates()[0].node_ids)
        self.assertEqual(2, len(queue.history()))
        self.assertEqual(9, queue.get(9).node_id)

    def test_enqueue_accepts_value_path_and_parent_together(self):
        step = ExplanationStep(data_type='url', value=INPUT, node_id=1)
        queue = ReviewQueue()

        observation = queue.enqueue(
            'search', (step,), parent_id=1, data_type='descriptor', key='Kind')

        self.assertEqual('search', observation.value)
        self.assertEqual((step,), observation.explanation_path)
        self.assertEqual(1, observation.parent_id)

        same = queue.submit(
            'search', (step,), 1, data_type='descriptor', key='Kind')
        self.assertEqual(observation.content_id, same.content_id)


class TestSwappedOfflineParsers(unittest.TestCase):

    def test_swapping_parser_order_does_not_change_branch_identity(self):
        _, first_observations = run_fixture([HISTORY_PARSER, REDIRECT_PARSER])
        _, second_observations = run_fixture([REDIRECT_PARSER, HISTORY_PARSER])

        first = by_parser(first_observations, 'offline_history')
        second = by_parser(second_observations, 'offline_history')

        # The queue is content-addressed: the graph node numbers are different,
        # but the branch the analyst sees and can accept is the same.
        self.assertNotEqual(first.node_id, second.node_id)
        self.assertEqual(first.content_id, second.content_id)

    def test_human_acceptance_follows_content_not_parser_order(self):
        first_run, first_observations = run_fixture([HISTORY_PARSER, REDIRECT_PARSER])
        second_run, second_observations = run_fixture([REDIRECT_PARSER, HISTORY_PARSER])

        first_branch = by_parser(first_observations, 'offline_history')
        second_branch = by_parser(second_observations, 'offline_history')

        first_run.accept_review_branch(
            first_branch.content_id, reviewer='analyst', note='search box evidence')
        second_run.accept_review_branch(
            second_branch.content_id, reviewer='analyst', note='search box evidence')

        accepted_first = first_run.review_queue.accepted_branch
        accepted_second = second_run.review_queue.accepted_branch
        self.assertEqual(accepted_first.content_id, accepted_second.content_id)
        self.assertEqual(
            accepted_first.to_dict(include_aliases=False),
            accepted_second.to_dict(include_aliases=False))

    def test_accepting_another_branch_keeps_the_old_observation(self):
        unfurl, observations = run_fixture([HISTORY_PARSER, REDIRECT_PARSER])
        history = by_parser(observations, 'offline_history')
        redirect = by_parser(observations, 'offline_redirect')

        unfurl.accept_review_branch(history.content_id, reviewer='analyst')
        unfurl.accept_review_branch(redirect.content_id, reviewer='analyst')

        queue = unfurl.review_queue
        self.assertEqual(redirect.content_id, queue.accepted_id)
        self.assertEqual(history.value, queue.get(history.content_id).value)
        self.assertIn(history.content_id,
                      {observation.content_id for observation in queue.history()})

        self.assertEqual(2, len(queue.decisions()))
        self.assertEqual(history.content_id, queue.decisions()[0].branch_id)
        self.assertEqual(2, queue.decisions()[1].sequence)
        self.assertEqual(history.content_id, queue.decisions()[1].previous_branch_id)

    def test_content_selector_refuses_to_guess_between_branches(self):
        unfurl, _ = run_fixture([HISTORY_PARSER, REDIRECT_PARSER])

        with self.assertRaises(AmbiguousBranch):
            unfurl.accept_review_branch(data_type='url.query.pair', key='q', value='cats')


class TestTraceToOriginalInput(unittest.TestCase):

    def test_accepted_branch_walks_to_input_level_by_level(self):
        unfurl, observations = run_fixture([HISTORY_PARSER, REDIRECT_PARSER])
        history = by_parser(observations, 'offline_history')
        unfurl.accept_review_branch(history.content_id)

        branch = unfurl.review_queue.accepted_branch
        steps = list(branch.walk_to_input())

        self.assertEqual(['url.query.pair', 'url'], [step.data_type for step in steps])
        self.assertEqual('cats', steps[0].value)
        self.assertEqual(INPUT, steps[-1].value)
        self.assertEqual(INPUT, branch.original_input.value)
        self.assertEqual(INPUT, branch.ancestry[0].value)
        self.assertEqual(('cats', INPUT), branch.values_to_input())

    def test_unfurl_can_trace_an_unaccepted_node_too(self):
        unfurl, observations = run_fixture([HISTORY_PARSER, REDIRECT_PARSER])
        redirect = by_parser(observations, 'offline_redirect')

        branch = unfurl.trace_to_input(redirect.node_id)
        self.assertEqual(redirect.content_id, branch.content_id)
        self.assertEqual(INPUT, branch.trace_to_input()[-1].value)

    def test_review_json_is_stable_and_serializable(self):
        unfurl, observations = run_fixture([HISTORY_PARSER, REDIRECT_PARSER])
        history = by_parser(observations, 'offline_history')
        unfurl.accept_review_branch(history.content_id, reviewer='analyst')

        report = unfurl.generate_review_json()
        encoded = json.dumps(report, sort_keys=True)
        decoded = json.loads(encoded)

        self.assertEqual(2, len(decoded['candidates']))
        self.assertEqual(history.content_id, decoded['accepted_id'])
        self.assertEqual(INPUT, decoded['accepted_branch']['ancestry'][0]['value'])

    def test_conflicts_only_keeps_same_named_fields(self):
        unfurl, _ = run_fixture([HISTORY_PARSER, REDIRECT_PARSER])
        unfurl.review_queue.reset()

        observations = unfurl.queue_for_review(
            data_type='url.query.pair', key='q', conflicts_only=True)
        self.assertEqual(2, len(observations))
        self.assertEqual(2, len(unfurl.review_queue.candidates()))


class TestRealUnfurlGraph(unittest.TestCase):

    def test_duplicate_query_names_keep_real_parser_provenance(self):
        value = 'https://example.com/search?q=cats&q=dogs'
        unfurl = Unfurl(remote_lookups=False)
        unfurl.add_to_queue(data_type='url', key=None, value=value)
        unfurl.parse_queue()

        observations = unfurl.collect_review_candidates(
            data_type='url.query.pair', key='q')
        self.assertEqual({'cats', 'dogs'}, {item.value for item in observations})

        for observation in observations:
            self.assertEqual('parse_url', observation.parser)
            self.assertEqual(
                ['url.query.pair', 'url.query', 'url'],
                [step.data_type for step in observation.walk_to_input()])
            self.assertEqual(value, observation.original_input.value)


if __name__ == '__main__':
    unittest.main()
