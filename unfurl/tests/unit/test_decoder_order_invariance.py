"""Offline decoder-ordering invariance tests.

The forensics lab runs Unfurl offline (remote_lookups=False) and parallelizes URL
interpretation, which can change the order the normal decoders run in. These tests
confirm that reordering the pure decoders (base32/base58/base64) does not change
what is observed: the graph's node and edge multisets, the provenance of every
observation, and the local budgets (node limit, link expansions, cycle stops) must
be identical for every order.

Everything is derived from one fixed seed, and mismatches are reported as a minimal
counterexample (the smallest lost/unexpected observations) rather than a full diff.
"""

import base64
import collections
import random
import string
import unittest
from unittest import mock

import unfurl.parsers
from unfurl.core import Unfurl

# One seed drives both fragment generation and the decoder shuffles, so a failure
# reproduces exactly.
SEED = 20261201

# The "normal decoders": pure value-to-value parsers with no structural role and no
# remote lookups. Permuting them among themselves must not lose observations.
DECODER_SUBSET = ('parse_base32', 'parse_base58', 'parse_base64')

# Canonical order plus this many seeded shuffles.
SHUFFLE_COUNT = 3


def generate_fragments(rng):
    """Bounded, legal fragments with a documented purpose each.

    - shared: one plaintext base64url-encoded twice, padded and unpadded. The two
      surface forms normalize to the same decoded value but arrive from different
      parents -- the minimal case of "same value, different provenance".
    - path: an unrelated encoded plaintext carried in a path segment.
    - control: an unrelated encoded plaintext in a second query parameter.

    Plaintexts are 11-13 lowercase-alphanumeric characters, so the base64url forms
    are URL-legal (no '+', '/', or '%') and clear the base64 parser's length gate.
    """
    alphabet = string.ascii_lowercase + string.digits

    def plaintext(length):
        return ''.join(rng.choice(alphabet) for _ in range(length))

    def b64url(text):
        return base64.urlsafe_b64encode(text.encode('ascii')).decode('ascii')

    shared = plaintext(11)
    path = plaintext(12)
    control = plaintext(13)
    assert len({shared, path, control}) == 3

    padded = b64url(shared)
    assert padded.endswith('='), 'the shared fragment must exercise padded vs unpadded'

    return {
        'shared_plaintext': shared,
        'shared_padded': padded,
        'shared_unpadded': padded.rstrip('='),
        'path_segment': b64url(path),
        'control': b64url(control),
    }


def build_url(fragments):
    return (
        f'https://example.com/{fragments["path_segment"]}'
        f'?x={fragments["shared_padded"]}'
        f'&y={fragments["shared_unpadded"]}'
        f'&z={fragments["control"]}'
    )


def decoder_orders(rng):
    """The canonical decoder order plus SHUFFLE_COUNT distinct seeded shuffles."""
    orders = [list(DECODER_SUBSET)]
    while len(orders) <= SHUFFLE_COUNT:
        candidate = list(DECODER_SUBSET)
        rng.shuffle(candidate)
        if candidate not in orders:
            orders.append(candidate)
    return orders


def parser_list_with_order(decoder_order):
    """unfurl.parsers.__all__ with only the decoder subset permuted in place."""
    names = list(unfurl.parsers.__all__)
    positions = [names.index(name) for name in DECODER_SUBSET]
    for position, name in zip(positions, decoder_order):
        names[position] = name
    return names


def graph_snapshot(test):
    """(node multiset, edge multiset) with full provenance and no node ids.

    A node's signature is its (data_type, key, value) plus the signatures of its
    parents, recursively -- so two nodes with the same normalized value but
    different ancestry are different observations and both must survive.
    """
    memo = {}

    def signature(node):
        if node.node_id not in memo:
            parent_ids = node.parent_id if isinstance(node.parent_id, list) else [node.parent_id]
            ancestors = tuple(sorted(
                signature(test.nodes[parent_id]) for parent_id in parent_ids if parent_id))
            memo[node.node_id] = ((node.data_type, node.key, repr(node.value)), ancestors)
        return memo[node.node_id]

    nodes = collections.Counter(signature(node) for node in test.graph.nodes())
    edges = collections.Counter(
        (signature(parent), signature(child),
         child.incoming_edge_config.get('label') if child.incoming_edge_config else None)
        for parent, child in test.graph.edges())
    return nodes, edges


def budget_snapshot(test):
    """The local budgets an offline run must respect, in comparable form."""
    return {
        'total_nodes': test.total_nodes,
        'node_limit': test.node_limit,
        'queue_drained': test.queue.empty(),
        'link_expansions_made': test.link_expansions_made,
        'cycle_stopped_nodes': sum(
            1 for node in test.nodes.values()
            if node.hover and 'stopped expanding' in node.hover),
    }


def minimal_counterexample(expected, actual, order):
    """The smallest observations on which two orders disagree, for assert messages."""
    lost = expected - actual
    unexpected = actual - expected

    def smallest(counter):
        return sorted(counter.elements(), key=repr)[:2]

    return (
        f'seed {SEED}, decoder order {order}: '
        f'{sum(lost.values())} observation(s) lost, {sum(unexpected.values())} unexpected. '
        f'Smallest lost: {smallest(lost)}; smallest unexpected: {smallest(unexpected)}')


class TestDecoderOrderInvariance(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        rng = random.Random(SEED)
        cls.fragments = generate_fragments(rng)
        cls.url = build_url(cls.fragments)
        cls.orders = decoder_orders(rng)
        cls.runs = {tuple(order): cls.run_with_order(cls.url, order) for order in cls.orders}

    @staticmethod
    def run_with_order(url, decoder_order):
        test = Unfurl(remote_lookups=False)
        test.add_to_queue(data_type='url', key=None, value=url)
        with mock.patch.object(unfurl.parsers, '__all__', parser_list_with_order(decoder_order)):
            test.parse_queue()
        return test

    def test_decoder_order_preserves_graph_multiplicity_and_provenance(self):
        baseline_nodes, baseline_edges = graph_snapshot(self.runs[tuple(self.orders[0])])
        for order in self.orders[1:]:
            nodes, edges = graph_snapshot(self.runs[tuple(order)])
            self.assertEqual(
                baseline_nodes, nodes,
                minimal_counterexample(baseline_nodes, nodes, order))
            self.assertEqual(
                baseline_edges, edges,
                minimal_counterexample(baseline_edges, edges, order))

    def test_decoder_order_preserves_local_budgets(self):
        baseline_budget = budget_snapshot(self.runs[tuple(self.orders[0])])
        self.assertLess(baseline_budget['total_nodes'], baseline_budget['node_limit'])
        self.assertTrue(baseline_budget['queue_drained'])
        self.assertEqual(0, baseline_budget['link_expansions_made'])
        self.assertEqual(0, baseline_budget['cycle_stopped_nodes'])
        for order in self.orders[1:]:
            self.assertEqual(
                baseline_budget, budget_snapshot(self.runs[tuple(order)]),
                f'seed {SEED}, decoder order {order}: local budget changed')

    def test_same_normalized_value_different_provenance_both_kept(self):
        """The padded and unpadded fragments decode to one value from two parents.

        Both decode observations must be kept, in every decoder order: they share a
        normalized value but their provenance (query parameter x vs y, padded vs
        unpadded surface form) differs, and each is separate evidence.
        """
        for order in self.orders:
            test = self.runs[tuple(order)]
            decoded = [node for node in test.nodes.values()
                       if node.data_type == 'string'
                       and node.value == self.fragments['shared_plaintext']]

            self.assertEqual(
                2, len(decoded),
                f'seed {SEED}, decoder order {order}: expected both decode observations '
                f'of {self.fragments["shared_plaintext"]!r} to be kept, found {len(decoded)}')
            self.assertNotEqual(decoded[0].node_id, decoded[1].node_id)

            parents = [test.get_predecessor_node(node)[0] for node in decoded]
            self.assertEqual(['x', 'y'], sorted(parent.key for parent in parents))
            self.assertEqual(
                sorted([self.fragments['shared_padded'], self.fragments['shared_unpadded']]),
                sorted(parent.value for parent in parents))

    def test_value_only_dedup_is_the_minimal_counterexample(self):
        """Why the comparison above tracks provenance: value-only dedup loses one.

        Keyed on (data_type, normalized value) alone, the two decode observations
        collapse to a single entry -- the smallest input on which a value-only
        comparison reports "no difference" while an observation is gone.
        """
        test = self.runs[tuple(self.orders[0])]
        decoded = [node for node in test.nodes.values()
                   if node.data_type == 'string'
                   and node.value == self.fragments['shared_plaintext']]

        value_only_keys = {(node.data_type, repr(node.value)) for node in decoded}
        provenance_keys = {
            (node.data_type, repr(node.value),
             test.get_predecessor_node(node)[0].key) for node in decoded}

        self.assertEqual(1, len(value_only_keys))
        self.assertEqual(2, len(provenance_keys))


if __name__ == '__main__':
    unittest.main()
