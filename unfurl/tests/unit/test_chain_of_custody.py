import unittest

from unfurl.chain_of_custody import (
    MISSING_DERIVATION,
    MANUAL_SOURCE,
    PARSER_SOURCE,
    PENDING_REVIEW,
    RETAINED,
    REVOKED_CONFIRMATION,
    reconcile_graph,
)
from unfurl.core import Unfurl


def node(node_id, data_type, value, **kwargs):
    result = {
        'node_id': node_id,
        'data_type': data_type,
        'key': None,
        'value': value,
        'label': value,
    }
    result.update(kwargs)
    return result


def edge(parent_id, child_id, title, parser, label=None):
    return {
        'from': parent_id,
        'to': child_id,
        'title': title,
        'label': label,
        'parser': parser,
    }


def graph_with_duplicate_paths():
    nodes = [
        node(1, 'url', 'https://example.test/data'),
        node(2, 'string', 'encoded-value'),
        node(3, 'descriptor', 'shared fact'),
        node(4, 'descriptor', 'manual fact', manual=True),
        node(5, 'descriptor', 'new parser fact'),
    ]
    edges = [
        edge(1, 2, 'URL Parsing Functions', 'url'),
        edge(1, 3, 'URL Parsing Functions', 'url'),
        edge(2, 3, 'Base64 Parser', 'base64'),
        edge(1, 4, 'Analyst Note', 'manual'),
        edge(1, 5, 'Hash Parser', 'hash'),
    ]
    return {'nodes': nodes, 'edges': edges}


class TestChainOfCustodyReconciliation(unittest.TestCase):

    def test_new_derivation_is_pending_with_each_actual_source(self):
        result = reconcile_graph(graph_with_duplicate_paths(), {'nodes': [], 'edges': []})

        pending = {item['node']['node_id']: item for item in result['pending_review']}
        self.assertEqual([2, 3, 5], sorted(pending))
        self.assertEqual(PENDING_REVIEW, pending[3]['status'])
        self.assertEqual(PENDING_REVIEW, pending[3]['review_status'])
        self.assertIs(result['review_items'], result['pending_review'])

        sources = pending[3]['sources']
        self.assertEqual(2, len(sources))
        self.assertTrue(all(source['type'] == PARSER_SOURCE for source in sources))
        self.assertEqual(
            [[1, 2, 3], [1, 3]],
            sorted([[item['node_id'] for item in source['path']] for source in sources]))
        self.assertEqual(
            ['Base64 Parser', 'URL Parsing Functions'],
            sorted(source['edge_title'] for source in sources))
        self.assertEqual(['base64', 'url'], sorted(source['plugin'] for source in sources))

    def test_manual_supplement_is_retained_even_without_prior_attestation(self):
        result = reconcile_graph(graph_with_duplicate_paths(), {'nodes': [], 'edges': []})

        manual = next(item for item in result['retained'] if item['node']['node_id'] == 4)
        self.assertEqual(RETAINED, manual['status'])
        self.assertEqual(MANUAL_SOURCE, manual['sources'][0]['type'])
        self.assertEqual([4], [step['node_id'] for step in manual['sources'][0]['path']])
        self.assertNotIn(4, [item['node']['node_id'] for item in result['pending_review']])

    def test_existing_attestation_and_explicit_approval_are_retained(self):
        current = graph_with_duplicate_paths()
        result = reconcile_graph(
            current,
            current,
            attestations=[{'node_id': 3}],
            approvals=[{'node_id': 5}])

        self.assertEqual([], result['pending_review'])
        statuses = {item['node']['node_id']: item['status'] for item in result['retained']}
        self.assertEqual(RETAINED, statuses[3])
        self.assertEqual(RETAINED, statuses[5])

    def test_missing_derivation_and_revoked_confirmation_remain_separate(self):
        previous = graph_with_duplicate_paths()
        previous['nodes'].append(node(6, 'descriptor', 'removed manual note', manual=True))
        current_nodes = [
            node(1, 'url', 'https://example.test/data'),
            node(2, 'string', 'encoded-value'),
            node(4, 'descriptor', 'manual fact', manual=True),
        ]
        current_edges = [
            edge(1, 2, 'URL Parsing Functions', 'url'),
            edge(1, 4, 'Analyst Note', 'manual'),
        ]
        current = {'nodes': current_nodes, 'edges': current_edges}

        result = reconcile_graph(
            current,
            previous,
            attestations=[
                {'node_id': 3},
                {'node_id': 6},
            ])

        self.assertEqual([3], [item['node']['node_id'] for item in result['missing_derivations']])
        self.assertEqual(
            [3, 6],
            [item['attestation']['node_id'] for item in result['revoked_confirmations']])
        self.assertEqual(
            MISSING_DERIVATION,
            result['missing_derivations'][0]['status'])
        self.assertEqual(
            MISSING_DERIVATION,
            result['missing_derivations'][0]['review_status'])
        self.assertEqual(
            REVOKED_CONFIRMATION,
            result['revoked_confirmations'][0]['status'])
        self.assertEqual(
            REVOKED_CONFIRMATION,
            result['revoked_confirmations'][0]['review_status'])

    def test_visjs_graph_and_identity_matching_are_supported(self):
        current = graph_with_duplicate_paths()
        visjs_nodes = []
        for item in current['nodes']:
            visjs_nodes.append({
                'id': item['node_id'],
                'label': item['label'],
                'dataType': item['data_type'],
                'key': item['key'],
                'raw_value': item['value'],
            })
        visjs_edges = [
            {'source': item['from'], 'target': item['to'], 'title': item['title']}
            for item in current['edges']
        ]

        result = reconcile_graph(
            {'nodes': visjs_nodes, 'links': visjs_edges},
            {'nodes': [], 'edges': []},
            attestations=[{
                'dataType': 'descriptor',
                'key': None,
                'raw_value': 'shared fact',
                'label': 'shared fact',
            }])

        pending_ids = [item['node']['id'] for item in result['pending_review']]
        self.assertNotIn(3, pending_ids)
        self.assertIn(5, pending_ids)

    def test_manual_origin_and_identity_only_attestations_are_supported(self):
        current = {
            'nodes': [
                {'data_type': 'url', 'key': None, 'value': 'root', 'label': 'root'},
                {'data_type': 'descriptor', 'key': None, 'value': 'attested', 'label': 'attested'},
                {'data_type': 'descriptor', 'key': None, 'value': 'new', 'label': 'new'},
                {
                    'data_type': 'descriptor',
                    'key': None,
                    'value': 'manual',
                    'label': 'manual',
                    'origin': 'manual analyst note',
                },
            ],
            'edges': [
                {'parent': ('url', None, 'root', 'root'),
                 'child': ('descriptor', None, 'attested', 'attested')},
                {'parent': ('url', None, 'root', 'root'),
                 'child': ('descriptor', None, 'new', 'new')},
                {'parent': ('url', None, 'root', 'root'),
                 'child': ('descriptor', None, 'manual', 'manual')},
            ],
        }

        result = reconcile_graph(
            current,
            {'nodes': [], 'edges': []},
            attestations=[{
                'data_type': 'descriptor',
                'key': None,
                'value': 'attested',
                'label': 'attested',
            }])

        pending_values = [item['node']['value'] for item in result['pending_review']]
        self.assertNotIn('attested', pending_values)
        self.assertIn('new', pending_values)
        manual = next(item for item in result['retained'] if item['node']['value'] == 'manual')
        self.assertEqual(RETAINED, manual['status'])
        self.assertEqual(MANUAL_SOURCE, manual['sources'][0]['type'])

    def test_unfurl_graph_reports_multiple_real_generation_paths(self):
        previous = Unfurl(remote_lookups=False)
        root_id = previous.create_node('url', None, 'https://example.test/data', None, None)
        encoded_id = previous.create_node(
            'string', None, 'encoded-value', None, None, parent_id=root_id,
            incoming_edge_config={'title': 'URL Parsing Functions', 'label': 'u'})
        shared_id = previous.create_node(
            'descriptor', None, 'shared fact', None, None, parent_id=root_id,
            incoming_edge_config={'title': 'URL Parsing Functions', 'label': 'u'})

        current = Unfurl(remote_lookups=False)
        root_id = current.create_node('url', None, 'https://example.test/data', None, None)
        encoded_id = current.create_node(
            'string', None, 'encoded-value', None, None, parent_id=root_id,
            incoming_edge_config={'title': 'URL Parsing Functions', 'label': 'u'})
        shared_id = current.create_node(
            'descriptor', None, 'shared fact', None, None, parent_id=root_id,
            incoming_edge_config={'title': 'URL Parsing Functions', 'label': 'u'})
        current.graph.add_edge(current.nodes[encoded_id], current.nodes[shared_id])
        current.create_node(
            'descriptor', None, 'new parser fact', None, None, parent_id=root_id,
            incoming_edge_config={'title': 'Hash Parser', 'label': 'h'})

        result = current.reconcile_checkin(
            previous, attestations=[{'node_id': shared_id}])

        pending = {item['node']['node_id']: item for item in result['pending_review']}
        self.assertEqual([4], list(pending))
        shared = next(item for item in result['retained'] if item['node']['node_id'] == shared_id)
        self.assertEqual(
            [[1, 2, 3], [1, 3]],
            sorted([[step['node_id'] for step in source['path']]
                    for source in shared['sources']]))


if __name__ == '__main__':
    unittest.main()
