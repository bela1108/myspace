import unittest
import re

from unfurl.core import Unfurl, run


TEST_URL = (
    'https://example.com/next?redirect=mailto%3Avictim.person%40mail.example'
    '%3Fsubject%3Dcase&email=victim.person@mail.example'
)


def labels(graph):
    return {node['id']: node['label'] for node in graph['nodes']}


class TestGraphPseudonymization(unittest.TestCase):

    def test_same_identifier_is_consistent_across_parent_and_descendants(self):
        first = run(TEST_URL, pseudonymize=True, case_id='case-123')
        second = run(TEST_URL, pseudonymize=True, case_id='case-123')

        self.assertEqual(first, second)

        root_label = labels(first)[1]
        query_label = labels(first)[5]
        redirect_label = labels(first)[9]
        email_label = labels(first)[10]

        aliases = set(re.findall(r'EMAIL-LOCAL-\d{3}-[0-9a-f]{16}', ' '.join(
            (root_label, query_label, redirect_label, email_label))))
        self.assertEqual(1, len(aliases))
        alias = next(iter(aliases))
        for label in (root_label, query_label, redirect_label, email_label):
            self.assertIn(alias, label)
        self.assertIn('example.com', root_label)
        self.assertIn('DOMAIN-', email_label)
        self.assertNotIn('victim.person', str(first))

    def test_same_identifier_gets_different_symbols_in_another_case(self):
        first = run(TEST_URL, pseudonymize=True, case_id='case-123')
        second = run(TEST_URL, pseudonymize=True, case_id='case-456')

        self.assertNotEqual(labels(first), labels(second))
        self.assertNotIn(labels(first)[1], labels(second).values())
        self.assertIn('example.com', labels(second)[1])
        self.assertNotIn('victim.person', str(second))

    def test_full_json_pseudonymizes_text_without_changing_edge_provenance(self):
        unfurl = Unfurl(remote_lookups=False)
        unfurl.add_to_queue(data_type='url', key=None, value=TEST_URL)
        unfurl.parse_queue()
        original_edges = unfurl.generate_json()['edges']

        exported = unfurl.generate_full_json(pseudonymize=True, case_id='case-123')

        self.assertNotIn('victim.person', str(exported))
        self.assertEqual(
            [node['node_id'] for node in exported['nodes']],
            list(unfurl.nodes))
        pseudonymous_edges = run(TEST_URL, pseudonymize=True, case_id='case-123')['edges']
        self.assertEqual(original_edges, pseudonymous_edges)
        self.assertNotIn('victim.person', str(exported['edges']))
        edge_config = exported['nodes'][1]['incoming_edge_config']
        self.assertEqual('URL Parsing Functions', edge_config['title'])

    def test_private_url_host_is_replaced_but_public_host_is_retained(self):
        graph = run(
            'https://private.corp/reset?email=victim.person@mail.example',
            pseudonymize=True, case_id='case-123')

        exported = str(graph)
        self.assertIn('DOMAIN-', exported)
        self.assertNotIn('private.corp', exported)
        self.assertNotIn('mail.example', exported)
        self.assertNotIn('victim.person', exported)

        public_graph = run(
            'https://example.com/reset?email=victim.person@mail.example',
            pseudonymize=True, case_id='case-123')
        public_export = str(public_graph)
        self.assertIn('example.com', public_export)
        self.assertNotIn('victim.person', public_export)

    def test_mailto_and_url_userinfo_are_pseudonymized(self):
        mailto_graph = run(
            'mailto:victim.person@mail.example?cc=other.person@mail.example',
            pseudonymize=True, case_id='case-123')
        mailto_blob = str(mailto_graph)
        self.assertNotIn('victim.person', mailto_blob)
        self.assertNotIn('other.person', mailto_blob)
        self.assertIn('Mailto Parsing Functions', str(mailto_graph['edges']))

        userinfo_graph = run(
            'https://victim.person:hunter2@private.corp/profile?u=victim.person',
            pseudonymize=True, case_id='case-123')
        userinfo_blob = str(userinfo_graph)
        self.assertNotIn('victim.person', userinfo_blob)
        self.assertNotIn('hunter2', userinfo_blob)
        self.assertNotIn('private.corp', userinfo_blob)
        self.assertIn('URL-USER-', userinfo_blob)
        self.assertIn('URL-PASSWORD-', userinfo_blob)

    def test_internal_hosts_and_ip_addresses_are_not_treated_as_public(self):
        internal_urls = (
            'http://10.20.30.40/path',
            'http://localhost/path',
            'https://service.internal/path'
        )
        for raw in internal_urls:
            exported = str(run(raw, pseudonymize=True, case_id='case-123'))
            self.assertIn('DOMAIN-', exported)
            self.assertNotIn(raw.split('/')[2], exported)

    def test_case_id_is_required(self):
        with self.assertRaises(ValueError):
            run(TEST_URL, pseudonymize=True)

if __name__ == '__main__':
    unittest.main()
