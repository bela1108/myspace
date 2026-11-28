"""Unit tests for replacement divergence proofs."""
import importlib.resources
import json
import pathlib
import unittest

from plyara.replacement import build_replacement_proof
from plyara.replacement import detect_rule_conflicts
from plyara.replacement import render_replacement_markdown
from plyara.utils import parse_rule_sources


class TestReplacementProof(unittest.TestCase):
    """Check order-independent replacement divergence analysis."""

    def setUp(self):
        """Load legacy and candidate rule sources from test data."""
        self.data = importlib.resources.files('tests.data.replacement')
        self.legacy = {'legacy.yar': self.data.joinpath('legacy.yar').read_text()}
        self.approval_a = {
            'primary.yar': self.data.joinpath('approval_a').joinpath('primary.yar').read_text(),
            'secondary.yar': self.data.joinpath('approval_a').joinpath('secondary.yar').read_text(),
        }
        self.approval_b = {
            'primary.yar': self.data.joinpath('approval_b').joinpath('primary.yar').read_text(),
        }

    def _proof(self, candidate_order=('approval_a', 'approval_b'), a_file_order=('primary.yar', 'secondary.yar')):
        approval_a = {name: self.approval_a[name] for name in a_file_order}
        candidates = {'approval_a': approval_a, 'approval_b': self.approval_b}
        ordered = {candidate_id: candidates[candidate_id] for candidate_id in candidate_order}
        return build_replacement_proof(self.legacy, ordered)

    def test_unique_tasks(self):
        """Tasks available from exactly one allowed candidate are unique."""
        proof = self._proof()

        expected = {
            'old_a_only': 'approval_a',
            'old_b_only': 'approval_b',
            'old_restricted': 'approval_b',
        }

        self.assertEqual(proof['unique'], expected)

    def test_ambiguous_tasks(self):
        """Tasks available from both allowed candidates require a choice."""
        proof = self._proof()

        expected = {
            'old_same': ['approval_a', 'approval_b'],
            'old_shared': ['approval_a', 'approval_b'],
        }

        self.assertEqual(proof['ambiguous'], expected)

    def test_conflicted_task(self):
        """A candidate with two divergent definitions is reported as conflicted."""
        proof = self._proof()

        self.assertEqual(proof['conflicted'], {'old_contested': ['approval_a']})
        self.assertNotIn('old_contested', proof['unique'])
        self.assertNotIn('old_contested', proof['ambiguous'])

        conflict = proof['conflicts']['old_contested'][0]
        self.assertEqual(conflict['candidate'], 'approval_a')
        self.assertEqual(len(conflict['hashes']), 2)

    def test_unmatched_task(self):
        """A task with no replacement is reported as unmatched."""
        proof = self._proof()

        self.assertEqual(proof['unmatched'], ['old_orphan'])

    def test_divergence_proof(self):
        """Divergent replacements differ by hash while identical logic does not."""
        proof = self._proof()

        entries = {(entry['task'], entry['left'], entry['right']): entry for entry in proof['divergence']}

        self.assertTrue(entries[('old_shared', 'approval_a', 'approval_b')]['diverged'])
        self.assertFalse(entries[('old_same', 'approval_a', 'approval_b')]['diverged'])

    def test_conflict_is_not_removed_by_load_order(self):
        """Reordering files must not hide the duplicate-name conflict."""
        forward = self._proof()
        reverse = self._proof(a_file_order=('secondary.yar', 'primary.yar'))

        for proof in (forward, reverse):
            hashes = proof['conflicts']['old_contested'][0]['hashes']
            sources = [entry['source'] for entry in proof['conflicts']['old_contested'][0]['definitions']]
            self.assertEqual(len(hashes), 2)
            self.assertEqual(sorted(sources), ['primary.yar', 'secondary.yar'])

        self.assertEqual(json.dumps(forward, sort_keys=True), json.dumps(reverse, sort_keys=True))

    def test_report_is_candidate_order_independent(self):
        """Reordering candidate sets must not change the proof."""
        forward = self._proof(candidate_order=('approval_a', 'approval_b'))
        reverse = self._proof(candidate_order=('approval_b', 'approval_a'))

        self.assertEqual(json.dumps(forward, sort_keys=True), json.dumps(reverse, sort_keys=True))

    def test_name_preserving_replacements_are_ambiguous(self):
        """Candidates that reuse the legacy name still count as replacements."""
        legacy = 'rule old_name { condition: true }'
        candidates = {
            'approval_a': 'rule old_name { strings: $a = "one" condition: $a }',
            'approval_b': 'rule old_name { strings: $a = "two" condition: $a }',
        }

        proof = build_replacement_proof({'legacy.yar': legacy}, candidates)

        self.assertEqual(proof['ambiguous'], {'old_name': ['approval_a', 'approval_b']})
        self.assertTrue(proof['divergence'][0]['diverged'])

    def test_fixtures_use_plain_placeholder_strings(self):
        """Fixtures contain only ordinary text placeholders, not regex or byte strings."""
        sources = {'legacy.yar': self.legacy['legacy.yar']}
        sources.update({f'approval_a/{name}': text for name, text in self.approval_a.items()})
        sources.update({f'approval_b/{name}': text for name, text in self.approval_b.items()})

        for record in parse_rule_sources(sources):
            for entry in record['rule'].get('strings', list()):
                with self.subTest(source=record['source'], rule=record['rule']['rule_name']):
                    self.assertEqual(entry['type'], 'text')
                    self.assertTrue(entry['value'].replace('-', '').isalpha(), entry['value'])

    def test_parse_rule_sources_uses_an_independent_parser_per_source(self):
        """Parsing one source must not leak rules into another source."""
        sources = {
            'first.yar': 'rule first { condition: true }',
            'second.yar': 'rule second { condition: false }',
        }

        records = parse_rule_sources(sources)

        self.assertEqual([record['source'] for record in records], ['first.yar', 'second.yar'])
        self.assertEqual([record['rule']['rule_name'] for record in records], ['first', 'second'])

    def test_duplicate_candidate_identifier_is_rejected(self):
        """A candidate identifier must identify exactly one candidate set."""
        candidates = [('approval_a', self.approval_a), ('approval_a', self.approval_b)]

        with self.assertRaises(ValueError):
            build_replacement_proof(self.legacy, candidates)

    def test_detect_rule_conflicts_across_source_order(self):
        """A reused rule name stays conflicted in either source order."""
        primary = self.approval_a['primary.yar']
        secondary = self.approval_a['secondary.yar']

        forward = detect_rule_conflicts({'primary.yar': primary, 'secondary.yar': secondary})
        reverse = detect_rule_conflicts({'secondary.yar': secondary, 'primary.yar': primary})

        self.assertEqual(len(forward['new_contested']['hashes']), 2)
        self.assertEqual(json.dumps(forward, sort_keys=True), json.dumps(reverse, sort_keys=True))

    def test_detect_rule_conflicts_within_one_source(self):
        """Two divergent definitions in one source are still reported."""
        source = '\n'.join([
            'rule duplicated { strings: $a = "one" condition: $a }',
            'rule duplicated { strings: $a = "two" condition: $a }',
        ])

        conflicts = detect_rule_conflicts({'duplicated.yar': source})

        self.assertEqual(len(conflicts['duplicated']['hashes']), 2)

    def test_committed_proof_matches_analysis(self):
        """The checked-in example proof is regenerated from the fixtures."""
        proof = build_replacement_proof(self.legacy, {'approval_a': self.approval_a, 'approval_b': self.approval_b})
        expected_path = pathlib.Path(__file__).parent.parent / 'examples' / 'replacement_divergence.json'
        expected = expected_path.read_text(encoding='utf-8')

        self.assertEqual(expected, json.dumps(proof, indent=2, sort_keys=True) + '\n')

    def test_committed_markdown_matches_analysis(self):
        """The checked-in Markdown proof is regenerated from the fixtures."""
        proof = build_replacement_proof(self.legacy, {'approval_a': self.approval_a, 'approval_b': self.approval_b})
        expected_path = pathlib.Path(__file__).parent.parent / 'examples' / 'replacement_divergence.md'

        self.assertEqual(expected_path.read_text(encoding='utf-8'), render_replacement_markdown(proof))


if __name__ == '__main__':
    unittest.main()
