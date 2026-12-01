# Copyright 2025 plyara Maintainers
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Unit tests for offline rule impact analysis."""
import pathlib
import unittest

from plyara.core import Plyara
from plyara.impact import analyze_impact
from plyara.impact import extract_rule_references


DATA = pathlib.Path(__file__).resolve().parent / 'data' / 'impact'


def approved_rules(report):
    """Return approved rules as a set of (source, rule) tuples."""
    return {(item['source'], item['rule']) for item in report['approve']}


def review_kinds(report):
    """Return the set of review item kinds in a report."""
    return {item['kind'] for item in report['review']}


class TestRuleReferences(unittest.TestCase):
    """Check condition reference extraction used by the analysis."""

    def test_filters_modules_strings_functions_and_loop_variables(self):
        """Only bare rule-like identifiers should survive extraction."""
        rules = Plyara(store_raw_sections=False).parse_string('''
            import "pe"

            rule helper {
                condition:
                    true
            }

            rule consumer {
                strings:
                    $a = "x"
                condition:
                    helper
                    and pe.is_pe
                    and for any i in (1..#a) : ( @a[i] == 0 )
                    and external_value
            }
        ''')
        consumer = next(rule for rule in rules if rule['rule_name'] == 'consumer')

        self.assertEqual(extract_rule_references(consumer), ['helper', 'external_value'])

    def test_duplicate_reference_is_reported_once(self):
        """A repeated dependency should not appear twice."""
        rule = {
            'condition_terms': ['helper', 'and', 'helper', 'or', 'other'],
        }

        self.assertEqual(extract_rule_references(rule), ['helper', 'other'])


class TestImpactAnalysis(unittest.TestCase):
    """Check include-aware dependency closure and review boundaries."""

    def test_same_name_groups_are_resolved_per_compilation_unit(self):
        """Only the changed source group should be approved for re-signing."""
        report = analyze_impact(DATA / 'duplicate', changed_files=['vendor_a/private.yar'])

        self.assertEqual(approved_rules(report), {
            ('vendor_a/private.yar', 'shared_helper'),
            ('vendor_a/public.yar', 'vendor_a_entry'),
        })
        self.assertEqual(report['review'], [])
        self.assertIn(
            ('vendor_b/private.yar', 'shared_helper'),
            {(item['source'], item['rule']) for item in report['ignored']},
        )

    def test_name_selector_uses_only_the_referenced_group(self):
        """A bare rule name resolves inside the entrypoint's include scope."""
        report = analyze_impact(
            DATA / 'duplicate',
            changed_rules=['shared_helper'],
            entrypoints=['vendor_a/public.yar'],
        )

        self.assertEqual(approved_rules(report), {
            ('vendor_a/private.yar', 'shared_helper'),
            ('vendor_a/public.yar', 'vendor_a_entry'),
        })
        self.assertNotIn(
            ('vendor_b/public.yar', 'vendor_b_entry'),
            approved_rules(report),
        )

    def test_ambiguous_change_target_requires_review(self):
        """A bare name visible in two entrypoint groups cannot be approved."""
        report = analyze_impact(DATA / 'duplicate', changed_rules=['shared_helper'])

        self.assertEqual(report['approve'], [])
        self.assertIn('ambiguous_change_target', review_kinds(report))

    def test_transitive_dependents_are_in_the_closure(self):
        """Impact propagates through intermediate rules in the same unit."""
        report = analyze_impact(DATA / 'transitive', changed_files=['private.yar'])

        self.assertEqual({item['rule'] for item in report['approve']}, {
            'low_level',
            'mid_rule',
            'top_rule',
        })
        self.assertEqual(report['review'], [])

    def test_missing_include_blocks_approval(self):
        """Missing include material must leave the closure for review."""
        report = analyze_impact(DATA / 'missing', changed_files=['private.yar'])

        self.assertEqual(report['approve'], [])
        self.assertIn('missing_include', review_kinds(report))
        self.assertIn('blocked_by_incomplete_context', review_kinds(report))

    def test_duplicate_visible_definition_blocks_approval(self):
        """Two visible definitions of one name are ambiguous, not approvals."""
        report = analyze_impact(DATA / 'ambiguous', changed_files=['common/one.yar'])

        self.assertEqual(report['approve'], [])
        self.assertIn('duplicate_definition', review_kinds(report))
        self.assertIn('ambiguous_reference', review_kinds(report))

    def test_parse_error_blocks_approval(self):
        """Unparseable include material must leave the closure for review."""
        report = analyze_impact(DATA / 'broken', changed_files=['public.yar'])

        self.assertEqual(report['approve'], [])
        self.assertIn('parse_error', review_kinds(report))

    def test_unresolved_rule_reference_blocks_approval(self):
        """A reference to a rule outside the include closure needs review."""
        report = analyze_impact(DATA / 'unresolved', changed_files=['private.yar'])

        self.assertEqual(report['approve'], [])
        self.assertIn('unresolved_reference', review_kinds(report))

    def test_external_variable_does_not_block_approval(self):
        """An unknown bare name with no rule definition is treated as external."""
        report = analyze_impact(DATA / 'external', changed_files=['private.yar'])

        self.assertEqual(approved_rules(report), {
            ('private.yar', 'helper'),
            ('public.yar', 'entry'),
        })
        self.assertEqual(report['review'], [])

    def test_baseline_detects_private_rule_change(self):
        """A changed private rule is found even when the public file is identical."""
        report = analyze_impact(DATA / 'diff' / 'new', baseline=DATA / 'diff' / 'old')

        self.assertEqual(approved_rules(report), {
            ('private.yar', 'helper'),
            ('public.yar', 'entry'),
        })
        self.assertEqual(report['changed'][0]['reason'], 'modified')
        self.assertTrue(report['changed'][0]['private'])
        self.assertEqual(report['review'], [])


if __name__ == '__main__':
    unittest.main()
