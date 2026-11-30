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
"""Unit tests for rule rebinding plans."""
import unittest

from plyara.core import Plyara
from plyara.rebinding import build_rebinding_plan
from plyara.rebinding import verify_rebinding_fixture


class TestRebinding(unittest.TestCase):
    """Check rebinding decisions generated from parsed rule structures."""

    def setUp(self):
        self.parser = Plyara()
        self.ruleset = '''
        rule shared_legacy_alpha
        {
            meta:
                maintainer = "alpha-team"
                approval_scope = "detection"
            condition:
                true
        }

        rule shared_legacy_beta
        {
            meta:
                maintainer = "beta-team"
                approval_scope = "restricted"
            condition:
                true
        }

        rule ready_caller
        {
            meta:
                maintainer = "alpha-team"
                approval_scope = "detection"
            condition:
                shared_legacy_alpha
        }

        rule blocked_caller
        {
            meta:
                maintainer = "beta-team"
                approval_scope = "restricted"
            condition:
                shared_legacy_beta
        }

        rule deferred_caller
        {
            condition:
                shared_legacy_alpha
        }

        rule shadowing_caller
        {
            condition:
                for any shared_legacy_alpha in (true) : (shared_legacy_alpha)
        }

        rule cycle_one
        {
            condition:
                cycle_two
        }

        rule cycle_two
        {
            condition:
                cycle_one
        }
        '''
        self.rules = self.parser.parse_string(self.ruleset)
        self.bindings = [
            {
                'old_symbol': 'shared_legacy_alpha',
                'new_symbol': 'shared.rules.alpha',
                'maintainer': 'alpha-team',
                'approval_scope': 'detection',
                'approval': 'auto',
            },
            {
                'old_symbol': 'shared_legacy_beta',
                'new_symbol': 'shared.rules.beta',
                'maintainer': 'beta-team',
                'approval_scope': 'restricted',
                'approval': 'manual',
                'approver': 'beta-team',
            },
        ]
        self.fixtures = {
            'shared_legacy_alpha': [
                {
                    'name': 'alpha-ordinary',
                    'old_symbol': 'shared_legacy_alpha',
                    'new_symbol': 'shared.rules.alpha',
                    'checks': {'parseable': True, 'equivalent': True},
                }
            ],
            'shared_legacy_beta': [
                {
                    'name': 'beta-ordinary',
                    'old_symbol': 'shared_legacy_beta',
                    'new_symbol': 'shared.rules.beta',
                    'checks': {'parseable': True, 'equivalent': True},
                }
            ],
        }

    def _decision(self, plan, source, target):
        decisions = [
            entry for entry in plan['references']
            if entry['source_rule'] == source and entry['target_rule'] == target
        ]
        self.assertEqual(len(decisions), 1)
        return decisions[0]

    def test_one_reference_auto_migrates_after_fixture_check(self):
        plan = build_rebinding_plan(
            self.rules,
            self.bindings,
            migrated_callers={'ready_caller'},
            fixtures=self.fixtures,
        )

        decision = self._decision(plan, 'ready_caller', 'shared_legacy_alpha')

        self.assertEqual(decision['action'], 'rebind')
        self.assertEqual(decision['new_binding'], 'shared.rules.alpha')
        self.assertEqual(decision['binding_status'], 'verified')
        self.assertTrue(decision['fixture_check']['passed'])
        self.assertEqual(decision['fixture_check']['fixtures'], ['alpha-ordinary'])
        self.assertEqual(decision['blockers'], [])

    def test_reference_outside_approval_scope_requires_owner_confirmation(self):
        plan = build_rebinding_plan(
            self.rules,
            self.bindings,
            migrated_callers={'blocked_caller'},
            fixtures=self.fixtures,
        )

        decision = self._decision(plan, 'blocked_caller', 'shared_legacy_beta')

        self.assertEqual(decision['action'], 'keep-old-binding')
        self.assertEqual(decision['binding_status'], 'requires-confirmation')
        self.assertEqual(decision['requires_confirmation_from'], ['beta-team'])
        self.assertIn('outside-approval-scope', decision['blockers'])
        self.assertIn('shared_legacy_beta', plan['blocked_symbols'])

    def test_mismatched_responsibility_requires_original_owner_confirmation(self):
        self.bindings[0]['maintainer'] = 'shared-package-team'
        plan = build_rebinding_plan(
            self.rules,
            self.bindings,
            migrated_callers={'ready_caller'},
            fixtures=self.fixtures,
        )

        decision = self._decision(plan, 'ready_caller', 'shared_legacy_alpha')

        self.assertEqual(decision['action'], 'keep-old-binding')
        self.assertEqual(decision['requires_confirmation_from'], ['alpha-team'])
        self.assertIn('responsibility-confirmation-required', decision['blockers'])

    def test_partial_caller_migration_keeps_deferred_binding(self):
        plan = build_rebinding_plan(
            self.rules,
            self.bindings,
            migrated_callers={'ready_caller'},
            fixtures=self.fixtures,
        )

        decision = self._decision(plan, 'deferred_caller', 'shared_legacy_alpha')

        self.assertEqual(decision['action'], 'keep-old-binding')
        self.assertIn('caller-not-in-migration-batch', decision['blockers'])
        self.assertEqual(decision['new_binding'], 'shared.rules.alpha')

    def test_iteration_variable_shadowing_is_not_rebound(self):
        plan = build_rebinding_plan(
            self.rules,
            self.bindings,
            migrated_callers={'shadowing_caller'},
            fixtures=self.fixtures,
        )

        decision = self._decision(plan, 'shadowing_caller', 'shared_legacy_alpha')

        self.assertTrue(decision['shadowed'])
        self.assertEqual(decision['binding_status'], 'shadowed')
        self.assertEqual(decision['action'], 'keep-old-binding')
        self.assertEqual(decision['blockers'], ['scope-shadowing'])

    def test_for_of_iteration_does_not_create_shadow_scope(self):
        rules = Plyara().parse_string(
            'rule for_of_caller { condition: for any of them : (true) }'
        )

        plan = build_rebinding_plan(rules, self.bindings)

        self.assertEqual(plan['references'], [])

    def test_reference_cycles_are_reported_and_block_rebinding(self):
        cycle_binding = {
            'old_symbol': 'cycle_two',
            'new_symbol': 'shared.rules.cycle-two',
            'maintainer': 'unassigned',
            'approval_scope': 'unassigned',
            'approval': 'auto',
        }
        plan = build_rebinding_plan(
            self.rules,
            self.bindings + [cycle_binding],
            migrated_callers={'cycle_one'},
            fixtures=self.fixtures,
        )

        decision = self._decision(plan, 'cycle_one', 'cycle_two')

        self.assertEqual(plan['reference_cycles'], ['cycle_one', 'cycle_two'])
        self.assertIn('reference-cycle', decision['blockers'])
        self.assertEqual(decision['action'], 'keep-old-binding')

    def test_failed_ordinary_fixture_blocks_automation(self):
        self.fixtures['shared_legacy_alpha'][0]['checks']['equivalent'] = False
        plan = build_rebinding_plan(
            self.rules,
            self.bindings,
            migrated_callers={'ready_caller'},
            fixtures=self.fixtures,
        )

        decision = self._decision(plan, 'ready_caller', 'shared_legacy_alpha')

        self.assertIn('fixture-check-failed', decision['blockers'])
        self.assertFalse(decision['fixture_check']['passed'])

    def test_verify_rebinding_fixture_reports_equivalence_check(self):
        old_rule = next(rule for rule in self.rules if rule['rule_name'] == 'shared_legacy_alpha')
        new_rule = {'rule_name': 'shared.rules.alpha'}

        fixture = verify_rebinding_fixture(
            old_rule,
            new_rule,
            {'name': 'alpha-ordinary', 'parseable': True, 'equivalent': True},
        )

        self.assertEqual(fixture['old_symbol'], 'shared_legacy_alpha')
        self.assertEqual(fixture['new_symbol'], 'shared.rules.alpha')
        self.assertTrue(fixture['passed'])
        self.assertTrue(fixture['checks']['equivalent'])


if __name__ == '__main__':
    unittest.main()
