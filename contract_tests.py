# -*- coding: utf-8 -*-

import unittest

from jsonpatch import JsonPatchConflict

from jsonpatch_contract import (
    MISSING,
    CommitContract,
    ContractViolation,
    FieldRelation,
    get_path,
)

DUAL_APPROVAL_RELATION = 'dual-approval-required'


def dual_approval_check(before, after):
    """Business rule: limits above 10000 require dual approval."""
    limit = get_path(after, '/approvalLimit')
    flag = get_path(after, '/dualApproval')
    if limit is not MISSING and limit > 10000 and flag is not True:
        return 'approvalLimit %r above 10000 requires dualApproval=true' % (limit,)
    return None


def make_contract(extra_relations=()):
    relations = [
        FieldRelation(
            DUAL_APPROVAL_RELATION,
            ['/owner', '/approvalLimit', '/dualApproval'],
            dual_approval_check,
        ),
    ]
    relations.extend(extra_relations)
    return CommitContract(relations)


def make_doc():
    return {
        'service': 'billing',
        'owner': 'alice',
        'approvalLimit': 5000,
        'dualApproval': False,
        'audit': {},
    }


class CommitContractTests(unittest.TestCase):

    def test_two_replaces_and_related_move_fail_final_relation(self):
        # two-step replace plus a related-field move under review: the move
        # relocates dualApproval into /audit, so the final state breaks the
        # dual-approval relation and the candidate must be discarded
        doc = make_doc()
        patch = [
            {'op': 'replace', 'path': '/approvalLimit', 'value': 15000},
            {'op': 'replace', 'path': '/owner', 'value': 'bob'},
            {'op': 'move', 'from': '/dualApproval', 'path': '/audit/dualApproval'},
        ]
        contract = make_contract()

        with self.assertRaises(ContractViolation) as ctx:
            contract.apply_copy(doc, patch)

        exc = ctx.exception
        self.assertEqual([name for name, _ in exc.failures], [DUAL_APPROVAL_RELATION])
        self.assertIn(DUAL_APPROVAL_RELATION, str(exc))

        # the source document is untouched: candidate was discarded
        self.assertEqual(doc, make_doc())

        # every operation was applied to the in-memory candidate first
        applied = [e for e in contract.log if e['event'] == 'op' and e['status'] == 'applied']
        self.assertEqual(len(applied), 3)
        self.assertEqual([e['op'] for e in applied], ['replace', 'replace', 'move'])

        # the transaction log names the final relation that caused the failure
        relation_entries = [e for e in contract.log if e['event'] == 'relation']
        self.assertEqual(relation_entries[0]['name'], DUAL_APPROVAL_RELATION)
        self.assertEqual(relation_entries[0]['status'], 'fail')
        self.assertIn('15000', relation_entries[0]['message'])
        discard = [e for e in contract.log if e['event'] == 'discard']
        self.assertEqual(len(discard), 1)
        self.assertEqual(discard[0]['failed_relations'], [DUAL_APPROVAL_RELATION])
        self.assertFalse(any(e['event'] == 'commit' for e in contract.log))

    def test_intermediate_violation_is_allowed_in_memory(self):
        # the first replace breaks the relation in an intermediate state,
        # the second one restores it before commit
        doc = make_doc()
        patch = [
            {'op': 'replace', 'path': '/approvalLimit', 'value': 15000},
            {'op': 'replace', 'path': '/dualApproval', 'value': True},
        ]
        contract = make_contract()

        result = contract.apply_copy(doc, patch)

        self.assertEqual(result['approvalLimit'], 15000)
        self.assertIs(result['dualApproval'], True)
        self.assertEqual(doc, make_doc())
        commits = [e for e in contract.log if e['event'] == 'commit']
        self.assertEqual(commits[0]['mode'], 'copy')

    def test_apply_in_place_mutates_only_valid_commits(self):
        doc = make_doc()
        contract = make_contract()

        good = [
            {'op': 'replace', 'path': '/approvalLimit', 'value': 15000},
            {'op': 'replace', 'path': '/dualApproval', 'value': True},
        ]
        result = contract.apply_in_place(doc, good)
        self.assertEqual(doc['approvalLimit'], 15000)
        self.assertIs(doc['dualApproval'], True)
        self.assertIs(result, doc)

        bad = [
            {'op': 'replace', 'path': '/dualApproval', 'value': False},
        ]
        with self.assertRaises(ContractViolation):
            contract.apply_in_place(doc, bad)
        # the live document survived the discarded candidate unchanged
        self.assertIs(doc['dualApproval'], True)
        self.assertEqual(doc['approvalLimit'], 15000)

    def test_read_returns_isolated_snapshot(self):
        doc = make_doc()
        contract = make_contract()

        snapshot = contract.read(doc)
        snapshot['approvalLimit'] = 1
        snapshot['audit']['dualApproval'] = 'tampered'

        self.assertEqual(doc, make_doc())

    def test_relation_validates_before_after_relationship(self):
        # business rule spanning the operation boundary: the owner may not
        # change in the same transaction that raises the approval limit
        def owner_stability(before, after):
            owner_changed = get_path(before, '/owner') != get_path(after, '/owner')
            limit_raised = get_path(after, '/approvalLimit') > get_path(before, '/approvalLimit')
            if owner_changed and limit_raised:
                return 'owner cannot change together with a limit increase'
            return None

        relation = FieldRelation(
            'owner-stability',
            ['/owner', '/approvalLimit'],
            owner_stability,
        )
        contract = make_contract([relation])

        both = [
            {'op': 'replace', 'path': '/owner', 'value': 'bob'},
            {'op': 'replace', 'path': '/approvalLimit', 'value': 8000},
        ]
        with self.assertRaises(ContractViolation) as ctx:
            contract.apply_copy(make_doc(), both)
        self.assertIn('owner-stability', str(ctx.exception))

        owner_only = [
            {'op': 'replace', 'path': '/owner', 'value': 'bob'},
        ]
        result = contract.apply_copy(make_doc(), owner_only)
        self.assertEqual(result['owner'], 'bob')

    def test_failing_operation_aborts_before_relation_checks(self):
        doc = make_doc()
        patch = [
            {'op': 'replace', 'path': '/missing', 'value': 1},
        ]
        contract = make_contract()

        with self.assertRaises(JsonPatchConflict):
            contract.apply_copy(doc, patch)

        self.assertEqual(doc, make_doc())
        events = [e['event'] for e in contract.log]
        self.assertEqual(events, ['begin', 'op', 'abort'])

    def test_get_path_missing_sentinel(self):
        doc = make_doc()
        self.assertIs(get_path(doc, '/nope'), MISSING)
        self.assertEqual(get_path(doc, '/owner'), 'alice')


if __name__ == '__main__':
    unittest.main()
