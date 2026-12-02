#!/usr/bin/env python

import copy
import json
import unittest

import jsonpatch
from jsonpatch import (ANY_ITEM, ItemRef, ReadPolicy, ScopedPatchError,
                       ScopedPatchVerificationError, build_scoped_patch,
                       derive_scoped_patch, make_scoped_patch)


SRC = {
    'meta': {'report_id': 'R-1', 'version': 1, 'secret': 'HIDDEN-META'},
    'rows': [
        {'id': 'a', 'label': 'Alpha', 'amount': 10, 'drop': 'old note',
         'secret': 'HIDDEN-A'},
        {'id': 'hidden', 'label': 'HIDDEN-LABEL', 'amount': 99,
         'drop': 'HIDDEN-DROP', 'secret': 'HIDDEN-HIDDEN'},
        {'id': 'b', 'label': 'Beta', 'amount': 20, 'drop': 'old note',
         'secret': 'HIDDEN-B'},
    ],
    'totals': {'amount': 30, 'secret': 'HIDDEN-TOTALS'},
}


DST = {
    'meta': {'report_id': 'R-1', 'version': 2, 'secret': 'HIDDEN-META-2'},
    'rows': [
        {'id': 'b', 'label': 'Beta 2', 'amount': 22,
         'secret': 'HIDDEN-B-2'},
        {'id': 'c', 'label': 'Gamma', 'amount': 5,
         'secret': 'HIDDEN-C'},
        {'id': 'a', 'label': 'Alpha', 'amount': 11,
         'secret': 'HIDDEN-A-2'},
    ],
    'totals': {'amount': 38, 'secret': 'HIDDEN-TOTALS-2'},
    'audit': {'memo': 'HIDDEN-AUDIT'},
}


HIDDEN_MARKERS = ('hidden', 'HIDDEN', 'secret', 'audit')


def row_policy(name='rows'):
    return ReadPolicy(
        allow=[
            ('meta',),
            ('rows', ANY_ITEM, 'id'),
            ('rows', ANY_ITEM, 'label'),
            ('rows', ANY_ITEM, 'amount'),
            ('rows', ANY_ITEM, 'drop'),
            ('totals', 'amount'),
        ],
        deny=[
            ('meta', 'secret'),
            ('rows', ItemRef('hidden')),
            ('totals', 'secret'),
            ('audit',),
        ],
        identity='id',
        name=name,
    )


class ProjectionTests(unittest.TestCase):

    def test_projection_filters_fields_and_collapses_items(self):
        policy = row_policy()
        view = policy.project(SRC)
        self.assertEqual(view, {
            'meta': {'report_id': 'R-1', 'version': 1},
            'rows': [
                {'id': 'a', 'label': 'Alpha', 'amount': 10,
                 'drop': 'old note'},
                {'id': 'b', 'label': 'Beta', 'amount': 20,
                 'drop': 'old note'},
            ],
            'totals': {'amount': 30},
        })
        self.assertNotIn('hidden', json.dumps(view))
        self.assertNotIn('HIDDEN', json.dumps(view))

    def test_deny_wins_over_a_broader_allow(self):
        policy = ReadPolicy([('meta',)], deny=[('meta', 'secret')],
                            identity=None)
        self.assertEqual(policy.project(SRC)['meta'],
                         {'report_id': 'R-1', 'version': 1})

    def test_transform_applies_only_to_visible_scalars(self):
        def double(path, value):
            if path[-1:] == ('amount',) and isinstance(value, int):
                return value * 2
            return value

        policy = ReadPolicy(
            allow=[('rows', ANY_ITEM, 'id'), ('rows', ANY_ITEM, 'amount')],
            deny=[('rows', ItemRef('hidden'))],
            identity='id', transform=double)
        view = policy.project(SRC)
        self.assertEqual(view['rows'], [
            {'id': 'a', 'amount': 20},
            {'id': 'b', 'amount': 40},
        ])
        self.assertEqual(view['rows'][0]['amount'], 20)

    def test_empty_allowed_container_is_kept(self):
        policy = ReadPolicy([('meta', 'tags')], identity=None)
        self.assertEqual(policy.project({'meta': {'tags': {}}}),
                         {'meta': {'tags': {}}})

    def test_unreadable_root_is_rejected_without_content(self):
        policy = ReadPolicy([('only',)], identity=None)
        with self.assertRaises(ScopedPatchError) as context:
            policy.project('HIDDEN-ROOT')
        self.assertNotIn('HIDDEN-ROOT', str(context.exception))


class ScopedDiffTests(unittest.TestCase):

    def setUp(self):
        self.policy = row_policy()
        self.scoped = build_scoped_patch(SRC, DST, self.policy,
                                         receiver='rows')

    def test_patch_replays_to_the_target_projection(self):
        self.assertEqual(self.scoped.source_view,
                         self.policy.project(SRC))
        self.assertEqual(self.scoped.target_view,
                         self.policy.project(DST))
        self.assertTrue(self.scoped.verify_replay(self.scoped.source_view))

    def test_reorder_uses_business_identity_not_whole_list_replace(self):
        operations = self.scoped.patch.patch
        self.assertTrue(any(op['op'] == 'move' for op in operations))
        self.assertFalse(any(op['op'] == 'replace' and op['path'] == '/rows'
                             for op in operations))

    def test_partial_objects_and_withdrawn_fields(self):
        operations = self.scoped.patch.patch
        self.assertTrue(any(op['op'] == 'remove' and
                            op['path'].endswith('/drop')
                            for op in operations))
        self.assertTrue(any(op['op'] == 'replace' and
                            op['path'].endswith('/amount')
                            for op in operations))
        self.assertFalse(any('value' in op and 'drop' in str(op['value'])
                             for op in operations if op['path'] != '/rows'))

    def test_collapsed_item_changes_and_hidden_fields_do_not_leak(self):
        serialized = json.dumps(
            {'patch': self.scoped.patch.patch,
             'manifest': self.scoped.to_manifest()}, sort_keys=True)
        for marker in HIDDEN_MARKERS:
            self.assertNotIn(marker, serialized)

    def test_collapsed_item_moves_do_not_shift_visible_paths(self):
        src = {
            'rows': [
                {'id': 'hidden-a', 'visible': 'HIDDEN-A'},
                {'id': 'one', 'visible': 1},
                {'id': 'hidden-b', 'visible': 'HIDDEN-B'},
                {'id': 'two', 'visible': 2},
            ]
        }
        dst = {
            'rows': [
                {'id': 'two', 'visible': 2},
                {'id': 'hidden-a', 'visible': 'HIDDEN-A'},
                {'id': 'one', 'visible': 3},
                {'id': 'hidden-b', 'visible': 'HIDDEN-B'},
            ]
        }
        policy = ReadPolicy(
            [('rows', ANY_ITEM, 'id'), ('rows', ANY_ITEM, 'visible')],
            deny=[('rows', ItemRef('hidden-a')),
                  ('rows', ItemRef('hidden-b'))],
            identity='id', name='visible-only')
        scoped = build_scoped_patch(src, dst, policy)
        self.assertTrue(scoped.verify_replay(scoped.source_view))
        self.assertEqual([op['op'] for op in scoped.patch.patch],
                         ['move', 'replace'])
        self.assertEqual(scoped.patch.patch[0],
                         {'op': 'move', 'from': '/rows/1', 'path': '/rows/0'})
        self.assertEqual(scoped.patch.patch[1],
                         {'op': 'replace', 'path': '/rows/1/visible',
                          'value': 3})
        self.assertNotIn('HIDDEN', json.dumps(scoped.patch.patch))

    def test_non_identity_list_falls_back_to_a_safe_replace(self):
        src = {'rows': [{'label': 'one'}, {'label': 'two'}]}
        dst = {'rows': [{'label': 'two'}, {'label': 'one'}]}
        policy = ReadPolicy([('rows', ANY_ITEM, 'label')], identity=None)
        scoped = build_scoped_patch(src, dst, policy)
        self.assertEqual(scoped.patch.patch, [
            {'op': 'replace', 'path': '/rows',
             'value': [{'label': 'two'}, {'label': 'one'}]},
        ])
        self.assertTrue(scoped.verify_replay(scoped.source_view))

    def test_alias_entry_points_and_jsonpatch_classmethod(self):
        for entry_point in (make_scoped_patch, derive_scoped_patch):
            scoped = entry_point(SRC, DST, self.policy)
            self.assertTrue(scoped.verify_replay(scoped.source_view))
        patch = jsonpatch.JsonPatch.from_scoped_diff(SRC, DST, self.policy)
        self.assertEqual(patch.apply(self.policy.project(SRC)),
                         self.policy.project(DST))


class ReplayAndManifestTests(unittest.TestCase):

    def setUp(self):
        self.policy = row_policy()
        self.scoped = build_scoped_patch(SRC, DST, self.policy,
                                         receiver='rows')

    def test_wrong_reviewed_copy_is_rejected_without_path_or_content(self):
        with self.assertRaises(ScopedPatchVerificationError) as context:
            self.scoped.verify_replay({'rows': []})
        message = str(context.exception)
        self.assertNotIn('/rows', message)
        for marker in HIDDEN_MARKERS:
            self.assertNotIn(marker, message)

    def test_diagnosis_of_wrong_base_has_no_visible_path(self):
        diagnosis = self.scoped.diagnose_replay({'rows': []})
        self.assertEqual(diagnosis, {
            'ok': False,
            'visible_path': None,
            'reason': 'reviewed copy does not match the published base',
        })

    def test_manifest_has_no_full_snapshot_fingerprints_or_hidden_data(self):
        manifest = self.scoped.to_manifest()
        self.assertNotIn('source_snapshot_sha256', manifest)
        self.assertNotIn('target_snapshot_sha256', manifest)
        self.assertEqual(manifest['patch'], self.scoped.patch.patch)
        serialized = self.scoped.to_manifest_string()
        for marker in HIDDEN_MARKERS:
            self.assertNotIn(marker, serialized)

    def test_two_permissions_get_different_applicable_operations(self):
        policy_a = ReadPolicy(
            allow=[('meta',),
                   ('rows', ANY_ITEM, 'id'),
                   ('rows', ANY_ITEM, 'label'),
                   ('totals', 'amount')],
            deny=[('meta', 'secret'), ('rows', ItemRef('hidden')),
                  ('totals', 'secret'), ('audit',)],
            identity='id', name='a')
        policy_b = ReadPolicy(
            allow=[('meta',),
                   ('rows', ANY_ITEM, 'id'),
                   ('rows', ANY_ITEM, 'amount')],
            deny=[('meta', 'secret'), ('rows', ItemRef('hidden')),
                  ('totals', 'secret'), ('audit',)],
            identity='id', name='b')
        scoped_a = build_scoped_patch(SRC, DST, policy_a, receiver='a')
        scoped_b = build_scoped_patch(SRC, DST, policy_b, receiver='b')
        self.assertTrue(scoped_a.verify_replay(scoped_a.source_view))
        self.assertTrue(scoped_b.verify_replay(scoped_b.source_view))
        self.assertNotEqual(scoped_a.patch.patch, scoped_b.patch.patch)
        self.assertFalse(any(op['path'].startswith('/rows/') and
                             '/amount' in op['path']
                             for op in scoped_a.patch.patch))
        self.assertFalse(any(op['path'].startswith('/rows/') and
                             '/label' in op['path']
                             for op in scoped_b.patch.patch))

    def test_patch_is_not_bound_to_another_receivers_copy(self):
        other = ReadPolicy(
            allow=[('meta', 'report_id'), ('rows', ANY_ITEM, 'id')],
            deny=[('rows', ItemRef('hidden'))], identity='id', name='id-only')
        other_patch = build_scoped_patch(SRC, DST, other)
        with self.assertRaises(ScopedPatchVerificationError):
            self.scoped.verify_replay(other_patch.source_view)


if __name__ == '__main__':
    unittest.main()
