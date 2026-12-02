#!/usr/bin/env python
"""Two divisions receive different scoped patches from the same snapshots.

Run with ``python scoped_patch_demo.py``. The full snapshots below are
trusted inputs on the headquarters side. Each division only ever receives
its own projected view, an RFC 6902 patch, and a manifest of fingerprints.
"""

import json

from jsonpatch import ANY_ITEM, ItemRef, ReadPolicy, build_scoped_patch


SRC = {
    'report_id': 'RPT-2026-11',
    'version': 1,
    'title': 'Monthly operations',
    'branches': [
        {'id': 'north', 'name': 'North', 'revenue': 120, 'cost': 80,
         'risk': 'low', 'note': 'north planning note',
         'private_note': 'north PRIVATE'},
        {'id': 'south', 'name': 'South', 'revenue': 90, 'cost': 70,
         'risk': 'medium', 'note': 'south planning note',
         'private_note': 'south PRIVATE'},
        {'id': 'hq-only', 'name': 'HQ internal', 'revenue': 300, 'cost': 10,
         'risk': 'internal', 'note': 'TOP-SECRET-HQ-NOTE',
         'private_note': 'TOP-SECRET-HQ-PRIVATE'},
        {'id': 'east', 'name': 'East', 'revenue': 75, 'cost': 55,
         'risk': 'low', 'note': 'east planning note',
         'private_note': 'east PRIVATE'},
    ],
    'totals': {'revenue': 585, 'cost': 215,
               'margin_secret': 'SECRET-MARGIN'},
    'audit': {'memo': 'SECRET-AUDIT'},
}


DST = {
    'report_id': 'RPT-2026-11',
    'version': 2,
    'title': 'Monthly operations (final)',
    'branches': [
        {'id': 'east', 'name': 'East', 'revenue': 88, 'cost': 58,
         'risk': 'low', 'private_note': 'east PRIVATE v2'},
        {'id': 'north', 'name': 'North', 'revenue': 130, 'cost': 82,
         'risk': 'low', 'private_note': 'north PRIVATE v2'},
        {'id': 'west', 'name': 'West', 'revenue': 40, 'cost': 30,
         'risk': 'medium', 'private_note': 'west PRIVATE'},
        {'id': 'south', 'name': 'South', 'revenue': 91, 'cost': 69,
         'risk': 'medium', 'private_note': 'south PRIVATE v2'},
    ],
    'totals': {'revenue': 649, 'cost': 239,
               'margin_secret': 'SECRET-MARGIN v2'},
    'audit': {'memo': 'SECRET-AUDIT v2'},
}


def division_a_policy():
    """North/South/East operating fields; HQ-only and audit are collapsed."""
    return ReadPolicy(
        allow=[
            ('report_id',),
            ('version',),
            ('title',),
            ('branches', ANY_ITEM, 'id'),
            ('branches', ANY_ITEM, 'name'),
            ('branches', ANY_ITEM, 'revenue'),
            ('branches', ANY_ITEM, 'note'),
            ('totals', 'revenue'),
        ],
        deny=[
            ('branches', ItemRef('hq-only')),
            ('audit',),
        ],
        identity='id',
        name='division-a',
        version=1,
    )


def division_b_policy():
    """Cost/risk fields only; West is collapsed in addition to HQ-only."""
    return ReadPolicy(
        allow=[
            ('report_id',),
            ('version',),
            ('title',),
            ('branches', ANY_ITEM, 'id'),
            ('branches', ANY_ITEM, 'name'),
            ('branches', ANY_ITEM, 'cost'),
            ('branches', ANY_ITEM, 'risk'),
            ('totals', 'cost'),
        ],
        deny=[
            ('branches', ItemRef('hq-only')),
            ('branches', ItemRef('west')),
            ('audit',),
        ],
        identity='id',
        name='division-b',
        version=1,
    )


# Markers that occur only in data collapsed from at least one receiver.
COLLAPSED_MARKERS = (
    'hq-only', 'HQ internal', 'TOP-SECRET', 'SECRET-AUDIT',
    'SECRET-MARGIN', 'private_note', 'PRIVATE',
)


def demonstrate():
    receivers = [
        ('division-a', division_a_policy(),
         ('cost', 'risk', 'private_note', 'SECRET-AUDIT')),
        ('division-b', division_b_policy(),
         ('revenue', 'note', 'west', 'West', 'private_note',
          'SECRET-AUDIT')),
    ]
    patches = {}

    for label, policy, additionally_forbidden in receivers:
        scoped = build_scoped_patch(SRC, DST, policy, receiver=label)
        patches[label] = scoped.patch.patch

        assert scoped.verify_replay(scoped.source_view)
        assert scoped.diagnose_replay(scoped.source_view)['ok']

        serialized = json.dumps(
            {'patch': scoped.patch.patch, 'manifest': scoped.to_manifest()},
            sort_keys=True, ensure_ascii=False)
        for marker in COLLAPSED_MARKERS + additionally_forbidden:
            assert marker not in serialized, (label, marker)

        print('=' * 72)
        print('receiver:', label)
        print('reviewed copy:', json.dumps(scoped.source_view,
                                          indent=2, ensure_ascii=False))
        print('operations:', json.dumps(scoped.patch.patch,
                                       indent=2, ensure_ascii=False))
        print('target fingerprint:', scoped.to_manifest()['target_view_sha256'])
        print('operation kinds:', sorted({op['op'] for op in scoped.patch.patch}))

    assert patches['division-a'] != patches['division-b']
    print('=' * 72)
    print('different receivers, same snapshots: patches differ ->',
          patches['division-a'] != patches['division-b'])


if __name__ == '__main__':
    demonstrate()
