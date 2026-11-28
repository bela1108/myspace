"""
Report assembly and reproducible diffing.

A report is a plain JSON document so it can be archived and reviewed.
The recompute command reruns the correlation and diffs the fresh
result against the archived report, surfacing exactly what changed.
"""

import json
import time

from pcapcorrelate import __version__
from pcapcorrelate.correlate import correlate
from pcapcorrelate.flows import load_flows


def build_report(path_a, path_b, tolerance):
    flows_a = load_flows(path_a)
    flows_b = load_flows(path_b)
    result = correlate(flows_a, flows_b, tolerance=tolerance)
    return {
        'tool': 'pcapcorrelate',
        'version': __version__,
        'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ',
                                      time.gmtime()),
        'inputs': {'side_a': path_a, 'side_b': path_b},
        'clock_skew': result['clock_skew'],
        'associations': result['associations'],
        'unmatched_b_flows': result['unmatched_b_flows'],
        'flows': {
            'side_a': [flows_a[k].summary() for k in sorted(flows_a)],
            'side_b': [flows_b[k].summary() for k in sorted(flows_b)],
        },
    }


def _index(report):
    return {a['a_flow']: a for a in report['associations']}


def diff_reports(old, new):
    """Structured, reviewable diff between two reports."""
    changes = []

    old_skew = old['clock_skew']['estimate_seconds']
    new_skew = new['clock_skew']['estimate_seconds']
    if old_skew != new_skew:
        changes.append({
            'kind': 'clock_skew_changed',
            'detail': 'skew estimate %s -> %s seconds' % (old_skew,
                                                          new_skew),
        })

    old_assoc, new_assoc = _index(old), _index(new)
    for key in sorted(set(old_assoc) | set(new_assoc)):
        before, after = old_assoc.get(key), new_assoc.get(key)
        if before is None:
            changes.append({'kind': 'association_added',
                            'a_flow': key,
                            'detail': 'status=%s candidates=%d' % (
                                after['status'], len(after['candidates']))})
            continue
        if after is None:
            changes.append({'kind': 'association_removed',
                            'a_flow': key,
                            'detail': 'previously status=%s' %
                                      before['status']})
            continue
        if before['status'] != after['status']:
            changes.append({'kind': 'status_changed', 'a_flow': key,
                            'detail': '%s -> %s' % (before['status'],
                                                    after['status'])})
        old_c = {c['b_flow'] for c in before['candidates']}
        new_c = {c['b_flow'] for c in after['candidates']}
        if old_c != new_c:
            changes.append({
                'kind': 'candidates_changed', 'a_flow': key,
                'detail': 'added=%s removed=%s' % (
                    sorted(new_c - old_c), sorted(old_c - new_c))})
        for cand_after in after['candidates']:
            for cand_before in before['candidates']:
                if (cand_after['b_flow'] == cand_before['b_flow'] and
                        cand_after['confidence'] !=
                        cand_before['confidence']):
                    changes.append({
                        'kind': 'confidence_changed', 'a_flow': key,
                        'detail': '%s: %s -> %s' % (
                            cand_after['b_flow'],
                            cand_before['confidence'],
                            cand_after['confidence'])})

    old_ub = set(old.get('unmatched_b_flows', []))
    new_ub = set(new.get('unmatched_b_flows', []))
    if old_ub != new_ub:
        changes.append({'kind': 'unmatched_b_changed',
                        'detail': 'added=%s removed=%s' % (
                            sorted(new_ub - old_ub),
                            sorted(old_ub - new_ub))})
    return changes


def format_diff(changes):
    if not changes:
        return 'recompute: no differences vs archived report'
    lines = ['recompute: %d difference(s) vs archived report'
             % len(changes)]
    for change in changes:
        where = ' [%s]' % change['a_flow'] if 'a_flow' in change else ''
        lines.append('  %s%s: %s' % (change['kind'], where,
                                     change['detail']))
    return '\n'.join(lines)


def load_report(path):
    with open(path) as handle:
        return json.load(handle)


def save_report(report, path):
    with open(path, 'w') as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
        handle.write('\n')
