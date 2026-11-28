"""
Cross-capture correlation: clock-skew estimation and reviewable
candidate associations.

Matching is content-based (per-direction unique-payload digests), so
retransmissions and mirror duplicates never shift a flow's identity.
When identical payloads appear in multiple independent connections,
all candidates are retained and ranked by endpoint and timing
evidence instead of silently picking one.
"""

import statistics

DEFAULT_TOLERANCE_SECONDS = 1.0


def content_signature(flow):
    """Sorted stream digests of the data-carrying directions."""
    return tuple(sorted(d.stream_digest for d in flow.data_directions))


def estimate_skew(flows_a, flows_b):
    """Estimate clock offset of B relative to A.

    Only content signatures that are unique on both sides are used,
    so ambiguous identical-content connections cannot bias the
    estimate. Returns (skew_seconds, samples, method_note).
    """
    sig_a = {}
    for flow in flows_a.values():
        sig_a.setdefault(content_signature(flow), []).append(flow)
    sig_b = {}
    for flow in flows_b.values():
        sig_b.setdefault(content_signature(flow), []).append(flow)

    samples = []
    for sig, group_a in sig_a.items():
        group_b = sig_b.get(sig, [])
        if len(group_a) == 1 and len(group_b) == 1:
            samples.append({
                'a_flow': group_a[0].key,
                'b_flow': group_b[0].key,
                'delta_seconds': group_b[0].first_ts - group_a[0].first_ts,
            })
    if not samples:
        return 0.0, [], 'no unambiguous content matches; skew assumed 0'
    skew = statistics.median(s['delta_seconds'] for s in samples)
    note = 'median of %d unambiguous content match(es)' % len(samples)
    return skew, samples, note


def _candidate_evidence(flow_a, flow_b, skew, tolerance):
    delta = flow_b.first_ts - flow_a.first_ts
    residual = delta - skew
    return {
        'b_flow': flow_b.key,
        'endpoints_match': flow_a.key == flow_b.key,
        'observed_delta_seconds': round(delta, 6),
        'time_residual_seconds': round(residual, 6),
        'within_tolerance': abs(residual) <= tolerance,
        'shared_stream_digests': sorted(set(
            d.stream_digest for d in flow_a.data_directions) & set(
            d.stream_digest for d in flow_b.data_directions)),
        'a_unique_bytes': sum(d.unique_bytes
                              for d in flow_a.data_directions),
        'b_unique_bytes': sum(d.unique_bytes
                              for d in flow_b.data_directions),
        'a_duplicates': flow_a.duplicates,
        'b_duplicates': flow_b.duplicates,
    }


def _confidence(evidence):
    if evidence['endpoints_match'] and evidence['within_tolerance']:
        return 'high'
    if evidence['endpoints_match'] or evidence['within_tolerance']:
        return 'medium'
    return 'low'


def correlate(flows_a, flows_b, tolerance=DEFAULT_TOLERANCE_SECONDS):
    """Build reviewable associations between two flow tables."""
    skew, samples, note = estimate_skew(flows_a, flows_b)

    sig_b = {}
    for flow in flows_b.values():
        sig_b.setdefault(content_signature(flow), []).append(flow)

    associations = []
    for key_a in sorted(flows_a):
        flow_a = flows_a[key_a]
        candidates = []
        for flow_b in sig_b.get(content_signature(flow_a), []):
            evidence = _candidate_evidence(flow_a, flow_b,
                                           skew, tolerance)
            evidence['confidence'] = _confidence(evidence)
            candidates.append(evidence)
        rank = {'high': 0, 'medium': 1, 'low': 2}
        candidates.sort(key=lambda c: (rank[c['confidence']],
                                       abs(c['time_residual_seconds'])))
        if not candidates:
            status = 'unmatched'
        elif len(candidates) == 1:
            status = 'unique'
        else:
            status = 'ambiguous'
        associations.append({
            'a_flow': key_a,
            'status': status,
            'a_time_range': [flow_a.first_ts, flow_a.last_ts],
            'b_predicted_range': [flow_a.first_ts + skew - tolerance,
                                  flow_a.last_ts + skew + tolerance],
            'candidates': candidates,
        })

    matched_b = {c['b_flow'] for a in associations for c in a['candidates']}
    return {
        'clock_skew': {
            'estimate_seconds': skew,
            'tolerance_seconds': tolerance,
            'method': note,
            'samples': samples,
        },
        'associations': associations,
        'unmatched_b_flows': sorted(k for k in flows_b
                                    if k not in matched_b),
    }
