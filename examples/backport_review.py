#!/usr/bin/env python3
"""Three-way backport review for plain-literal YARA rules, built on plyara.

Compares a common base, the current rules, and the backport target so that
reviewed false-positive annotations (caller-marked ``// verified:`` comments
inside the rule body) are only carried over when the actual detection scope
(strings + condition) is unchanged. Rules whose condition moved on either
side -- or whose condition falls outside the understandable subset -- are
listed on the review sheet instead of inheriting the FP conclusion.

Usage:
    python examples/backport_review.py BASE.yar CURRENT.yar TARGET.yar
"""

import argparse
import sys

import plyara

VERIFIED_MARKERS = ('// verified:', '// 已核验')

# Condition tokens the reviewer can reason about for plain literal rules:
# string identifiers, boolean connectives, and "N of them/($x*)" forms.
SAFE_CONDITION_KEYWORDS = frozenset({
    'and', 'or', 'not', 'any', 'all', 'of', 'them', 'true', 'false',
    '(', ')', '*',
})


def parse_rules(path):
    """Parse a YARA file with plyara and index rules by name."""
    parser = plyara.Plyara()
    with open(path, encoding='utf-8') as fh:
        text = fh.read()
    rules = {}
    for rule in parser.parse_string(text):
        rules[rule['rule_name']] = rule
    return rules


def verified_comments(rule):
    """Return the caller-marked verified annotations of a rule."""
    return [c.strip() for c in rule.get('comments', [])
            if c.strip().lower().startswith(VERIFIED_MARKERS)]


def detection_signature(rule):
    """Detection-relevant content: string definitions + condition terms.

    Comments and metadata are deliberately excluded so that pure
    annotation changes never invalidate a reviewed FP conclusion.
    """
    strings = tuple(sorted(
        (s['name'], s['type'], s.get('value', ''),
         tuple(sorted(s.get('modifiers', []))))
        for s in rule.get('strings', [])
    ))
    condition = tuple(rule.get('condition_terms', []))
    return strings, condition


def condition_understood(rule):
    """Check the condition stays within the plain-literal subset."""
    terms = rule.get('condition_terms', [])
    if not terms:
        return False
    names = {s['name'] for s in rule.get('strings', [])}
    for term in terms:
        if term in SAFE_CONDITION_KEYWORDS:
            continue
        if term.isdigit():
            continue
        if term.startswith('$') and term.rstrip('*') in names:
            continue
        return False
    return True


def describe_scope_change(before, after):
    """Human-readable detection-scope delta between two rules."""
    lines = []
    b_strings, b_cond = detection_signature(before)
    a_strings, a_cond = detection_signature(after)
    b_map = {s[0]: s for s in b_strings}
    a_map = {s[0]: s for s in a_strings}
    for name in sorted(a_map.keys() - b_map.keys()):
        lines.append('    + new string %s = "%s"' % (name, a_map[name][2]))
    for name in sorted(b_map.keys() - a_map.keys()):
        lines.append('    - dropped string %s = "%s"' % (name, b_map[name][2]))
    for name in sorted(b_map.keys() & a_map.keys()):
        if b_map[name] != a_map[name]:
            lines.append('    ~ string %s: "%s" -> "%s"'
                         % (name, b_map[name][2], a_map[name][2]))
    if b_cond != a_cond:
        lines.append('    ~ condition: %s  =>  %s'
                     % (' '.join(b_cond), ' '.join(a_cond)))
    return lines


def review(base_rules, current_rules, target_rules):
    """Classify every rule name seen in current or target."""
    comment_only = []       # detection identical, annotations moved
    condition_changed = []  # detection scope moved on some side
    not_understood = []     # condition outside the reviewable subset
    missing = []            # name absent from one of the inputs

    for name in sorted(set(current_rules) | set(target_rules)):
        base = base_rules.get(name)
        cur = current_rules.get(name)
        tgt = target_rules.get(name)
        if cur is None or tgt is None:
            missing.append(name)
            continue

        parties = [r for r in (base, cur, tgt) if r is not None]
        if not all(condition_understood(r) for r in parties):
            not_understood.append((name, cur, tgt))
            continue

        if detection_signature(cur) == detection_signature(tgt):
            carried = verified_comments(cur)
            if carried or verified_comments(tgt):
                comment_only.append((name, cur, tgt, carried))
            continue

        changed_current = base is not None and \
            detection_signature(cur) != detection_signature(base)
        changed_target = base is not None and \
            detection_signature(tgt) != detection_signature(base)
        if changed_current and changed_target:
            reason = 'both sides changed the detection condition (conflict)'
        elif changed_target:
            reason = 'backport target changed the detection condition'
        elif changed_current:
            reason = 'current branch changed the detection condition'
        else:
            reason = 'sides differ although both match the base signature'
        condition_changed.append((name, base, cur, tgt, reason))

    return comment_only, condition_changed, not_understood, missing


def render_report(comment_only, condition_changed, not_understood, missing):
    """Render the review sheet as text."""
    out = ['# Backport three-way review sheet', '']

    out.append('## Comment-only changes (detection unchanged, verified FP notes carried over)')
    if comment_only:
        for name, cur, tgt, carried in comment_only:
            out.append('- `%s` (current L%d, target L%d)'
                       % (name, cur['start_line'], tgt['start_line']))
            for note in carried:
                out.append('    carried note: %s' % note)
    else:
        out.append('- (none)')
    out.append('')

    out.append('## Detection-condition changes (FP conclusion NOT inherited, re-review)')
    if condition_changed:
        for name, base, cur, tgt, reason in condition_changed:
            out.append('- `%s` -- %s' % (name, reason))
            out.append('    location: current L%d, target L%d'
                       % (cur['start_line'], tgt['start_line']))
            anchor = base if base is not None else cur
            out.append('    re-review scope (base -> current):')
            out.extend(describe_scope_change(anchor, cur) or ['    (no diff)'])
            out.append('    re-review scope (base -> target):')
            out.extend(describe_scope_change(anchor, tgt) or ['    (no diff)'])
    else:
        out.append('- (none)')
    out.append('')

    out.append('## Conditions outside the understandable subset (no FP inheritance, manual check)')
    if not_understood:
        for name, cur, tgt in not_understood:
            terms = ' '.join(tgt.get('condition_terms', []))
            out.append('- `%s` (target L%d) condition: %s'
                       % (name, tgt['start_line'], terms))
    else:
        out.append('- (none)')
    out.append('')

    if missing:
        out.append('## Names not aligned across inputs (confirm add/remove manually)')
        for name in missing:
            out.append('- `%s`' % name)
        out.append('')

    return '\n'.join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('base', help='common-base YARA file')
    ap.add_argument('current', help='current-rules YARA file')
    ap.add_argument('target', help='backport-target YARA file')
    args = ap.parse_args(argv)

    base_rules = parse_rules(args.base)
    current_rules = parse_rules(args.current)
    target_rules = parse_rules(args.target)

    results = review(base_rules, current_rules, target_rules)
    print(render_report(*results))
    return 0


if __name__ == '__main__':
    sys.exit(main())
