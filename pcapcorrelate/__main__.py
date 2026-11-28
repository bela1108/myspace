"""
Command line interface.

  python -m pcapcorrelate gen-fixtures DIR
  python -m pcapcorrelate correlate A.pcap B.pcap -o report.json
  python -m pcapcorrelate recompute A.pcap B.pcap -o report.json

recompute is the one-click path: it reruns the correlation, prints a
reviewable diff against the archived report, writes the diff next to
the report, and then replaces the archive with the fresh result.
"""

import argparse
import os
import sys

from pcapcorrelate.correlate import DEFAULT_TOLERANCE_SECONDS
from pcapcorrelate.fixtures import generate
from pcapcorrelate.report import (build_report, diff_reports, format_diff,
                                  load_report, save_report)


def _cmd_gen_fixtures(args):
    path_a, path_b = generate(args.directory)
    print('wrote %s and %s' % (path_a, path_b))
    return 0


def _cmd_correlate(args):
    report = build_report(args.side_a, args.side_b, args.tolerance)
    save_report(report, args.output)
    _print_summary(report)
    print('report written to %s' % args.output)
    return 0


def _cmd_recompute(args):
    report = build_report(args.side_a, args.side_b, args.tolerance)
    if os.path.exists(args.output):
        previous = load_report(args.output)
        changes = diff_reports(previous, report)
    else:
        changes = [{'kind': 'no_previous_report',
                    'detail': 'no archived report at %s' % args.output}]
    text = format_diff(changes)
    print(text)
    diff_path = args.output + '.diff.txt'
    with open(diff_path, 'w') as handle:
        handle.write(text + '\n')
    save_report(report, args.output)
    print('diff written to %s' % diff_path)
    print('report updated at %s' % args.output)
    return 0


def _print_summary(report):
    skew = report['clock_skew']
    print('clock skew estimate: %+.3fs (%s)'
          % (skew['estimate_seconds'], skew['method']))
    for assoc in report['associations']:
        print('%s: %s, %d candidate(s)'
              % (assoc['a_flow'], assoc['status'],
                 len(assoc['candidates'])))
        for cand in assoc['candidates']:
            print('    -> %s confidence=%s residual=%+.3fs endpoints=%s'
                  % (cand['b_flow'], cand['confidence'],
                     cand['time_residual_seconds'],
                     cand['endpoints_match']))
    if report['unmatched_b_flows']:
        print('unmatched side-B flows: %s'
              % ', '.join(report['unmatched_b_flows']))


def main(argv=None):
    parser = argparse.ArgumentParser(prog='pcapcorrelate')
    sub = parser.add_subparsers(dest='command', required=True)

    gen = sub.add_parser('gen-fixtures',
                         help='generate paired test captures')
    gen.add_argument('directory')
    gen.set_defaults(func=_cmd_gen_fixtures)

    for name, func, helptext in (
            ('correlate', _cmd_correlate,
             'correlate two captures and write a report'),
            ('recompute', _cmd_recompute,
             'rerun correlation and diff against the archived report')):
        cmd = sub.add_parser(name, help=helptext)
        cmd.add_argument('side_a')
        cmd.add_argument('side_b')
        cmd.add_argument('-o', '--output', required=True)
        cmd.add_argument('--tolerance', type=float,
                         default=DEFAULT_TOLERANCE_SECONDS,
                         help='timing tolerance in seconds')
        cmd.set_defaults(func=func)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == '__main__':
    sys.exit(main())
