#!/usr/bin/env python3

"""Read-only evidence mapping for OOXML containers.

This tool does not extract objects.  It reports one summary per embedded
object part and keeps the relationships/parts that reference that object
separate, preserving the part path inside the container and the number of
references.

ooxml_evidence is part of the python-oletools package:
http://www.decalage.info/python/oletools
"""

import argparse
import json
import sys

from oletools.ooxml import (EvidenceList, EvidenceMap, EvidenceObject,
                            EvidenceReference, build_evidence_map,
                            evidence_map, get_evidence_map,
                            iter_relationships, map_evidence)

__version__ = '0.1'

__all__ = [
    'EvidenceList', 'EvidenceMap', 'EvidenceObject', 'EvidenceReference',
    'build_evidence_map', 'evidence_map', 'get_evidence_map',
    'iter_relationships', 'map_evidence', 'main',
]


def main(cmd_line_args=None):
    """CLI entry point: print one JSON evidence map per input file."""
    parser = argparse.ArgumentParser(
        description='Build a read-only map of embedded OOXML objects and '
                    'the parts that reference them.')
    parser.add_argument('-o', '--output', dest='output', default=None,
                        help='write the JSON map to this file instead of '
                             'standard output')
    parser.add_argument('--pretty', action='store_true',
                        help='indent JSON output')
    parser.add_argument('--json', action='store_true',
                        help='JSON output (default; accepted for compatibility)')
    parser.add_argument('--no-media', dest='include_media',
                        action='store_false', default=True,
                        help='only map charts/OLE/package objects, not '
                             'images and audio/video')
    parser.add_argument('--include-media', dest='include_media',
                        action='store_true',
                        help='also map images and audio/video (default)')
    parser.add_argument('input', nargs='+', metavar='FILE',
                        help='OOXML file(s) to map')
    args = parser.parse_args(cmd_line_args)

    maps = []
    for filename in args.input:
        try:
            maps.append(build_evidence_map(filename,
                                           include_media=args.include_media))
        except Exception as exc:
            sys.stderr.write('error mapping %s: %s\n' % (filename, exc))
            return 1

    payload = maps[0] if len(maps) == 1 else maps
    text = json.dumps(payload, indent=2 if args.pretty else None,
                      sort_keys=True)
    if args.output:
        with open(args.output, 'w') as handle:
            handle.write(text)
            handle.write('\n')
    else:
        sys.stdout.write(text)
        sys.stdout.write('\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
