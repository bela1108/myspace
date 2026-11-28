#!/usr/bin/env python3

# Copyright 2024 Ryan Benson
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import argparse
import csv
import json
import os
import sys
from unfurl import core, provenance


def _split_source_and_url(value):
    """Accept "label=URL", "label<TAB>URL", or a bare URL."""

    value = value.strip()
    if not value:
        return None
    if value.lower().startswith(('http://', 'https://')):
        return value
    for delimiter in ('\t', ' | '):
        if delimiter in value:
            source, url = value.split(delimiter, 1)
            if url.strip().lower().startswith(('http://', 'https://')):
                return {'source': source.strip(), 'url': url.strip()}
    if '=' in value:
        source, url = value.split('=', 1)
        if url.strip().lower().startswith(('http://', 'https://')):
            return {'source': source.strip(), 'url': url.strip()}
    return value


def _evidence_items(tokens):
    """Expand files into one observation per line, preserving file order."""

    items = []
    for token in tokens:
        if os.path.isfile(token):
            with open(token, errors='ignore') as evidence_file:
                for line_number, line in enumerate(evidence_file, start=1):
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    try:
                        parsed = json.loads(line)
                    except json.JSONDecodeError:
                        parsed = _split_source_and_url(line)
                    if parsed is None:
                        continue
                    if isinstance(parsed, str):
                        parsed = {'source': f'{os.path.basename(token)}:{line_number}',
                                  'url': parsed}
                    items.append(parsed)
        else:
            parsed = _split_source_and_url(token)
            if parsed is not None:
                items.append(parsed)
    return items


def _write_comparison(comparison, args):
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as output_file:
            if args.type == 'json':
                json.dump(comparison.to_dict(), output_file, indent=2)
                output_file.write('\n')
            else:
                output_file.write(comparison.render_side_by_side())
                output_file.write('\n')
        return

    if args.type == 'json':
        print(comparison.to_json(indent=2))
    else:
        print(comparison.render_side_by_side())


def configure_output_encoding():
    """Make the console streams able to carry unfurl's output.

    The text tree is drawn with box-drawing characters, edge labels can be
    emoji, and node values can hold anything that was in the input. Python
    encodes stdout using the locale's encoding, which on Windows is typically
    cp1252 and can represent none of those, so printing a tree raises
    UnicodeEncodeError and the whole run is lost.

    Switch the streams to UTF-8, unless the user set PYTHONIOENCODING, in which
    case they have already said what they want and we leave it alone.
    """
    if os.environ.get('PYTHONIOENCODING'):
        return

    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding='utf-8')
        except (AttributeError, OSError, ValueError):
            # Not a reconfigurable text stream (it may have been replaced with
            # something else entirely). Settle for not raising on characters it
            # cannot represent, if even that much is possible.
            try:
                stream.reconfigure(errors='replace')
            except (AttributeError, OSError, ValueError):
                pass


def command_line_interface():
    configure_output_encoding()

    parser = argparse.ArgumentParser(
        description='unfurl takes a URL and expands ("unfurls") it into a directed graph, extracting every '
                    'bit of information from the URL and exposing the obscured.')
    parser.add_argument(
        'what_to_unfurl',
        nargs='?',
        help='what to unfurl. typically this is a URL, but it also supports integers (timestamps), '
             'encoded protobufs, and more. if this is instead a file path, unfurl will open '
             'that file and process each line in it as a separate input.')
    parser.add_argument(
        '-d', '--detailed', help='show more detailed explanations.', action='store_true')
    parser.add_argument(
        '-f', '--filter', help='only output lines that match this filter.')
    parser.add_argument(
        '-l', '--lookups', help='allow remote lookups to enhance results.',
        action='store_true', default=None)
    parser.add_argument(
        '-o', '--output',
        help='file to save output (as CSV) to. if omitted, output is sent to '
             'stdout (typically this means displayed in the console).')
    parser.add_argument(
        '-t', '--type', help='Type of output to produce',
        choices=['tree', 'json', 'evidence', 'timeline'], default='tree'
    )
    parser.add_argument(
        '--compare', nargs='+', metavar='URL_OR_FILE',
        help='compare two or more copies of a link offline. Each item may be a URL, '
             'a file of URLs, or "source=URL". Repeated destination snapshots stay '
             'separate observations.')
    parser.add_argument(
        '--evidence', '--timeline', '--side-by-side', dest='evidence',
        action='store_true',
        help='show the offline evidence timeline (same as "-t evidence").')
    parser.add_argument(
        '--offline', action='store_true',
        help='never make remote lookups. Evidence comparison is always offline.')
    parser.add_argument(
        '-v', '-V', '--version', action='version', version=f'unfurl v{core.unfurl.__version__}')
    args = parser.parse_args()

    if not args.what_to_unfurl and not args.compare:
        parser.error('the following arguments are required: what_to_unfurl')

    evidence_mode = bool(args.compare or args.evidence or args.type in ('evidence', 'timeline'))
    if evidence_mode:
        tokens = args.compare if args.compare else [args.what_to_unfurl]
        items = _evidence_items(tokens)
        if not items:
            parser.error('no URLs found for evidence comparison')
        comparison = provenance.compare_observations(items)
        _write_comparison(comparison, args)
        return

    items_to_unfurl = []

    if os.path.isfile(args.what_to_unfurl):
        with open(args.what_to_unfurl, errors='ignore') as f:
            for input_url in f:
                items_to_unfurl.append(input_url.rstrip())

    else:
        items_to_unfurl.append(args.what_to_unfurl)

    if args.offline:
        args.lookups = False

    if args.output:
        with open(args.output, 'w', newline='', encoding='utf-8') as csv_file:
            csv_writer = csv.writer(csv_file, quoting=csv.QUOTE_ALL)
            csv_writer.writerow(['url', 'unfurled'])

            unfurl_instance = core.Unfurl(remote_lookups=args.lookups)
            for item in items_to_unfurl:
                unfurl_instance.add_to_queue(
                    data_type='url', key=None,
                    value=item)
                unfurl_instance.parse_queue()
                if args.type == 'json':
                    csv_writer.writerow(
                        [item, unfurl_instance.generate_full_json()])
                else:
                    csv_writer.writerow(
                        [item, unfurl_instance.generate_text_tree(
                            detailed=args.detailed,
                            output_filter=args.filter)])
                unfurl_instance.reset_graph_state()

    else:
        unfurl_instance = core.Unfurl(remote_lookups=args.lookups)
        for item in items_to_unfurl:
            unfurl_instance.add_to_queue(
                data_type='url', key=None,
                value=item)
            unfurl_instance.parse_queue()

            if args.type == 'json':
                print(unfurl_instance.generate_full_json())
            else:
                print(unfurl_instance.generate_text_tree(
                    detailed=args.detailed, output_filter=args.filter))
            print()
            unfurl_instance.reset_graph_state()


if __name__ == '__main__':
    command_line_interface()
