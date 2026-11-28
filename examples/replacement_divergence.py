"""Generate a replacement divergence proof from legacy and candidate rule sets."""
import argparse
import json
import pathlib

from plyara.utils import build_replacement_proof
from plyara.utils import render_replacement_markdown


def _read_path(path):
    """Read a YARA file, or all YARA files in a directory, keyed by name."""
    target = pathlib.Path(path)

    if target.is_dir():
        return {entry.name: entry.read_text(encoding='utf-8') for entry in sorted(target.glob('*.yar'))}

    return {target.name: target.read_text(encoding='utf-8')}


def main():
    """Run the replacement divergence proof command."""
    parser = argparse.ArgumentParser(description='Prove how candidate replacement rule sets diverge.')
    parser.add_argument('--legacy', required=True, help='File or directory of legacy YARA rules.')
    parser.add_argument(
        '--candidate',
        action='append',
        required=True,
        metavar='ID=PATH',
        help='Candidate identifier and its YARA file or directory. Repeat for each candidate.',
    )
    parser.add_argument('--output', help='Write the proof to this file instead of stdout.')
    parser.add_argument('--format', choices=('json', 'markdown'), default='json', help='Proof output format.')
    args = parser.parse_args()

    candidates = dict()
    for value in args.candidate:
        candidate_id, separator, path = value.partition('=')
        if not separator or not candidate_id or not path:
            parser.error(f'--candidate must be ID=PATH, got {value!r}')
        candidates[candidate_id] = _read_path(path)

    proof = build_replacement_proof(_read_path(args.legacy), candidates)

    if args.format == 'markdown':
        rendered = render_replacement_markdown(proof)
    else:
        rendered = json.dumps(proof, indent=2, sort_keys=True) + '\n'

    if args.output:
        pathlib.Path(args.output).write_text(rendered, encoding='utf-8')
    else:
        print(rendered, end='')


if __name__ == '__main__':
    main()
