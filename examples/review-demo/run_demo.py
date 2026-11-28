#!/usr/bin/env python3
"""Run the olereview two-document, same-name demonstration."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PYTHON = sys.executable
STORE = HERE / 'store'
INCOMING = HERE / 'incoming'


def run(*args, check=True):
    command = [PYTHON, '-m', 'oletools.olereview'] + [str(arg) for arg in args]
    result = subprocess.run(command, cwd=str(ROOT), capture_output=True,
                            text=True, encoding='utf-8', check=False)
    if check and result.returncode != 0:
        sys.stderr.write(result.stdout)
        sys.stderr.write(result.stderr)
        raise SystemExit('command failed: %s' % ' '.join(command))
    return result


def main():
    shutil.rmtree(str(STORE), ignore_errors=True)
    shutil.rmtree(str(INCOMING), ignore_errors=True)
    (INCOMING / 'first').mkdir(parents=True)
    (INCOMING / 'second').mkdir(parents=True)

    # Two ordinary Word documents with the same submitted name, different content.
    shutil.copy2(str(ROOT / 'tests/test-data/msodde/harmless-clean.doc'),
                 str(INCOMING / 'first/attachment.doc'))
    shutil.copy2(str(ROOT / 'tests/test-data/msodde/harmless-clean.docx'),
                 str(INCOMING / 'second/attachment.doc'))

    review = run('review',
                 INCOMING / 'first/attachment.doc',
                 INCOMING / 'second/attachment.doc',
                 '--store', STORE,
                 '--reviewer', 'static-review',
                 '--note', 'ordinary office document baseline',
                 '--json')
    (HERE / 'reviews.json').write_text(review.stdout, encoding='utf-8')
    review_data = json.loads(review.stdout)
    first_digest = review_data['reviews'][0]['digest']
    second_digest = review_data['reviews'][1]['digest']

    before_decision = run('show', first_digest, '--store', STORE)
    (HERE / 'show-first-before-decision.txt').write_text(before_decision.stdout,
                                                          encoding='utf-8')

    first_decision = run('decide', first_digest,
                         '--verdict', 'benign', '--risk', 'none',
                         '--reviewer', 'reviewer-a',
                         '--rationale', 'Word 97 document; OLE streams and metadata only; no VBA storage.',
                         '--reference', 'CASE-42/first',
                         '--store', STORE)
    (HERE / 'decision-first.txt').write_text(first_decision.stdout, encoding='utf-8')

    second_decision = run('decide', second_digest,
                          '--verdict', 'benign', '--risk', 'none',
                          '--reviewer', 'reviewer-b',
                          '--rationale', 'Word 2007+ document in OOXML/ZIP; no VBA part or external relationship.',
                          '--reference', 'CASE-42/second',
                          '--store', STORE)
    (HERE / 'decision-second.txt').write_text(second_decision.stdout, encoding='utf-8')

    for name, digest in (('show-first.txt', first_digest),
                         ('show-second.txt', second_digest)):
        shown = run('show', digest, '--store', STORE)
        (HERE / name).write_text(shown.stdout, encoding='utf-8')

    listing = run('list', '--name', 'attachment.doc', '--store', STORE)
    (HERE / 'list-by-name.txt').write_text(listing.stdout, encoding='utf-8')

    # The bare name is deliberately ambiguous; both candidate digests are listed.
    ambiguous = run('show', 'attachment.doc', '--store', STORE, check=False)
    if ambiguous.returncode == 0:
        raise SystemExit('expected an ambiguous-name error')
    (HERE / 'ambiguous.txt').write_text(ambiguous.stdout + ambiguous.stderr,
                                        encoding='utf-8')

    run('export', '--format', 'json', '--output', HERE / 'review-record.json',
        '--store', STORE)
    run('export', '--format', 'csv', '--output', HERE / 'review-record.csv',
        '--store', STORE)

    print('Demo complete: %s' % HERE)
    print('Inspect list-by-name.txt, show-first-before-decision.txt, '
          'show-first.txt, show-second.txt and review-record.json')


if __name__ == '__main__':
    main()
