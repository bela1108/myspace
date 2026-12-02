# This file is part of CycloneDX Python Library
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) OWASP Foundation. All Rights Reserved.

"""Command-line entry point for compliance audits."""

import argparse
import sys
from json import dumps as json_dumps
from pathlib import Path
from typing import Optional, Sequence, TextIO

from ..exception import CycloneDxException
from .manifest import audit_from_manifest


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='python -m cyclonedx.audit',
        description='Audit CycloneDX BOM components, services, and dependencies against context-bound approvals.',
    )
    parser.add_argument('--input', required=True, type=Path,
                        help='audit manifest JSON referencing local BOM files')
    parser.add_argument('--format', choices=('text', 'json'), default='text',
                        help='report format (default: text)')
    parser.add_argument('--output', type=Path,
                        help='write the report to this file instead of stdout')
    return parser


def main(argv: Optional[Sequence[str]] = None, stdout: Optional[TextIO] = None) -> int:
    args = _parser().parse_args(argv)
    try:
        report = audit_from_manifest(args.input)
    except (OSError, ValueError, CycloneDxException) as error:
        print(f'audit input error: {error}', file=sys.stderr)
        return 2
    if args.format == 'json':
        rendered = json_dumps(report.to_dict(), indent=2, sort_keys=True)
    else:
        rendered = report.to_text()
    if args.output:
        args.output.write_text(rendered + '\n', encoding='utf-8')
    else:
        print(rendered, file=stdout or sys.stdout)
    return 0 if report.compliant else 1
