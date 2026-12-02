#!/usr/bin/env python3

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

"""Generate the checked-in reconciliation demonstration reports."""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from cyclonedx.contrib.bom.reconcile import load_inventory, load_withdrawals, reconcile  # noqa: E402


def main() -> None:
    here = Path(__file__).resolve().parent
    os.chdir(here)
    authority = load_inventory('authority-bom-1.6.json')
    legacy = load_inventory('branch-bom-1.4.xml')
    withdrawals = load_withdrawals('withdrawal-certificate.json')
    report = reconcile(authority, legacy, withdrawals)
    (here / 'reconciliation-report.json').write_text(report.to_json(indent=2) + '\n', encoding='utf-8')
    (here / 'reconciliation-report.txt').write_text(report.to_text(), encoding='utf-8')
    print(report.to_text())


if __name__ == '__main__':
    main()
