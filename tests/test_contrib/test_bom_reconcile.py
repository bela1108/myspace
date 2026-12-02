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


import json
import os
import tempfile
from pathlib import Path
from unittest import TestCase

from packageurl import PackageURL

from cyclonedx.contrib.bom.reconcile import (
    MatchVerdict,
    ReconciliationReport,
    load_inventory,
    load_withdrawals,
    main,
    reconcile,
    reconcile_boms,
)
from cyclonedx.model.bom import Bom
from cyclonedx.model import HashAlgorithm, HashType
from cyclonedx.model.component import Component
from tests import PROJECT_ROOT_DIRECTORY


DEMO_DIRECTORY = Path(PROJECT_ROOT_DIRECTORY) / 'examples' / 'reconcile'


def _demo_report() -> ReconciliationReport:
    return reconcile(
        load_inventory(DEMO_DIRECTORY / 'authority-bom-1.6.json'),
        load_inventory(DEMO_DIRECTORY / 'branch-bom-1.4.xml'),
        load_withdrawals(DEMO_DIRECTORY / 'withdrawal-certificate.json'),
    )


class TestReconcileDemo(TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls.report = _demo_report()

    def _entry(self, bom_ref: str) -> object:
        return next(entry for entry in self.report.entries if entry.legacy.bom_ref == bom_ref)

    def test_summary_has_all_three_outcomes(self) -> None:
        self.assertEqual({
            'equivalent': 3,
            'insufficient': 2,
            'conflict': 2,
            'directlyReusable': 3,
        }, self.report.summary)

    def test_purl_match_is_equivalent(self) -> None:
        entry = self._entry('branch-lib-alpha@2.4.1')
        self.assertEqual(MatchVerdict.EQUIVALENT, entry.verdict)
        self.assertTrue(entry.reusable)
        self.assertEqual('hq-lib-alpha@2.4.1', entry.selected_match.authority.bom_ref)
        self.assertIn('purl', entry.selected_match.reason)

    def test_hash_match_is_equivalent_without_purl(self) -> None:
        entry = self._entry('branch-lib-beta@1.0.0')
        self.assertEqual(MatchVerdict.EQUIVALENT, entry.verdict)
        self.assertEqual(('hash',), tuple(item.field_name for item in entry.selected_match.supports))
        self.assertEqual((), entry.legacy.values_for('purl'))

    def test_name_only_is_insufficient(self) -> None:
        entry = self._entry('branch-mystery-lib@0.1.0')
        self.assertEqual(MatchVerdict.INSUFFICIENT, entry.verdict)
        self.assertEqual((), entry.matches)

    def test_conflicting_purl_is_conflict(self) -> None:
        entry = self._entry('branch-lib-gamma@8.0.0')
        self.assertEqual(MatchVerdict.CONFLICT, entry.verdict)
        purl = next(item for item in entry.matches[0].evidence if item.field_name == 'purl')
        self.assertEqual('mismatch', purl.relation)
        self.assertEqual(('pkg:maven/com.acme/lib-gamma@8.0.0',), purl.right_values)

    def test_withdrawal_turns_identity_match_into_conflict(self) -> None:
        entry = self._entry('branch-retired-lib@1.2.0')
        self.assertEqual(MatchVerdict.CONFLICT, entry.verdict)
        self.assertIn('withdrawal', entry.reason)
        match = entry.matches[0]
        self.assertEqual(1, len(match.withdrawal_matches))
        self.assertTrue(match.withdrawal_matches[0].confirmed)
        self.assertEqual('WD-2026-0042', match.withdrawal_matches[0].withdrawal.record_id)

    def test_shared_candidate_keeps_every_legacy_entry(self) -> None:
        equivalent = self._entry('branch-shared-util@3.2.0/npm')
        degraded = self._entry('branch-shared-util@3.2.0/degraded')
        self.assertEqual('acme/shared-util', equivalent.legacy.display_name)
        self.assertEqual(equivalent.legacy.display_name, degraded.legacy.display_name)
        self.assertNotEqual(equivalent.legacy.entry_id, degraded.legacy.entry_id)
        self.assertEqual(MatchVerdict.EQUIVALENT, equivalent.verdict)
        self.assertEqual(MatchVerdict.INSUFFICIENT, degraded.verdict)
        self.assertTrue(any(candidate_id.endswith('/authority-bom-1.6.json#/components/2')
                            for candidate_id in equivalent.shared_candidate_ids))
        self.assertTrue(any(candidate_id.endswith('/authority-bom-1.6.json#/components/2')
                            for candidate_id in degraded.shared_candidate_ids))
        self.assertEqual((), degraded.legacy.values_for('purl'))

    def test_candidate_group_contains_complete_evidence_for_both_entries(self) -> None:
        groups = self.report.to_dict()['candidateGroups']
        self.assertEqual(1, len(groups))
        group = groups[0]
        self.assertEqual(2, len(group['legacyEntries']))
        self.assertEqual(2, len({entry['entryId'] for entry in group['legacyEntries']}))
        self.assertEqual({'acme/shared-util'}, {entry['displayName'] for entry in group['legacyEntries']})
        for entry in group['legacyEntries']:
            self.assertTrue(entry['sourceClaims'])
            self.assertTrue(entry['evidence'][0]['evidence'])

    def test_claim_source_locations_point_into_the_source_documents(self) -> None:
        alpha = self._entry('branch-lib-alpha@2.4.1')
        purl_claim = alpha.legacy.claims_for('purl')[0]
        self.assertTrue(purl_claim.source.path.endswith('branch-bom-1.4.xml'))
        self.assertEqual('/bom/components/component[1]/purl', purl_claim.source.locator)
        evidence_claim = alpha.selected_match.authority.claims_for('purl')[-1]
        self.assertEqual('evidence', evidence_claim.origin)
        self.assertTrue(evidence_claim.source.locator.endswith('/evidence/identity/0/concludedValue'))

    def test_text_report_shows_shared_evidence_and_withdrawal(self) -> None:
        text = self.report.to_text()
        self.assertIn('SHARED CANDIDATES — NOT MERGED (1)', text)
        self.assertIn('branch-shared-util@3.2.0/npm', text)
        self.assertIn('branch-shared-util@3.2.0/degraded', text)
        self.assertIn('WD-2026-0042', text)
        self.assertIn('信息不足', text)
        self.assertIn('确认冲突', text)

    def test_report_json_is_complete_and_serializable(self) -> None:
        data = json.loads(self.report.to_json())
        self.assertEqual(7, len(data['entries']))
        self.assertEqual(3, data['summary']['directlyReusable'])
        self.assertEqual(7, len(data['entries']))
        self.assertTrue(all('sourceClaims' in entry for entry in data['entries']))


class TestReconcileComponentApi(TestCase):

    def test_reconcile_boms_accepts_deserialized_models(self) -> None:
        authority = Bom.from_json(json.loads((DEMO_DIRECTORY / 'authority-bom-1.6.json').read_text(encoding='utf-8')))
        with (DEMO_DIRECTORY / 'branch-bom-1.4.xml').open(encoding='utf-8') as legacy_file:
            legacy = Bom.from_xml(legacy_file)
        report = reconcile_boms(authority, legacy,
                                load_withdrawals(DEMO_DIRECTORY / 'withdrawal-certificate.json'))
        self.assertEqual(3, report.summary['equivalent'])
        self.assertEqual(2, report.summary['conflict'])

    def test_components_with_matching_hash_are_equivalent(self) -> None:
        content = 'a' * 64
        authority = [Component(
            name='lib', version='1.0.0',
            purl=PackageURL.from_string('pkg:npm/acme/lib@1.0.0'),
            hashes=[HashType(alg=HashAlgorithm.SHA_256, content=content)],
        )]
        legacy = [Component(
            name='lib', version='1.0.0',
            hashes=[HashType(alg=HashAlgorithm.SHA_256, content=content)],
        )]
        report = reconcile(authority, legacy)
        self.assertEqual(MatchVerdict.EQUIVALENT, report.entries[0].verdict)
        self.assertEqual(('hash',), tuple(
            item.field_name for item in report.entries[0].selected_match.supports
        ))

    def test_display_name_alone_is_not_equivalence(self) -> None:
        authority = [Component(name='same-name', version='1.0.0')]
        legacy = [Component(name='same-name', version='1.0.0')]
        report = reconcile(authority, legacy)
        self.assertEqual(MatchVerdict.INSUFFICIENT, report.entries[0].verdict)
        self.assertFalse(report.entries[0].reusable)

    def test_local_bom_ref_alone_does_not_link_components(self) -> None:
        authority = [Component(name='authority-name', version='1.0.0', bom_ref='shared-local-ref')]
        legacy = [Component(name='legacy-name', version='1.0.0', bom_ref='shared-local-ref')]
        report = reconcile(authority, legacy)
        self.assertEqual(MatchVerdict.INSUFFICIENT, report.entries[0].verdict)
        self.assertEqual((), report.entries[0].matches)
        self.assertEqual(('shared-local-ref',), report.entries[0].legacy.values_for('bom-ref'))


class TestReconcileCli(TestCase):

    def test_cli_writes_json_and_fails_on_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as temp_directory:
            output = os.path.join(temp_directory, 'report.json')
            exit_code = main([
                '-a', str(DEMO_DIRECTORY / 'authority-bom-1.6.json'),
                '-l', str(DEMO_DIRECTORY / 'branch-bom-1.4.xml'),
                '-w', str(DEMO_DIRECTORY / 'withdrawal-certificate.json'),
                '-f', 'json', '-o', output, '--fail-on', 'conflict',
            ])
            self.assertEqual(2, exit_code)
            data = json.loads(Path(output).read_text(encoding='utf-8'))
            self.assertEqual(2, data['summary']['conflict'])
