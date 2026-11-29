#!/usr/bin/env python

"""Acceptance tests for oletools.replay using only synthetic OOXML files."""

from __future__ import print_function

import hashlib
import json
import os
import shutil
import tempfile
import unittest
import zipfile

from oletools import replay


FIXED_ZIP_DATE = (2025, 1, 2, 3, 4, 6)


CONTENT_TYPES = u'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
</Types>
'''

ROOT_RELS = u'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>
'''

EMPTY_DOC_RELS = u'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
</Relationships>
'''

EXTERNAL_DOC_RELS = u'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://example.invalid/replay" TargetMode="External"/>
</Relationships>
'''


def document_xml(text):
    return (u'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            u'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            u'<w:body><w:p><w:r><w:t>%s</w:t></w:r></w:p></w:body></w:document>\n' % text)


STYLES_XML = u'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>
</w:styles>
'''


def write_zip_member(archive, name, text):
    info = zipfile.ZipInfo(name, date_time=FIXED_ZIP_DATE)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o600 << 16
    archive.writestr(info, text.encode('utf-8'))


def make_docx(path, text='synthetic document', external=False):
    with zipfile.ZipFile(path, 'w') as archive:
        write_zip_member(archive, '[Content_Types].xml', CONTENT_TYPES)
        write_zip_member(archive, '_rels/.rels', ROOT_RELS)
        write_zip_member(archive, 'word/document.xml', document_xml(text))
        write_zip_member(archive, 'word/styles.xml', STYLES_XML)
        write_zip_member(archive, 'word/_rels/document.xml.rels',
                         EXTERNAL_DOC_RELS if external else EMPTY_DOC_RELS)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def zip_members(path):
    members = {}
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():
            data = archive.read(name)
            members[name] = {
                'sha256': hashlib.sha256(data).hexdigest(),
                'size': len(data),
            }
    return members


def sealed_record(path, artifact, claims, name='synthetic.docx', checked_extra=None):
    members = zip_members(artifact)
    checked_extra = checked_extra or []
    for member_name in checked_extra:
        members[member_name]['checked'] = True
    data = {
        'schema': replay.SCHEMA_RECORD,
        'name': name,
        'signoff': {'date': '2025-01-02', 'container_checked': True},
        'archive': {'sha256': sha256_file(artifact)},
        'members': members,
        'claims': claims,
    }
    with open(path, 'w') as handle:
        json.dump(data, handle, indent=2, sort_keys=True)
    return data


def recover_members(artifact, destination, names):
    with zipfile.ZipFile(artifact) as archive:
        for name in names:
            target = os.path.join(destination, *name.split('/'))
            parent = os.path.dirname(target)
            if not os.path.isdir(parent):
                os.makedirs(parent)
            with open(target, 'wb') as handle:
                handle.write(archive.read(name))


def default_claims(artifact):
    members = zip_members(artifact)
    return [
        {
            'id': 'C1',
            'statement': 'the signed document part is unchanged',
            'kind': 'member_digest',
            'requires': ['word/document.xml'],
            'expected': {'word/document.xml': members['word/document.xml']['sha256']},
        },
        {
            'id': 'C2',
            'statement': 'there are no external relationships',
            'kind': 'external_relationships',
            'requires': ['_rels/.rels', 'word/_rels/document.xml.rels'],
            'expected': 0,
        },
        {
            'id': 'C3',
            'statement': 'there are no VBA macros',
            'kind': 'vba_macros',
            'requires': ['@container'],
            'expected': False,
        },
        {
            'id': 'C4',
            'statement': 'the container is not encrypted',
            'kind': 'encryption',
            'requires': ['@container'],
            'expected': False,
        },
    ]


class ReplayTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='oletools-replay-')
        self.artifact = os.path.join(self.tmp, 'synthetic.docx')
        self.sealed = os.path.join(self.tmp, 'sealed.json')
        self.recovered = os.path.join(self.tmp, 'recovered')
        os.makedirs(self.recovered)
        make_docx(self.artifact)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_replay(self, claims=None, artifact=None, members_dir=None):
        claims = claims if claims is not None else default_claims(self.artifact)
        sealed_record(self.sealed, self.artifact, claims,
                      checked_extra=['[Content_Types].xml'])
        record = replay.SealedRecord.load(self.sealed)
        view = replay.MaterialView(artifact=artifact, members_dir=members_dir)
        return replay.ReplayEngine(record, view).run()

    def conclusions_by_id(self, report):
        return dict((item['id'], item) for item in report.to_dict()['conclusions'])


class FullArtifactTests(ReplayTestBase):
    def test_full_artifact_replays_member_and_container_claims(self):
        report = self.run_replay(artifact=self.artifact)
        data = report.to_dict()
        conclusions = self.conclusions_by_id(report)

        self.assertEqual(data['summary']['currently_verified'], 4)
        self.assertEqual(conclusions['C1']['replay_level'], replay.ReplayLevel.MEMBER)
        self.assertEqual(conclusions['C1']['status'], replay.ReplayStatus.REPLAYED_PASS)
        self.assertEqual(conclusions['C2']['status'], replay.ReplayStatus.REPLAYED_PASS)
        self.assertEqual(conclusions['C3']['replay_level'], replay.ReplayLevel.CONTAINER)
        self.assertEqual(conclusions['C3']['status'], replay.ReplayStatus.REPLAYED_PASS)
        self.assertEqual(conclusions['C4']['status'], replay.ReplayStatus.REPLAYED_PASS)
        self.assertEqual(data['artifact']['archive_identity_match'], True)

    def test_member_matrix_maps_checked_readable_and_required(self):
        report = self.run_replay(artifact=self.artifact)
        data = report.to_dict()
        members = dict((item['name'], item) for item in data['members'])

        self.assertTrue(members['[Content_Types].xml']['checked_at_signoff'])
        self.assertEqual(members['[Content_Types].xml']['required_by'], [])
        self.assertTrue(members['[Content_Types].xml']['readable_today'])
        self.assertEqual(members['word/document.xml']['required_by'], ['C1'])
        self.assertTrue(members['word/document.xml']['digest_match'])

    def test_replayed_fail_is_reported_against_identical_material(self):
        claims = default_claims(self.artifact)
        claims[1]['expected'] = 1  # sealed value is wrong for these same bytes
        report = self.run_replay(claims=claims, artifact=self.artifact)
        conclusion = self.conclusions_by_id(report)['C2']
        self.assertEqual(conclusion['status'], replay.ReplayStatus.REPLAYED_FAIL)
        self.assertEqual(conclusion['current_verification'], 'fail')
        self.assertEqual(conclusion['replay_level'], replay.ReplayLevel.MEMBER)

    def test_changed_material_is_never_a_current_pass(self):
        claims = default_claims(self.artifact)
        sealed_record(self.sealed, self.artifact, claims)
        make_docx(self.artifact, text='changed after sign-off')

        record = replay.SealedRecord.load(self.sealed)
        view = replay.MaterialView(artifact=self.artifact)
        data = replay.ReplayEngine(record, view).run().to_dict()

        self.assertEqual(data['summary']['currently_verified'], 0)
        for conclusion in data['conclusions']:
            self.assertEqual(conclusion['status'], replay.ReplayStatus.MATERIAL_CHANGED)
            self.assertEqual(conclusion['current_verification'], 'unknown')


class RecoveredMaterialTests(ReplayTestBase):
    def test_sealed_summary_only_keeps_every_claim_historical(self):
        claims = default_claims(self.artifact)
        report = self.run_replay(claims=claims)
        data = report.to_dict()

        self.assertEqual(data['summary']['currently_verified'], 0)
        self.assertEqual(data['summary']['historical_facts_recorded'], 4)
        for conclusion in data['conclusions']:
            self.assertEqual(conclusion['status'], replay.ReplayStatus.HISTORICAL_ONLY)
            self.assertEqual(conclusion['current_verification'], 'unknown')
            self.assertIn(conclusion['replay_level'],
                          (replay.ReplayLevel.SEALED, replay.ReplayLevel.NONE))
        self.assertTrue(all(not item['readable_today'] for item in data['members']))

    def test_recovered_members_keep_only_member_claims_live(self):
        claims = default_claims(self.artifact)
        recover_members(self.artifact, self.recovered,
                        ['word/document.xml', '_rels/.rels',
                         'word/_rels/document.xml.rels'])
        report = self.run_replay(claims=claims, members_dir=self.recovered)
        data = report.to_dict()
        conclusions = self.conclusions_by_id(report)

        self.assertEqual(conclusions['C1']['replay_level'], replay.ReplayLevel.MEMBER)
        self.assertEqual(conclusions['C1']['status'], replay.ReplayStatus.REPLAYED_PASS)
        self.assertEqual(conclusions['C2']['status'], replay.ReplayStatus.REPLAYED_PASS)

        self.assertEqual(conclusions['C3']['replay_level'], replay.ReplayLevel.SEALED)
        self.assertEqual(conclusions['C3']['status'], replay.ReplayStatus.HISTORICAL_ONLY)
        self.assertEqual(conclusions['C3']['historical_fact'], 'pass')
        self.assertEqual(conclusions['C3']['current_verification'], 'unknown')
        self.assertEqual(conclusions['C4']['status'], replay.ReplayStatus.HISTORICAL_ONLY)
        self.assertEqual(data['summary']['currently_verified'], 2)

    def test_missing_member_stays_historical(self):
        claims = default_claims(self.artifact)
        recover_members(self.artifact, self.recovered, ['_rels/.rels'])
        report = self.run_replay(claims=claims, members_dir=self.recovered)
        conclusion = self.conclusions_by_id(report)['C1']
        members = dict((item['name'], item) for item in report.to_dict()['members'])

        self.assertEqual(conclusion['status'], replay.ReplayStatus.HISTORICAL_ONLY)
        self.assertEqual(conclusion['replay_level'], replay.ReplayLevel.SEALED)
        self.assertEqual(conclusion['historical_fact'], 'pass')
        self.assertEqual(conclusion['current_verification'], 'unknown')
        self.assertTrue(members['word/document.xml']['checked_at_signoff'])
        self.assertFalse(members['word/document.xml']['readable_today'])

    def test_partial_required_material_is_not_replayed(self):
        claims = default_claims(self.artifact)
        recover_members(self.artifact, self.recovered, ['_rels/.rels'])
        report = self.run_replay(claims=claims, members_dir=self.recovered)
        conclusion = self.conclusions_by_id(report)['C2']

        self.assertEqual(conclusion['status'], replay.ReplayStatus.PARTIAL_MATERIAL)
        self.assertEqual(conclusion['replay_level'], replay.ReplayLevel.SEALED)
        self.assertEqual(conclusion['historical_fact'], 'pass')
        self.assertEqual(conclusion['current_verification'], 'unknown')
        self.assertTrue(any('1 of 2' in note for note in conclusion['notes']))

    def test_recovered_member_source_is_recorded(self):
        claims = default_claims(self.artifact)
        recover_members(self.artifact, self.recovered, ['word/document.xml'])
        report = self.run_replay(claims=claims, members_dir=self.recovered)
        members = dict((item['name'], item) for item in report.to_dict()['members'])
        self.assertEqual(members['word/document.xml']['source'], 'recovered')

    def test_member_only_readable_today_is_still_listed(self):
        claims = default_claims(self.artifact)
        data = {
            'schema': replay.SCHEMA_RECORD,
            'name': 'synthetic.docx',
            'signoff': {'date': '2025-01-02', 'container_checked': True},
            'archive': {'sha256': sha256_file(self.artifact)},
            'members': zip_members(self.artifact),
            'claims': claims,
        }
        del data['members']['word/styles.xml']
        with open(self.sealed, 'w') as handle:
            json.dump(data, handle, indent=2, sort_keys=True)

        record = replay.SealedRecord.load(self.sealed)
        view = replay.MaterialView(artifact=self.artifact)
        report = replay.ReplayEngine(record, view).run()
        members = dict((item['name'], item) for item in report.to_dict()['members'])

        self.assertIn('word/styles.xml', members)
        self.assertFalse(members['word/styles.xml']['in_sealed_summary'])
        self.assertFalse(members['word/styles.xml']['checked_at_signoff'])
        self.assertTrue(members['word/styles.xml']['readable_today'])
        self.assertIsNone(members['word/styles.xml']['sealed_sha256'])


class CoverageAndRenderingTests(ReplayTestBase):
    def test_member_not_checked_at_signoff_is_not_covered(self):
        claims = default_claims(self.artifact)
        claims.append({
            'id': 'C5',
            'statement': 'the styles part was reviewed',
            'kind': 'member_digest',
            'requires': ['word/styles.xml'],
            'expected': {
                'word/styles.xml': zip_members(self.artifact)['word/styles.xml']['sha256'],
            },
        })
        # Replace the inferred checked flag with an explicit false record for
        # the styles member, then write the sealed summary by hand.
        data = {
            'schema': replay.SCHEMA_RECORD,
            'name': 'synthetic.docx',
            'signoff': {'date': '2025-01-02', 'container_checked': True},
            'archive': {'sha256': sha256_file(self.artifact)},
            'members': zip_members(self.artifact),
            'claims': claims,
        }
        data['members']['word/styles.xml']['checked'] = False
        with open(self.sealed, 'w') as handle:
            json.dump(data, handle, indent=2, sort_keys=True)

        record = replay.SealedRecord.load(self.sealed)
        view = replay.MaterialView(artifact=self.artifact)
        report = replay.ReplayEngine(record, view).run()
        conclusion = self.conclusions_by_id(report)['C5']

        self.assertEqual(conclusion['status'], replay.ReplayStatus.NOT_COVERED)
        self.assertEqual(conclusion['historical_fact'], 'unknown')
        self.assertEqual(conclusion['current_verification'], 'unknown')
        self.assertEqual(conclusion['replay_level'], replay.ReplayLevel.MEMBER)

    def test_report_is_repeatable_and_markdown_has_levels(self):
        first = self.run_replay(artifact=self.artifact)
        second = self.run_replay(artifact=self.artifact)
        self.assertEqual(first.to_json(), second.to_json())

        markdown = first.to_markdown()
        self.assertIn('| Replay level |', markdown)
        self.assertIn('`L2-member-bytes`', markdown)
        self.assertIn('`L3-container-bytes`', markdown)
        self.assertIn('Historical fact', markdown)
        self.assertIn('Current verification', markdown)

    def test_cli_writes_json_and_fails_on_unverified(self):
        claims = default_claims(self.artifact)
        sealed_record(self.sealed, self.artifact, claims)
        output = os.path.join(self.tmp, 'report.json')
        exit_code = replay.main([
            '--sealed', self.sealed,
            '--artifact', self.artifact,
            '--format', 'json',
            '--output', output,
        ])
        self.assertEqual(exit_code, 0)
        with open(output) as handle:
            data = json.load(handle)
        self.assertEqual(data['summary']['currently_verified'], 4)

        recover_members(self.artifact, self.recovered, ['word/document.xml'])
        exit_code = replay.main([
            '--sealed', self.sealed,
            '--members-dir', self.recovered,
            '--format', 'json',
            '--output', output,
            '--fail-on-unverified',
        ])
        self.assertEqual(exit_code, 1)

    def test_validator_rejects_historical_upgrade(self):
        report = self.run_replay(artifact=self.artifact)
        data = report.to_dict()
        data['conclusions'][0]['replay_level'] = replay.ReplayLevel.SEALED
        with self.assertRaises(AssertionError):
            report._validate(data)


if __name__ == '__main__':
    unittest.main()
