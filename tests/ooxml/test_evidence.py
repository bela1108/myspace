"""Tests for the read-only OOXML evidence map."""

import json
import os
import tempfile
import unittest
import zipfile
from hashlib import sha256

from oletools.ooxml import EvidenceMap, build_evidence_map
from tests.test_utils import call_and_capture


CHART_REL = ('http://schemas.openxmlformats.org/officeDocument/2006/'
             'relationships/chart')


def _relationships(targets):
    rels = ['<?xml version="1.0" encoding="UTF-8"?>',
            '<Relationships xmlns="http://schemas.openxmlformats.org/'
            'package/2006/relationships">']
    for index, target in enumerate(targets, 1):
        rels.append('<Relationship Id="rId%d" Type="%s" Target="%s"/>'
                    % (index, CHART_REL, target))
    rels.append('</Relationships>')
    return ''.join(rels)


def _content_types(chart_parts):
    overrides = ''.join(
        '<Override PartName="/%s" ContentType="application/vnd.openxml'
        'formats-officedocument.drawingml.chart+xml"/>' % part
        for part in chart_parts)
    return ('<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/'
            'content-types">'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '%s</Types>' % overrides)


def make_workbook(path, chart_targets, identical_bytes=False):
    """Build a macro-free xlsx-shaped zip for mapping tests.

    chart_targets maps worksheet number to one or more chart targets.
    """
    chart_parts = sorted(set(
        target.split('/')[-1] for targets in chart_targets.values()
        for target in targets))
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as zipper:
        zipper.writestr('[Content_Types].xml', _content_types(
            'xl/charts/' + part for part in chart_parts))
        for part in chart_parts:
            data = (b'<chart>identical bytes</chart>' if identical_bytes
                    else ('<chart>%s</chart>' % part).encode('ascii'))
            zipper.writestr('xl/charts/' + part, data)
        for number, targets in chart_targets.items():
            zipper.writestr('xl/worksheets/sheet%d.xml' % number,
                            '<worksheet/>')
            zipper.writestr(
                'xl/worksheets/_rels/sheet%d.xml.rels' % number,
                _relationships(targets))


class TestEvidenceMap(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix='oletools-evidence-')

    def tearDown(self):
        import shutil
        shutil.rmtree(self.temp_dir)

    def path(self, name='report.xlsx'):
        return os.path.join(self.temp_dir, name)

    def test_same_part_referenced_by_several_worksheets(self):
        path = self.path()
        make_workbook(path, {
            1: ['../charts/chart1.xml', '../charts/chart1.xml'],
            2: ['../charts/chart1.xml'],
            3: ['../charts/chart1.xml'],
        })
        mapping = build_evidence_map(path)

        self.assertEqual(mapping.object_count, 1)
        self.assertEqual(mapping.reference_count, 4)
        self.assertEqual(mapping.referencing_part_count, 3)
        obj = mapping.objects[0]
        self.assertEqual(obj.id, 'xl/charts/chart1.xml')
        self.assertEqual(obj.container_path, 'xl/charts/chart1.xml')
        self.assertEqual(obj.reference_count, 4)
        self.assertEqual(obj.referencing_part_count, 3)
        self.assertEqual(obj.referenced_by,
                         ['xl/worksheets/sheet1.xml',
                          'xl/worksheets/sheet2.xml',
                          'xl/worksheets/sheet3.xml'])
        self.assertTrue(obj.multi_referenced)
        self.assertEqual(obj.content_type,
                         'application/vnd.openxmlformats-officedocument.'
                         'drawingml.chart+xml')
        self.assertEqual(len(mapping.object_summaries), 1)
        self.assertEqual(mapping.referencing_parts, obj.referenced_by)

    def test_identical_bytes_are_still_two_objects(self):
        path = self.path()
        make_workbook(path, {
            1: ['../charts/chart1.xml'],
            2: ['../charts/chart2.xml'],
        }, identical_bytes=True)

        with open(path, 'rb') as handle:
            before = sha256(handle.read()).hexdigest()
        mapping = build_evidence_map(path)
        with open(path, 'rb') as handle:
            after = sha256(handle.read()).hexdigest()

        self.assertEqual(mapping.object_count, 2)
        self.assertEqual(mapping.reference_count, 2)
        first, second = mapping.objects
        self.assertNotEqual(first.id, second.id)
        self.assertEqual(first.sha256, second.sha256)
        self.assertEqual(before, after, 'source workbook was modified')

    def test_evidence_map_constructor(self):
        path = self.path()
        make_workbook(path, {1: ['../charts/chart1.xml']})
        mapping = EvidenceMap(path)
        self.assertEqual(mapping.object_count, 1)
        self.assertEqual(mapping.reference_count, 1)
        self.assertIsInstance(mapping.to_dict(), dict)

    def test_json_cli(self):
        path = self.path()
        make_workbook(path, {
            1: ['../charts/chart1.xml'],
            2: ['../charts/chart1.xml'],
            3: ['../charts/chart2.xml'],
        }, identical_bytes=True)
        output, ret_val = call_and_capture('oletools.ooxml_evidence',
                                           ['--no-media', path])
        self.assertEqual(ret_val, 0)
        data = json.loads(output)
        self.assertEqual(data['object_count'], 2)
        self.assertEqual(data['reference_count'], 3)

    def test_oleobj_map_cli(self):
        path = self.path()
        make_workbook(path, {
            1: ['../charts/chart1.xml'],
            2: ['../charts/chart1.xml'],
        })
        output, ret_val = call_and_capture('oletools.oleobj',
                                           ['--map', path])
        self.assertEqual(ret_val, 0)
        data = json.loads(output)
        self.assertEqual(data['object_count'], 1)
        self.assertEqual(data['reference_count'], 2)

    def test_olemap_evidence_map_cli(self):
        path = self.path()
        make_workbook(path, {1: ['../charts/chart1.xml']})
        output, ret_val = call_and_capture('oletools.olemap',
                                           ['--evidence-map', path])
        self.assertEqual(ret_val, 0)
        data = json.loads(output)
        self.assertEqual(data['object_count'], 1)


if __name__ == '__main__':
    unittest.main()
