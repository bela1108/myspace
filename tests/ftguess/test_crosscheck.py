"""Tests for the offline outer/inner/dispatch cross-check in ftguess."""

import io
import os
import tempfile
import unittest
import zipfile

from oletools import ftguess
from tests.test_utils import read


RELS_TEMPLATE = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/'
    'relationships">\n'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/'
    'officeDocument/2006/relationships/officeDocument" Target="{main}"/>\n'
    '</Relationships>')

CONTENT_TYPES_TEMPLATE = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/'
    'content-types">\n'
    '<Override PartName="/{main}" ContentType="{ctype}"/>\n'
    '</Types>')

WORD_MAIN = 'word/document.xml'
WORD_CTYPE = ('application/vnd.openxmlformats-officedocument.'
              'wordprocessingml.document.main+xml')
EXCEL_MAIN = 'xl/workbook.xml'
EXCEL_CTYPE = ('application/vnd.openxmlformats-officedocument.'
               'spreadsheetml.sheet.main+xml')
UNKNOWN_CTYPE = 'application/vnd.example.unmapped.main+xml'


def make_openxml(main_part=WORD_MAIN, content_type=WORD_CTYPE):
    """Build a small but valid OpenXML package in memory."""
    buffer_ = io.BytesIO()
    with zipfile.ZipFile(buffer_, 'w') as archive:
        archive.writestr('_rels/.rels',
                         RELS_TEMPLATE.format(main=main_part))
        archive.writestr(
            '[Content_Types].xml',
            CONTENT_TYPES_TEMPLATE.format(main=main_part,
                                          ctype=content_type))
        archive.writestr(main_part, '<root/>')
    return buffer_.getvalue()


class TestCrossCheck(unittest.TestCase):
    """Offline cross-check of outer container, inner type and dispatch."""

    def test_same_outer_different_inner(self):
        """Word, Excel and an unmapped package share the same outer type."""
        word = ftguess.crosscheck(data=make_openxml())
        excel = ftguess.crosscheck(
            data=make_openxml(EXCEL_MAIN, EXCEL_CTYPE))
        unknown = ftguess.crosscheck(
            data=make_openxml(WORD_MAIN, UNKNOWN_CTYPE))

        # The recognizer sees the same outer classification for all three.
        self.assertEqual(word.outer.value, ftguess.CONTAINER.OpenXML)
        self.assertEqual(excel.outer.value, ftguess.CONTAINER.OpenXML)
        self.assertEqual(unknown.outer.value, ftguess.CONTAINER.OpenXML)
        self.assertEqual(word.status, ftguess.RECONCILE_STATUS.CONFIRMED)
        self.assertEqual(excel.status, ftguess.RECONCILE_STATUS.CONFIRMED)

        # Inner coverage differs: Word/Excel are concrete, the third package
        # has no registered inner type and must stay pending.
        self.assertEqual(word.inner.value, ftguess.FTYPE.WORD2007_DOCX)
        self.assertEqual(excel.inner.value, ftguess.FTYPE.EXCEL2007_XLSX)
        self.assertEqual(unknown.inner.value, ftguess.FTYPE.GENERIC_OPENXML)
        self.assertEqual(unknown.status, ftguess.RECONCILE_STATUS.PENDING)
        self.assertTrue(unknown.missing)
        self.assertIn(UNKNOWN_CTYPE, ' '.join(unknown.missing))

    def test_dispatch_coverage_requires_reclassification(self):
        """A container-only router needs another pass for a concrete inner."""
        data = make_openxml()
        report = ftguess.crosscheck(
            data=data, dispatch_version='container-only@1')

        self.assertEqual(report.status,
                         ftguess.RECONCILE_STATUS.NEEDS_RECLASSIFICATION)
        self.assertEqual(report.outer.value, ftguess.CONTAINER.OpenXML)
        self.assertEqual(report.inner.value, ftguess.FTYPE.WORD2007_DOCX)
        reason = ' '.join(report.reasons)
        self.assertIn('container-only@1', reason)
        self.assertIn(ftguess.FTYPE.WORD2007_DOCX, reason)
        self.assertIn('another classification pass', reason)

        covered = ftguess.crosscheck(
            data=data, dispatch_version='office-ooxml@2')
        self.assertEqual(covered.status,
                         ftguess.RECONCILE_STATUS.CONFIRMED)
        self.assertFalse(covered.reasons)
        # Same attachment and same outer/inner result, different registered
        # version: one office can route it, the other needs another pass.
        self.assertEqual(report.outer.value, covered.outer.value)
        self.assertEqual(report.inner.value, covered.inner.value)
        self.assertEqual(report.action, 'reclassify')
        self.assertEqual(covered.action, 'none')

    def test_outer_inferred_from_inner_states_basis(self):
        """With no file data the outer container comes from the inner type."""
        report = ftguess.crosscheck(
            inner=ftguess.FTYPE.WORD2007_DOCX,
            dispatch_version='office-ooxml@2')

        self.assertTrue(report.outer.inferred)
        self.assertEqual(report.outer.value, ftguess.CONTAINER.OpenXML)
        self.assertEqual(report.status, ftguess.RECONCILE_STATUS.INFERRED)
        basis = ' '.join(report.basis)
        self.assertIn('inferred from', basis)
        self.assertIn('FType_Word2007', basis)
        self.assertIn('container is OpenXML', basis)

    def test_infer_container_from_content_type_and_clsid(self):
        container, basis = ftguess.infer_container_from_inner(WORD_CTYPE)
        self.assertEqual(container, ftguess.CONTAINER.OpenXML)
        self.assertIn('OpenXML content-type', basis)

        container, basis = ftguess.infer_container_from_inner(
            '00020906-0000-0000-C000-000000000046')
        self.assertEqual(container, ftguess.CONTAINER.OLE)
        self.assertIn('OLE root CLSID', basis)

    def test_zip_outer_is_compatible_with_openxml_inner(self):
        report = ftguess.crosscheck(
            outer=ftguess.CONTAINER.ZIP,
            inner=ftguess.FTYPE.WORD2007_DOCX)
        self.assertEqual(report.status, ftguess.RECONCILE_STATUS.CONFIRMED)
        self.assertFalse(report.mismatches)

    def test_ole_fixture_uses_clsid_as_inner_evidence(self):
        report = ftguess.crosscheck(
            data=read('msodde/harmless-clean.doc'),
            dispatch_version='office-ooxml@2')
        self.assertEqual(report.outer.value, ftguess.CONTAINER.OLE)
        self.assertEqual(report.inner.value, ftguess.FTYPE.WORD97)
        self.assertEqual(report.status, ftguess.RECONCILE_STATUS.CONFIRMED)
        self.assertIn('root storage CLSID',
                      ' '.join(report.inner.evidence))

    def test_declared_type_mismatch(self):
        report = ftguess.crosscheck(
            data=make_openxml(), declared_filetype='Excel2007_XLSX')
        self.assertEqual(report.status, ftguess.RECONCILE_STATUS.MISMATCH)
        self.assertIn('Excel2007_XLSX', ' '.join(report.mismatches))
        self.assertIn('Word2007_DOCX', ' '.join(report.mismatches))

    def test_unregistered_dispatch_stays_pending(self):
        report = ftguess.crosscheck(
            data=make_openxml(), dispatch_version='unknown@99')
        self.assertEqual(report.status, ftguess.RECONCILE_STATUS.PENDING)
        self.assertIn('unknown@99', ' '.join(report.missing))

    def test_report_as_dict(self):
        report = ftguess.crosscheck(
            data=make_openxml(), dispatch_version='office-ooxml@2')
        result = report.as_dict()
        self.assertEqual(result['status'],
                         ftguess.RECONCILE_STATUS.CONFIRMED)
        self.assertEqual(result['outer']['value'],
                         ftguess.CONTAINER.OpenXML)
        self.assertEqual(result['inner']['value'],
                         ftguess.FTYPE.WORD2007_DOCX)
        self.assertEqual(result['dispatch_version'], 'office-ooxml@2')

    def test_crosscheck_from_file_path(self):
        data = make_openxml()
        descriptor, path = tempfile.mkstemp()
        try:
            os.write(descriptor, data)
            os.close(descriptor)
            descriptor = None
            report = ftguess.crosscheck(filepath=path)
            self.assertEqual(report.inner.value,
                             ftguess.FTYPE.WORD2007_DOCX)
            self.assertEqual(report.status,
                             ftguess.RECONCILE_STATUS.CONFIRMED)
        finally:
            if descriptor is not None:
                os.close(descriptor)
            if os.path.isfile(path):
                os.unlink(path)


if __name__ == '__main__':
    unittest.main()
