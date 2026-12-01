"""Tests for offline multi-layer evidence adjudication."""

import io
import os
import zipfile

import unittest

from oletools import adjudicate, ftguess
from tests.test_utils import DATA_BASE_DIR

try:
    from os.path import join
except ImportError:                    # pragma: no cover
    from posixpath import join


OOXML_RELS = b'''<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1"
    Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
    Target="word/document.xml"/>
</Relationships>'''

OOXML_CONTENT_TYPES = b'''<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Override PartName="/word/document.xml"
    ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>'''

OOXML_DOCUMENT = b'''<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body/>
</w:document>'''


def make_ooxml_zip(members=None):
    """Return bytes of a minimal but structurally valid OOXML package."""
    if members is None:
        members = {
            '_rels/.rels': OOXML_RELS,
            '[Content_Types].xml': OOXML_CONTENT_TYPES,
            'word/document.xml': OOXML_DOCUMENT,
        }
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as zipper:
        for name, data in members.items():
            zipper.writestr(name, data)
    return output.getvalue()


class TestNestedContainer(unittest.TestCase):
    """A normal docx with an embedded OLE object must confirm both layers."""

    def test_outer_and_inner_are_both_confirmed(self):
        filename = join(DATA_BASE_DIR, 'oleobj',
                        'embedded-simple-2007.docx')
        report = adjudicate.adjudicate(filepath=filename)

        outer = report.find(container=ftguess.CONTAINER.OpenXML, layer=0,
                            confirmed=True)
        self.assertTrue(outer, report.format_text())
        self.assertEqual(outer[0].filetype, ftguess.FTYPE.WORD2007_DOCX)

        inner = report.find(container=ftguess.CONTAINER.OLE, layer=1,
                            confirmed=True)
        self.assertTrue(inner, report.format_text())
        self.assertEqual(inner[0].scope.path,
                         'word/embeddings/oleObject1.bin')
        self.assertTrue(inner[0].verification_entry)

        layers = report.containers
        self.assertEqual([candidate.layer for candidate in layers], [0, 1])
        self.assertEqual(layers[0].container, ftguess.CONTAINER.OpenXML)
        self.assertEqual(layers[1].container, ftguess.CONTAINER.OLE)


class TestTwoFormatsSameBytes(unittest.TestCase):
    """A polyglot must not let the first matching format erase the other."""

    def test_ole_and_ooxml_are_both_reported(self):
        with open(join(DATA_BASE_DIR, 'oleobj',
                       'sample_with_lnk_file.doc'), 'rb') as handle:
            ole_data = handle.read()
        data = ole_data + make_ooxml_zip()

        report = adjudicate.adjudicate(data=data, source='polyglot.doc')
        ole = report.find(container=ftguess.CONTAINER.OLE, layer=0,
                          confirmed=True)
        openxml = report.find(container=ftguess.CONTAINER.OpenXML, layer=0,
                              confirmed=True)
        self.assertTrue(ole, report.format_text())
        self.assertTrue(openxml, report.format_text())
        self.assertEqual(ole[0].scope.offset, 0)
        self.assertEqual(openxml[0].scope.offset, len(ole_data))
        self.assertEqual(openxml[0].scope.length, len(data) - len(ole_data))

    def test_coarse_zip_evidence_is_not_replaced(self):
        report = adjudicate.adjudicate(data=make_ooxml_zip(),
                                       source='package.docx')
        zip_candidates = report.find(container=ftguess.CONTAINER.ZIP, layer=0)
        specific = report.find(filetype=ftguess.FTYPE.WORD2007_DOCX, layer=0)
        self.assertTrue(zip_candidates)
        self.assertTrue(specific)
        # The generic observation is kept alongside the finer interpretation.
        self.assertIn(zip_candidates[0], report.candidates)


class TestFlatXmlNesting(unittest.TestCase):
    """The single-file XML forms may also carry a nested OLE object."""

    def test_flat_opc_part_is_reported_as_inner_layer(self):
        filename = join(DATA_BASE_DIR, 'oleobj', 'embedded-simple-2007.xml')
        report = adjudicate.adjudicate_file(filename)
        outer = report.find(container=ftguess.CONTAINER.FlatOPC, layer=0,
                            confirmed=True)
        inner = report.find(container=ftguess.CONTAINER.OLE, layer=1,
                            confirmed=True)
        self.assertTrue(outer, report.format_text())
        self.assertTrue(inner, report.format_text())
        self.assertEqual(inner[0].scope.path,
                         'word/embeddings/oleObject1.bin')

    def test_word2003_xml_bindata_is_reported_as_inner_layer(self):
        filename = join(DATA_BASE_DIR, 'oleobj',
                        'embedded-simple-2007-as2003.xml')
        report = adjudicate.adjudicate_file(filename)
        inner = report.find(container=ftguess.CONTAINER.OLE, layer=1,
                            confirmed=True)
        self.assertTrue(inner, report.format_text())
        self.assertEqual(inner[0].scope.path, 'oledata.mso')


class TestTwoAttachments(unittest.TestCase):
    """Two representations of the same evidence stay independently sourced."""

    def test_sources_are_not_merged(self):
        doc = join(DATA_BASE_DIR, 'oleobj', 'sample_with_lnk_file.doc')
        docx = join(DATA_BASE_DIR, 'oleobj', 'embedded-simple-2007.docx')
        report = adjudicate.adjudicate_many([doc, docx])
        by_source = report.by_source()
        self.assertEqual(set(by_source), {doc, docx})
        self.assertTrue(any(candidate.container == ftguess.CONTAINER.OLE
                            for candidate in by_source[doc]))
        self.assertTrue(any(candidate.filetype == ftguess.FTYPE.WORD2007_DOCX
                            for candidate in by_source[docx]))
        self.assertTrue(any(candidate.layer == 1
                            for candidate in by_source[docx]))


class TestMissingMaterial(unittest.TestCase):
    """A directory marker alone does not confirm an OpenXML structure."""

    def test_zip_without_relationships_is_unconfirmed_openxml(self):
        data = make_ooxml_zip({
            '[Content_Types].xml': OOXML_CONTENT_TYPES,
            'word/document.xml': OOXML_DOCUMENT,
        })
        report = adjudicate.adjudicate(data=data, source='partial.docx')
        self.assertTrue(report.find(container=ftguess.CONTAINER.ZIP,
                                    confirmed=True))
        openxml = report.find(container=ftguess.CONTAINER.OpenXML,
                              confirmed=False)
        self.assertTrue(openxml, report.format_text())
        self.assertIn('_rels/.rels', openxml[0].missing_materials)

    def test_missing_content_types_is_unconfirmed_openxml(self):
        data = make_ooxml_zip({
            '_rels/.rels': OOXML_RELS,
            'word/document.xml': OOXML_DOCUMENT,
        })
        report = adjudicate.adjudicate(data=data, source='partial.docx')
        openxml = report.find(container=ftguess.CONTAINER.OpenXML,
                              confirmed=False)
        self.assertTrue(openxml, report.format_text())
        self.assertIn('[Content_Types].xml', openxml[0].missing_materials)

    def test_ole_magic_without_structure_is_unconfirmed(self):
        data = make_ooxml_zip({
            '_rels/.rels': OOXML_RELS,
            '[Content_Types].xml': OOXML_CONTENT_TYPES,
            'word/document.xml': OOXML_DOCUMENT,
            'word/embeddings/fake.bin': b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1',
        })
        report = adjudicate.adjudicate(data=data, source='fake.docx')
        inner = report.find(container=ftguess.CONTAINER.OLE, layer=1,
                            confirmed=False)
        self.assertTrue(inner, report.format_text())
        self.assertIn('valid OLE directory/FAT',
                      inner[0].missing_materials)


class TestStableEvidenceScope(unittest.TestCase):
    """Scopes are bound to paths/offsets, not to display labels."""

    def test_scope_does_not_depend_on_source_name(self):
        data = make_ooxml_zip()
        first = adjudicate.adjudicate(data=data, source='ticket-a.docx')
        second = adjudicate.adjudicate(data=data, source='renamed.docx')
        first_candidates = [(c.layer, c.container, c.filetype,
                             c.scope.path, c.scope.offset, c.scope.length)
                            for c in first]
        second_candidates = [(c.layer, c.container, c.filetype,
                              c.scope.path, c.scope.offset, c.scope.length)
                             for c in second]
        self.assertEqual(first_candidates, second_candidates)


if __name__ == '__main__':
    unittest.main()
