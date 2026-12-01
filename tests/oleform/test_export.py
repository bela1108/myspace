""" Test oleform role-based offline excerpt export """

import io
import struct
import unittest

from oletools.oleform import (
    ROLE_PUBLIC,
    ROLE_RESTRICTED,
    export_form_excerpt,
    export_offline_excerpt,
    extract_OleFormVariables,
    filter_diagnostics,
    make_diagnostic,
)


def _site_stream(name, control_id, tabindex, clsid_cache_index):
    """OleSiteConcreteControl storing name, id, tabindex and clsid only."""
    data = struct.pack('<H', 0)                    # version
    data += struct.pack('<H', 16 + len(name))      # cbSite
    data += struct.pack('<L', 0x00C5)              # fName|fID|fTabIndex|fClsidCacheIndex
    data += struct.pack('<L', len(name))           # name length
    data += struct.pack('<L', control_id)          # id
    data += struct.pack('<H', tabindex)            # tabindex
    data += struct.pack('<H', clsid_cache_index)   # ClsidCacheIndex
    data += name                                     # SiteExtraDataBlock: name
    return data


def _form_stream(sites):
    """FormControl stream ('f') referencing the given site streams."""
    depths = b''.join(b'\x00\x81\x01' for _ in sites)
    depths += b'\x00' * (-len(depths) % 4)         # padded to 4 bytes
    data = b'\x00\x04'                             # versions
    data += struct.pack('<H', 4)                   # cbForm: propmask only
    data += struct.pack('<L', 0)                   # FormPropMask: nothing saved
    data += struct.pack('<H', 0)                   # CountOfSiteClassInfo
    count_of_bytes = len(depths) + sum(len(site) for site in sites)
    data += struct.pack('<LL', len(sites), count_of_bytes)
    data += depths
    data += b''.join(sites)
    return data


def _label_stream(caption, textprops_version=2):
    """LabelControl stream ('o' fragment) storing only a caption."""
    data = b'\x00\x02'                             # versions
    data += struct.pack('<H', 16 + len(caption))   # cbLabel
    data += struct.pack('<L', 0x08)                # LabelPropMask: fCaption
    data += struct.pack('<L', len(caption))        # caption size
    data += caption                                 # LabelExtraDataBlock: caption
    data += b'\x00' * 8                            # ExtraDataBlock discard
    data += struct.pack('<BB', 0, textprops_version)  # TextProps versions
    data += struct.pack('<H', 0)                   # cbTextProps
    return data


class FakeOleFile(object):
    """Minimal OLE file replacement serving streams from a dict."""

    def __init__(self, streams):
        self.streams = streams

    def openstream(self, path):
        if isinstance(path, (list, tuple)):
            path = '/'.join(path)
        return io.BytesIO(self.streams[path])


def build_duplicate_label_form():
    """
    Sample of a normal user form holding two Label controls (ids 1 and 2)
    that share the same caption (duplicate labels).
    """
    sites = [
        _site_stream(b'Label1', 1, 0, 21),
        _site_stream(b'Label2', 2, 1, 21),
    ]
    return {
        'UserForm1/f': _form_stream(sites),
        'UserForm1/o': _label_stream(b'Status') + _label_stream(b'Status'),
    }


class TestRoleBasedExport(unittest.TestCase):

    def test_sample_has_duplicate_labels(self):
        ole = FakeOleFile(build_duplicate_label_form())
        variables = extract_OleFormVariables(ole, ['UserForm1'])
        self.assertEqual(len(variables), 2)
        self.assertEqual(variables[0]['caption'], b'Status')
        self.assertEqual(variables[1]['caption'], b'Status')

    def test_public_excerpt_confirms_controls_without_values(self):
        ole = FakeOleFile(build_duplicate_label_form())
        excerpt = export_offline_excerpt(ole, ['UserForm1'], role=ROLE_PUBLIC)
        self.assertEqual(excerpt['role'], ROLE_PUBLIC)
        controls = excerpt['controls']
        # both controls are visible with their identity:
        self.assertEqual(len(controls), 2)
        self.assertEqual(controls[0]['name'], b'Label1')
        self.assertEqual(controls[0]['id'], 1)
        self.assertEqual(controls[0]['ClsidCacheIndex'], 21)
        self.assertEqual(controls[1]['name'], b'Label2')
        self.assertEqual(controls[1]['id'], 2)
        # the saved caption is announced but its value is not exposed:
        self.assertNotIn('caption', controls[0])
        self.assertNotIn('caption', controls[1])
        self.assertEqual(controls[0]['withheld'], ['caption'])
        self.assertEqual(controls[1]['withheld'], ['caption'])
        self.assertNotIn(b'Status', repr(excerpt).encode('ascii'))
        self.assertEqual(excerpt['diagnostics'], [])

    def test_restricted_excerpt_contains_saved_values(self):
        ole = FakeOleFile(build_duplicate_label_form())
        excerpt = export_offline_excerpt(ole, ['UserForm1'],
                                       role=ROLE_RESTRICTED)
        controls = excerpt['controls']
        self.assertEqual(len(controls), 2)
        self.assertEqual(controls[0]['caption'], b'Status')
        self.assertEqual(controls[1]['caption'], b'Status')
        self.assertNotIn('withheld', controls[0])
        self.assertNotIn('withheld', controls[1])

    def test_export_form_excerpt_skips_unsaved_properties(self):
        variables = [{'name': b'Label1', 'id': 1, 'tabindex': 0,
                      'ClsidCacheIndex': 21, 'value': None, 'caption': None,
                      'tag': None, 'control_tip_text': None}]
        excerpt = export_form_excerpt(variables, role=ROLE_RESTRICTED)
        self.assertEqual(excerpt,
                         [{'name': b'Label1', 'id': 1, 'tabindex': 0,
                           'ClsidCacheIndex': 21}])

    def test_diagnostics_follow_same_boundary(self):
        streams = build_duplicate_label_form()
        # corrupt the TextProps version of the second label:
        streams['UserForm1/o'] = (_label_stream(b'Status') +
                                  _label_stream(b'Status', textprops_version=3))
        ole = FakeOleFile(streams)
        public = export_offline_excerpt(ole, ['UserForm1'], role=ROLE_PUBLIC)
        self.assertEqual(len(public['diagnostics']), 1)
        diag = public['diagnostics'][0]
        self.assertEqual(diag['reason'], 'Invalid TextProps (versions)')
        self.assertNotIn('detail', diag)
        self.assertTrue(diag['detail_withheld'])
        restricted = export_offline_excerpt(FakeOleFile(streams), ['UserForm1'],
                                            role=ROLE_RESTRICTED)
        self.assertEqual(len(restricted['diagnostics']), 1)
        self.assertIn('got', restricted['diagnostics'][0]['detail'])

    def test_unsupported_type_diagnostic_filtered(self):
        sites = [
            _site_stream(b'Label1', 1, 0, 21),
            _site_stream(b'Label2', 2, 1, 99),  # unsupported ClsidCacheIndex
        ]
        streams = {
            'UserForm1/f': _form_stream(sites),
            'UserForm1/o': _label_stream(b'Status'),
        }
        excerpt = export_offline_excerpt(FakeOleFile(streams), ['UserForm1'],
                                         role=ROLE_PUBLIC)
        # controls extracted before the problem are still listed:
        self.assertEqual(len(excerpt['controls']), 2)
        self.assertEqual(len(excerpt['diagnostics']), 1)
        diag = excerpt['diagnostics'][0]
        self.assertEqual(diag['reason'], 'Unsupported stored type in user form')
        self.assertNotIn('detail', diag)
        self.assertTrue(diag['detail_withheld'])

    def test_filter_diagnostics_roles(self):
        diagnostics = [make_diagnostic('UserForm1/o', 42, 'some reason',
                                       detail='sensitive bytes')]
        public = filter_diagnostics(diagnostics, role=ROLE_PUBLIC)
        self.assertEqual(public, [{'path': 'UserForm1/o', 'offset': 42,
                                   'reason': 'some reason',
                                   'detail_withheld': True}])
        restricted = filter_diagnostics(diagnostics, role=ROLE_RESTRICTED)
        self.assertEqual(restricted[0]['detail'], 'sensitive bytes')

    def test_unknown_role_rejected(self):
        self.assertRaises(ValueError, export_form_excerpt, [], role='guest')
        self.assertRaises(ValueError, filter_diagnostics, [], role='guest')
        ole = FakeOleFile(build_duplicate_label_form())
        self.assertRaises(ValueError, export_offline_excerpt, ole,
                          ['UserForm1'], role='guest')


# just in case somebody calls this file as a script
if __name__ == '__main__':
    unittest.main()
