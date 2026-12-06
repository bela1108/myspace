# -*- coding: utf-8 -*-

import json
import unittest
import wsgiref.util

import bottle
from bottle import (BaseRequest, ControlledForm, FormsDict, Manifest,
                    ManifestApproval, ManifestError, tob)
from .tools import multipart_environ


def make_request(body='', content_type='application/x-www-form-urlencoded',
                 method='POST'):
    if not isinstance(body, bytes):
        body = tob(body)
    environ = {}
    wsgiref.util.setup_testing_defaults(environ)
    environ['wsgi.input'] = bottle.BytesIO(body)
    environ['wsgi.input'].seek(0)
    environ['CONTENT_LENGTH'] = str(len(body))
    environ['REQUEST_METHOD'] = method
    if content_type:
        environ['CONTENT_TYPE'] = content_type
    return BaseRequest(environ)


def call_app(app, path, body='', content_type='application/x-www-form-urlencoded',
             method='POST'):
    environ = {}
    wsgiref.util.setup_testing_defaults(environ)
    body = tob(body)
    environ['wsgi.input'] = bottle.BytesIO(body)
    environ['CONTENT_LENGTH'] = str(len(body))
    environ['REQUEST_METHOD'] = method
    environ['CONTENT_TYPE'] = content_type
    environ['PATH_INFO'] = path
    environ['SCRIPT_NAME'] = ''
    status = []

    def start_response(code, headers, exc_info=None):
        status.append(code)
    output = b''.join(app(environ, start_response))
    return status[0], output


class PluginForm(object):
    """A minimal stand-in for the result a forms plugin may hand to a route."""

    def __init__(self, **fields):
        self.__dict__.update(fields)


class TestControlledManifest(unittest.TestCase):
    def setUp(self):
        self.forms = FormsDict()
        self.forms['transfer'] = 'T-100'
        self.forms['shipment'] = 'S-A'
        self.forms['shipment'] = 'S-B'
        self.forms['remark'] = 'public note'
        self.json_data = {
            'transfer': 'T-100',
            'shipments': ['S-A', 'S-B'],
            'remark': 'public note',
        }
        self.form = ControlledForm()

    def test_form_json_and_plugin_map_to_same_manifest(self):
        """The transport must not change the meaning of the manifest."""
        from_forms = self.form.parse(self.forms).manifest
        from_json = self.form.parse(self.json_data).manifest
        from_plugin = self.form.parse(PluginForm(
            transfer='T-100', shipments=['S-A', 'S-B'],
            remark='public note')).manifest
        self.assertEqual(from_forms, from_json)
        self.assertEqual(from_forms, from_plugin)
        self.assertEqual(('S-A', 'S-B'), from_forms.identities)

    def test_raw_strings_map_to_same_manifest(self):
        urlencoded = 'transfer=T-100&shipment=S-A&shipment=S-B&remark=public+note'
        as_json = json.dumps(self.json_data)
        self.assertEqual(self.form.parse(urlencoded).manifest,
                         self.form.parse(as_json).manifest)

    def test_multipart_repeated_fields_map_to_same_manifest(self):
        environ = multipart_environ(
            fields=[('transfer', 'T-100'), ('shipment', 'S-A'),
                    ('shipment', 'S-B'), ('remark', 'public note')],
            files=[])
        request = BaseRequest(environ)
        self.assertEqual(self.form.parse(self.json_data).manifest,
                         self.form.parse(request).manifest)

    def test_request_forms_and_json_integration(self):
        body = 'transfer=T-100&shipment=S-A&shipment=S-B&remark=public+note'
        request = make_request(body)
        self.assertEqual(('S-A', 'S-B'), request.manifest().identities)

        request = make_request(json.dumps(self.json_data), 'application/json')
        self.assertEqual(('S-A', 'S-B'), request.manifest().identities)

    def test_duplicate_control_fields_are_rejected(self):
        """A single-slot field must not be smuggled in twice."""
        forms = FormsDict()
        forms['transfer'] = 'T-1'
        forms['transfer'] = 'T-2'
        self.assertRaises(ManifestError, self.form.parse, forms)

        forms = FormsDict()
        forms['remark'] = 'one'
        forms['remark'] = 'two'
        self.assertRaises(ManifestError, self.form.parse, forms)

    def test_conflicting_aliases_are_rejected(self):
        forms = FormsDict()
        forms['shipment'] = 'S-A'
        forms['shipments'] = 'S-B'
        self.assertRaises(ManifestError, self.form.parse, forms)

    def test_manifest_equality_includes_order_and_detail(self):
        a = Manifest('T-1', [bottle.Shipment('S-A'), bottle.Shipment('S-B')])
        b = Manifest('T-1', [bottle.Shipment('S-B'), bottle.Shipment('S-A')])
        c = Manifest('T-1', [bottle.Shipment('S-A', {'box': 1}),
                             bottle.Shipment('S-B')])
        self.assertNotEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertEqual(a, Manifest('T-1', [bottle.Shipment('S-A'),
                                             bottle.Shipment('S-B')]))

    def test_explicit_order_is_normalized_and_validated(self):
        data = {
            'transfer': 'T-1',
            'shipments': [
                {'id': 'S-B', 'order': 2},
                {'id': 'S-A', 'order': 1},
            ],
        }
        manifest = self.form.parse(data).manifest
        self.assertEqual(('S-A', 'S-B'), manifest.identities)

        data['shipments'][0]['order'] = 1
        self.assertRaises(ManifestError, self.form.parse, data)

        del data['shipments'][0]['order']
        self.assertRaises(ManifestError, self.form.parse, data)

    def test_signer_and_executor_snapshots_are_recorded(self):
        approval = self.form.approve(self.forms, signer='finance')
        data = dict(self.json_data)
        data['approval'] = approval.as_dict()
        check = self.form.check(data, 'dispatch')
        self.assertEqual(('S-A', 'S-B'), check.signer_manifest.identities)
        self.assertEqual(('S-A', 'S-B'), check.executor_manifest.identities)
        self.assertEqual('finance', approval.signer)
        self.assertTrue(check.manifest_match)
        self.assertTrue(check.allowed)
        record = check.as_dict()
        self.assertEqual(['S-A', 'S-B'],
                         [item['id'] for item in record['signer_manifest']['shipments']])
        self.assertEqual(['S-A', 'S-B'],
                         [item['id'] for item in record['executor_manifest']['shipments']])

    def test_check_against_an_external_approval(self):
        approval = self.form.approve(self.forms, signer='finance')
        self.assertTrue(self.form.check_against(self.json_data, approval).allowed)
        self.assertTrue(self.form.check_against(self.json_data,
                                               approval.to_json()).allowed)
        stale = dict(self.json_data, shipments=['S-B', 'S-A'])
        check = self.form.check_against(stale, approval)
        self.assertFalse(check.allowed)
        self.assertEqual(('S-A', 'S-B'), check.signer_manifest.identities)
        self.assertEqual(('S-B', 'S-A'), check.executor_manifest.identities)

    def test_approval_can_travel_in_a_form_field(self):
        approval = self.form.approve(self.forms, signer='finance')
        forms = FormsDict()
        forms['transfer'] = 'T-100'
        forms['shipment'] = 'S-A'
        forms['shipment'] = 'S-B'
        forms['remark'] = 'changed note'
        forms['approval'] = approval.to_json()
        self.assertTrue(self.form.check_dispatch(forms).allowed)

        empty = FormsDict()
        empty['transfer'] = 'T-100'
        empty['shipment'] = 'S-A'
        empty['approval'] = '   '
        check = self.form.check_save(empty)
        self.assertIsNone(self.form.parse(empty).approval)
        self.assertFalse(check.allowed)

    def test_dispatch_requires_identity_and_order(self):
        approval = self.form.approve(self.forms, signer='finance')
        base = dict(self.json_data, approval=approval.as_dict())
        self.assertTrue(self.form.check_dispatch(base).allowed)

        reordered = dict(base, shipments=['S-B', 'S-A'])
        check = self.form.check_dispatch(reordered)
        self.assertFalse(check.allowed)
        self.assertFalse(check.manifest_match)
        self.assertEqual(('S-A', 'S-B'), check.signer_manifest.identities)
        self.assertEqual(('S-B', 'S-A'), check.executor_manifest.identities)

        different = dict(base, shipments=['S-A', 'S-C'])
        self.assertFalse(self.form.check_dispatch(different).allowed)

        other_transfer = dict(base, transfer='T-200')
        self.assertFalse(self.form.check_dispatch(other_transfer).allowed)

    def test_dispatch_without_approval_is_rejected(self):
        check = self.form.check_dispatch(self.json_data)
        self.assertFalse(check.allowed)
        self.assertIsNone(check.signer_manifest)
        self.assertEqual(('S-A', 'S-B'), check.executor_manifest.identities)

    def test_remark_only_save_keeps_legacy_routes_working(self):
        legacy = FormsDict()
        legacy['remark'] = 'public note'
        check = self.form.check_save(legacy)
        self.assertTrue(check.allowed)
        self.assertTrue(check.executor_manifest.is_empty())

        # An ordinary route that only reads the remark is unaffected.
        request = make_request('remark=public note')
        self.assertEqual('public note', request.forms.remark)

        app = bottle.Bottle()

        @app.post('/remark')
        def remark_route():
            return bottle.request.forms.remark

        self.assertEqual(('200 OK', b'public note'),
                         call_app(app, '/remark', 'remark=public+note'))

    def test_remark_change_does_not_require_a_new_approval(self):
        approval = self.form.approve(self.forms, signer='finance')
        data = dict(self.json_data, remark='changed note',
                    approval=approval.as_dict())
        self.assertTrue(self.form.check_save(data).allowed)
        self.assertTrue(self.form.check_dispatch(data).allowed)

    def test_shipment_update_without_approval_is_rejected(self):
        data = dict(self.json_data, shipments=['S-A', 'S-B', 'S-C'])
        check = self.form.check_save(data)
        self.assertFalse(check.allowed)
        self.assertIn('requires', check.reason)

        approval = self.form.approve(self.forms, signer='finance')
        stale = dict(data, approval=approval.as_dict())
        check = self.form.check_save(stale)
        self.assertFalse(check.allowed)
        self.assertEqual(('S-A', 'S-B'), check.signer_manifest.identities)
        self.assertEqual(('S-A', 'S-B', 'S-C'), check.executor_manifest.identities)

    def test_shipment_update_with_matching_approval_is_allowed(self):
        signed_payload = dict(self.json_data)
        updated = dict(signed_payload, shipments=['S-A', 'S-B', 'S-C'])
        approval = self.form.approve(updated, signer='finance')
        data = dict(updated, approval=approval.as_dict())
        self.assertTrue(self.form.check_save(data).allowed)
        self.assertTrue(self.form.check_dispatch(data).allowed)

    def test_approval_shapes_and_metadata(self):
        flat = {
            'transfer': 'T-100',
            'shipments': ['S-A', 'S-B'],
            'signer': 'finance',
            'signature': 'opaque-token',
        }
        nested = {'manifest': {'transfer': 'T-100',
                               'shipments': ['S-A', 'S-B']},
                  'signer': 'finance',
                  'signature': 'opaque-token'}
        a = ManifestApproval.from_value(flat)
        b = ManifestApproval.from_value(json.dumps(flat))
        c = ManifestApproval.from_value(nested)
        self.assertEqual(a.manifest, b.manifest)
        self.assertEqual(a.manifest, c.manifest)
        self.assertEqual('finance', a.signer)
        self.assertEqual('opaque-token', a.signature)

    def test_signature_verifier_can_reject_an_approval(self):
        approval = self.form.approve(self.forms, signer='finance',
                                     signature='bad-token')
        data = dict(self.json_data, approval=approval.as_dict())
        form = ControlledForm(signature_verifier=lambda ap: ap.signature == 'good')
        dispatch = form.check_dispatch(data)
        save = form.check_save(data)
        self.assertFalse(dispatch.allowed)
        self.assertFalse(save.allowed)
        self.assertFalse(dispatch.signature_ok)

        approval = self.form.approve(self.forms, signer='finance',
                                     signature='good')
        data = dict(self.json_data, approval=approval.as_dict())
        self.assertTrue(form.check_dispatch(data).allowed)

    def test_bool_and_module_helpers(self):
        approval = self.form.approve(self.forms, signer='finance')
        data = dict(self.json_data, approval=approval.as_dict())
        self.assertTrue(bool(self.form.check_dispatch(data)))
        self.assertEqual(('S-A', 'S-B'),
                         bottle.form_manifest(self.forms).identities)
        self.assertTrue(bottle.verify_manifest(data, 'dispatch').allowed)


if __name__ == '__main__':
    unittest.main()
