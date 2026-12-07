# -*- coding: utf-8 -*-
import base64

import bottle
from .tools import ServerTestBase


class CachePluginTest(ServerTestBase):
    def setUp(self):
        super().setUp()
        self.app.install(bottle.CachePlugin())

        def shared_handler():
            return 'shared body'

        self.app.route('/public', cache='public')(shared_handler)
        self.app.route('/private', cache='private')(
            bottle.auth_basic(
                lambda user, password: user == 'user' and password == 'pass'
            )(shared_handler)
        )

    def auth_header(self):
        token = base64.b64encode(b'user:pass').decode('ascii')
        return {'HTTP_AUTHORIZATION': 'Basic ' + token}

    def test_route_without_cache_config_is_unchanged(self):
        self.app.route('/ordinary')(lambda: 'ordinary body')

        result = self.urlopen('/ordinary')

        self.assertEqual(200, result['code'])
        self.assertNotIn('Cache-Control', result['header'])
        self.assertNotIn('Etag', result['header'])

    def test_post_requests_are_not_validated(self):
        self.app.route('/submit', method='POST', cache='private')(
            lambda: 'created'
        )

        result = self.urlopen('/submit', method='POST')

        self.assertEqual(200, result['code'])
        self.assertEqual('no-store', result['header']['Cache-Control'])
        self.assertNotIn('Etag', result['header'])

    def test_same_path_uses_matched_method_route_policy(self):
        def handler():
            return 'same path'

        self.app.route('/same', method='GET', cache='public')(handler)
        self.app.route('/same', method='HEAD', cache='private')(handler)

        get_result = self.urlopen('/same', method='GET')
        head_result = self.urlopen('/same', method='HEAD')

        self.assertEqual('public, max-age=0',
                         get_result['header']['Cache-Control'])
        self.assertEqual('private, max-age=0',
                         head_result['header']['Cache-Control'])

    def test_custom_etag_is_validated(self):
        def handler():
            bottle.response.set_header('ETag', '"custom"')
            return 'custom body'

        self.app.route('/custom-public', cache='public')(handler)

        public = self.urlopen('/custom-public')
        validation = self.urlopen(
            '/custom-public',
            env={'HTTP_IF_NONE_MATCH': public['header']['Etag']}
        )

        self.assertEqual('"custom"', public['header']['Etag'])
        self.assertEqual(304, validation['code'])
        self.assertEqual(b'', validation['body'])

    def test_returned_304_without_etag_is_not_treated_as_validation(self):
        self.app.route('/early-304', cache='public')(
            lambda: bottle.HTTPResponse(status=304)
        )

        result = self.urlopen('/early-304')

        self.assertEqual(200, result['code'])
        self.assertEqual('no-store', result['header']['Cache-Control'])
        self.assertNotIn('Etag', result['header'])

    def test_public_route_uses_public_cache_validation(self):
        result = self.urlopen('/public')

        self.assertEqual(200, result['code'])
        self.assertEqual(b'shared body', result['body'])
        self.assertEqual('public, max-age=0', result['header']['Cache-Control'])
        self.assertIn('Etag', result['header'])

        etag = result['header']['Etag']
        validated = self.urlopen('/public', env={'HTTP_IF_NONE_MATCH': etag})

        self.assertEqual(304, validated['code'])
        self.assertEqual(b'', validated['body'])
        self.assertEqual(etag, validated['header']['Etag'])

    def test_public_head_validates_route_cache(self):
        etag = self.urlopen('/public')['header']['Etag']
        result = self.urlopen('/public', method='HEAD',
                              env={'HTTP_IF_NONE_MATCH': etag})

        self.assertEqual(304, result['code'])
        self.assertEqual(b'', result['body'])
        self.assertEqual(etag, result['header']['Etag'])

    def test_private_route_does_not_accept_public_etag(self):
        public_etag = self.urlopen('/public')['header']['Etag']
        result = self.urlopen('/private', env={'HTTP_IF_NONE_MATCH': public_etag})

        self.assertEqual(401, result['code'])
        self.assertNotIn(b'shared body', result['body'])
        self.assertEqual('no-store', result['header']['Cache-Control'])
        self.assertNotIn('Etag', result['header'])

    def test_authorized_private_route_uses_private_cache_validation(self):
        result = self.urlopen('/private', env=self.auth_header())

        self.assertEqual(200, result['code'])
        self.assertEqual(b'shared body', result['body'])
        self.assertEqual('private, max-age=0', result['header']['Cache-Control'])
        self.assertIn('Etag', result['header'])

        etag = result['header']['Etag']
        validated = self.urlopen(
            '/private', env=dict(self.auth_header(), HTTP_IF_NONE_MATCH=etag)
        )

        self.assertEqual(304, validated['code'])
        self.assertEqual(b'', validated['body'])
        self.assertEqual(etag, validated['header']['Etag'])

    def test_authorization_change_removes_metadata_generated_earlier(self):
        def authorization(func):
            def wrapper():
                try:
                    result = func()
                except bottle.HTTPResponse as response_object:
                    response_object.status = 403
                    response_object.body = 'forbidden'
                    raise response_object
                if isinstance(result, bottle.HTTPResponse):
                    result.status = 403
                    result.body = 'forbidden'
                    raise result
                return result
            return wrapper

        def metadata(func):
            def wrapper():
                result = func()
                bottle.response.set_header('ETag', '"early"')
                bottle.response.set_header('Cache-Control', 'public, max-age=60')
                return result
            return wrapper

        self.app.route('/changed', apply=[metadata, authorization], cache='private')(
            lambda: bottle.HTTPError(401, 'not authorized')
        )

        result = self.urlopen('/changed')

        self.assertEqual(403, result['code'])
        self.assertNotIn(b'not authorized', result['body'])
        self.assertEqual('no-store', result['header']['Cache-Control'])
        self.assertNotIn('Etag', result['header'])

    def test_cache_runs_after_plugin_rewrites_response_body(self):
        def rewrite(func):
            def wrapper():
                return func() + ' rewritten'
            return wrapper

        self.app.route('/rewritten', apply=[rewrite], cache='public')(
            lambda: 'original'
        )

        result = self.urlopen('/rewritten')
        etag = result['header']['Etag']
        validated = self.urlopen(
            '/rewritten', env={'HTTP_IF_NONE_MATCH': etag}
        )

        self.assertEqual(b'original rewritten', result['body'])
        self.assertEqual(304, validated['code'])
        self.assertEqual(b'', validated['body'])
