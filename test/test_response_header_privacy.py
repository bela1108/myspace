# -*- coding: utf-8 -*-
import unittest

import bottle
from bottle import Bottle, HTTPResponse

from .tools import ResponseHeaderAudit, wsgi_call


PRIVACY_HEADERS = {
    'Cache-Control': 'no-store, private',
    'Vary': 'Cookie, Authorization',
}


class PrivacyHeaderPlugin(object):
    """Deployment middleware that protects an authenticated read-only query."""

    name = 'privacy-headers'
    api = 2

    def apply(self, callback, route):
        def wrapper(*args, **kwargs):
            for name, value in PRIVACY_HEADERS.items():
                bottle.response.set_header(name, value)
            return callback(*args, **kwargs)
        return wrapper


class HTTPResponsePlugin(object):
    """A plugin that rewrites ordinary return values into HTTPResponse objects."""

    name = 'approval-response'
    api = 2

    def apply(self, callback, route):
        def wrapper(*args, **kwargs):
            rv = callback(*args, **kwargs)
            if isinstance(rv, HTTPResponse):
                return rv
            return HTTPResponse(rv)
        return wrapper


def approval_app(rewrite_return=False, custom_error_response=False):
    app = Bottle()
    app.install(PrivacyHeaderPlugin())
    if rewrite_return:
        app.install(HTTPResponsePlugin())

    @app.get('/approval')
    def approval():
        if custom_error_response:
            bottle.abort(403, 'approval denied')
        return {'approved': True}

    if custom_error_response:
        @app.error(403)
        def approval_error(error):
            return HTTPResponse('<h1>Approval denied</h1>', error.status_code,
                                content_type='text/html; charset=UTF-8')
    return app


class TestResponseHeaderPrivacy(unittest.TestCase):

    def assertPrivacyHeaders(self, result):
        for name, value in PRIVACY_HEADERS.items():
            self.assertEqual(value, result['header'].get(name),
                             'missing privacy header %s' % name)

    def test_plugin_rewrite_preserves_privacy_headers(self):
        plain = approval_app()
        rewritten = approval_app(rewrite_return=True)

        with ResponseHeaderAudit() as audit:
            plain_result = wsgi_call(plain, '/approval')
            rewritten_result = wsgi_call(rewritten, '/approval')

        self.assertPrivacyHeaders(plain_result)
        self.assertPrivacyHeaders(rewritten_result)
        self.assertEqual(plain_result['body'], rewritten_result['body'])
        self.assertEqual([], audit.dropped_headers())
        self.assertIn('route callback or plugin', ''.join(audit.report()))

    def test_route_callback_httpresponse_preserves_privacy_headers(self):
        app = approval_app()
        app.routes[0].callback = lambda: HTTPResponse({'approved': True})
        app.reset()

        with ResponseHeaderAudit() as audit:
            result = wsgi_call(app, '/approval')

        self.assertPrivacyHeaders(result)
        self.assertEqual([], audit.dropped_headers())
        self.assertIn('route callback or plugin', ''.join(audit.report()))

    def test_custom_error_page_preserves_privacy_headers(self):
        app = approval_app(custom_error_response=True)

        with ResponseHeaderAudit() as audit:
            result = wsgi_call(app, '/approval')

        self.assertEqual(403, result['code'])
        self.assertPrivacyHeaders(result)
        self.assertEqual([], audit.dropped_headers())
        report = ''.join(audit.report())
        self.assertIn('HTTPError handler', report)
        self.assertIn('return value conversion', report)

    def test_apply_merges_headers_and_cookies(self):
        target = bottle.BaseResponse()
        target['Cache-Control'] = 'no-store'
        target['Vary'] = 'Cookie'
        target.set_cookie('session', 'old')

        source = HTTPResponse('created', 201, headers={'Vary': 'Authorization'})
        source.set_cookie('session', 'new')
        source.apply(target)

        self.assertEqual(201, target.status_code)
        self.assertEqual('no-store', target['Cache-Control'])
        self.assertEqual('Authorization', target['Vary'])
        self.assertEqual('new', target._cookies['session'].value)

    def test_after_request_override_survives_return_value_conversion(self):
        app = Bottle()

        @app.get('/approval')
        def approval():
            return HTTPResponse('approved', headers={'Cache-Control': 'public'})

        @app.hook('after_request')
        def protect_response():
            bottle.response.set_header('Cache-Control', 'no-store, private')

        result = wsgi_call(app, '/approval')
        self.assertEqual('no-store, private', result['header'].get('Cache-Control'))


if __name__ == '__main__':
    unittest.main()
