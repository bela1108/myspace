import bottle

from .tools import ServerTestBase


class TestSecurityLevels(ServerTestBase):
    def setUp(self):
        super().setUp()
        self.finance = self.make_finance_app()
        self.archived_finance = self.make_finance_app()
        self.archive = bottle.Bottle()
        self.archive.mount('/finance/', self.archived_finance)
        self.app.mount('/employee/finance/', self.finance)
        self.app.mount('/archive/', self.archive)
        self.app.mount('/wsgi/finance/', self.plain_wsgi)

    def make_finance_app(self):
        app = bottle.Bottle()

        @app.route('/record')
        def record():
            bottle.response.set_header('X-Metadata', 'restricted')
            bottle.response.set_cookie('session', 'restricted')
            bottle.response.security_level = 2
            return 'restricted record'

        @app.route('/missing')
        def missing():
            bottle.response.security_level = 2
            bottle.abort(404, 'restricted not found')

        @app.route('/redirect')
        def redirect():
            bottle.response.security_level = 2
            raise bottle.HTTPResponse(
                '', status=307, Location='/record')

        @app.route('/stream')
        def stream():
            yield 'public chunk'
            bottle.response.security_level = 2
            yield 'restricted chunk'

        def plugin(callback):
            def wrapper(*args, **kwargs):
                body = callback(*args, **kwargs)
                return bottle.HTTPResponse(
                    body, headers={
                        'X-Metadata': 'restricted',
                        'X-Plugin-Metadata': 'restricted',
                    })
            return wrapper

        app.install(plugin)
        return app

    @property
    def plain_wsgi(self):
        def app(environ, start_response):
            environ[bottle.RESPONSE_SECURITY_LEVEL] = 2
            start_response('200 OK', [
                ('Content-Type', 'text/plain; charset=UTF-8'),
                ('X-Metadata', 'restricted'),
                ('Set-Cookie', 'session=restricted'),
            ])
            return [b'plain wsgi restricted record']
        return app

    def open(self, path, clearance):
        env = {bottle.REQUEST_SECURITY_CLEARANCE: clearance}
        return self.urlopen(path, env=env)

    def test_restricted_response_is_hidden_from_low_clearance(self):
        for path in ('/employee/finance/record', '/archive/finance/record',
                     '/wsgi/finance/record'):
            result = self.open(path, 1)
            self.assertEqual(404, result['code'])
            self.assertNotIn(b'restricted', result['body'])
            self.assertNotIn('X-Metadata', result['header'])
            self.assertNotIn('X-Plugin-Metadata', result['header'])
            self.assertNotIn('Set-Cookie', result['header'])

        wsgi_result = self.open('/wsgi/finance/record', 2)
        self.assertEqual(200, wsgi_result['code'])
        self.assertEqual('session=restricted',
                         wsgi_result['header']['Set-Cookie'])

    def test_restricted_404_is_neutral_for_low_clearance(self):
        result = self.open('/employee/finance/missing', 1)
        self.assertEqual(404, result['code'])
        self.assertNotIn(b'restricted', result['body'])

    def test_high_clearance_receives_complete_restricted_response(self):
        for path in ('/employee/finance/record', '/archive/finance/record',
                     '/wsgi/finance/record'):
            result = self.open(path, 2)
            self.assertEqual(200, result['code'])
            self.assertIn(b'restricted record', result['body'])
            if not path.startswith('/wsgi'):
                self.assertEqual('restricted', result['header']['X-Metadata'])
                self.assertEqual('restricted',
                                 result['header']['X-Plugin-Metadata'])

    def test_request_without_clearance_is_not_constrained(self):
        result = self.urlopen('/employee/finance/record')
        self.assertEqual(200, result['code'])
        self.assertIn(b'restricted record', result['body'])

    def test_invalid_clearance_is_rejected_before_routing(self):
        result = self.urlopen('/employee/finance/record',
                              env={bottle.REQUEST_SECURITY_CLEARANCE: 'secret'})
        self.assertEqual(400, result['code'])

    def test_invalid_mounted_response_level_is_rejected(self):
        def invalid_level(environ, start_response):
            environ[bottle.RESPONSE_SECURITY_LEVEL] = 'secret'
            start_response('200 OK', [('X-Metadata', 'restricted')])
            return [b'restricted record']

        self.app.mount('/invalid-level/', invalid_level)
        result = self.open('/invalid-level/record', 2)
        self.assertEqual(400, result['code'])
        self.assertNotIn('X-Metadata', result['header'])
        self.assertNotIn(b'restricted record', result['body'])

    def test_head_denial_does_not_return_restricted_body_or_metadata(self):
        result = self.urlopen('/employee/finance/record', method='HEAD',
                              env={bottle.REQUEST_SECURITY_CLEARANCE: 1})
        self.assertEqual(404, result['code'])
        self.assertEqual(b'', result['body'])
        self.assertNotIn('X-Metadata', result['header'])

    def test_response_security_level_cannot_be_lowered(self):
        response = bottle.Response()
        response.security_level = 2
        with self.assertRaises(bottle._SecurityLevelError):
            response.security_level = 1

    def test_http_response_cannot_lower_existing_security_level(self):
        @self.app.route('/raise-after-upgrade')
        def raise_after_upgrade():
            bottle.response.security_level = 2
            raise bottle.HTTPResponse('plain response')

        denied = self.open('/raise-after-upgrade', 1)
        self.assertEqual(404, denied['code'])
        self.assertNotIn(b'plain response', denied['body'])

    def test_http_response_short_circuit_keeps_security_level(self):
        denied = self.open('/employee/finance/redirect', 1)
        self.assertEqual(404, denied['code'])
        self.assertNotIn('Location', denied['header'])

        allowed = self.open('/employee/finance/redirect', 2)
        self.assertEqual(307, allowed['code'])
        self.assertEqual('/record', allowed['header']['Location'])

    def test_streaming_response_is_cut_at_first_restricted_chunk(self):
        denied = self.open('/employee/finance/stream', 1)
        self.assertEqual(200, denied['code'])
        self.assertEqual(b'public chunk', denied['body'])
        self.assertNotIn(b'restricted chunk', denied['body'])

        allowed = self.open('/employee/finance/stream', 2)
        self.assertEqual(b'public chunkrestricted chunk', allowed['body'])

    def test_nested_mount_restores_path_for_pure_wsgi_app(self):
        seen = {}

        def inspect_path(environ, start_response):
            seen['script'] = environ['SCRIPT_NAME']
            seen['path'] = environ['PATH_INFO']
            start_response('200 OK', [('Content-Type', 'text/plain')])
            return [b'ok']

        def outer_wsgi(environ, start_response):
            inner = bottle.Bottle()
            inner.mount('/inspect/', inspect_path)
            return inner(environ, start_response)

        self.app.mount('/inspect-root/', outer_wsgi)
        result = self.open('/inspect-root/inspect/account/1', 2)
        self.assertEqual(b'ok', result['body'])
        self.assertEqual('/inspect-root/inspect', seen['script'])
        self.assertEqual('/account/1', seen['path'])

    def test_nested_bottle_app_keeps_highest_security_level(self):
        def outer_wsgi(environ, start_response):
            inner = self.make_finance_app()
            return inner(environ, start_response)

        self.app.mount('/nested-finance/', outer_wsgi)
        denied = self.open('/nested-finance/record', 1)
        self.assertEqual(404, denied['code'])
        self.assertNotIn(b'restricted record', denied['body'])

        allowed = self.open('/nested-finance/record', 2)
        self.assertEqual(200, allowed['code'])
        self.assertIn(b'restricted record', allowed['body'])
