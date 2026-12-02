# -*- coding: utf-8 -*-
import bottle

from .tools import ServerTestBase


class TestRequestAudit(ServerTestBase):
    def setUp(self):
        ServerTestBase.setUp(self)
        self.audits = []

        @self.app.hook('after_request')
        def collect_audit():
            self.audits.append(bottle.request.audit.snapshot())

    def test_audit_context_is_shared_and_read_only(self):
        seen = []

        @self.app.hook('before_request')
        def before_request():
            audit = bottle.request.audit
            self.assertEqual(0, audit.depth)
            audit.claim_identity(user='outer')
            with self.assertRaises(TypeError):
                audit.identity['user'] = 'changed'
            with self.assertRaises((AttributeError, TypeError)):
                audit.depth = 3
            seen.append(audit)

        @self.app.route('/')
        def route():
            audit = bottle.request.audit
            self.assertIs(audit, seen[0])
            self.assertEqual('outer', audit.identity['user'])
            audit.claim_identity(user='inner', site='inner')
            self.assertEqual('outer', audit.identity['user'])
            self.assertEqual('inner', audit.identity['site'])
            return 'ok'

        self.assertBody('ok', '/', env={'REMOTE_ADDR': '127.0.0.1'})
        self.assertEqual(1, len(self.audits))
        self.assertEqual({'user': 'outer', 'site': 'inner'}, self.audits[0]['identity'])
        self.assertEqual('127.0.0.1', self.audits[0]['remote_addr'])
        self.assertEqual(('127.0.0.1',), self.audits[0]['remote_route'])
        self.assertEqual('/', self.audits[0]['origin']['path'])
        self.assertEqual(1, len(self.audits[0]['mounts']))
        self.assertEqual(1, len(self.audits[0]['routes']))
        with self.assertRaises(TypeError):
            bottle.request.audit.mounts[0] = 'changed'
        with self.assertRaises(TypeError):
            bottle.request.audit.routes[0] = 'changed'

    def test_hooks_can_access_audit_before_and_after_routing(self):
        states = []

        @self.app.hook('before_request')
        def before_request():
            states.append(('before', len(bottle.request.audit.routes)))

        @self.app.hook('after_request')
        def after_request():
            states.append(('after', len(bottle.request.audit.routes)))

        @self.app.route('/hooked')
        def hooked():
            states.append(('route', len(bottle.request.audit.routes)))
            return 'hooked'

        self.assertBody('hooked', '/hooked')
        self.assertEqual([('before', 0), ('route', 1), ('after', 1)], states)

    def test_nested_wsgi_keeps_single_audit_context(self):
        child_audits = []
        child = bottle.Bottle()

        @child.hook('before_request')
        def child_before_request():
            bottle.request.audit.claim_identity(user='outer', site='outer')

        @child.hook('after_request')
        def child_after_request():
            child_audits.append(bottle.request.audit.snapshot())

        @child.route('/')
        def child_route():
            bottle.request.audit.claim_identity(user='child', site='child')
            return 'child'

        self.app.mount('/child/', child)
        self.assertBody('child', '/child/')

        self.assertEqual(1, len(child_audits))
        self.assertEqual(1, len(self.audits))
        self.assertEqual(self.audits[0]['identity'], child_audits[0]['identity'])
        self.assertEqual(self.audits[0]['mounts'], child_audits[0]['mounts'])
        self.assertEqual(
            [route['entry_path'] for route in self.audits[0]['routes']],
            [route['entry_path'] for route in child_audits[0]['routes']],
        )
        self.assertEqual('outer', self.audits[0]['identity']['user'])
        self.assertEqual('outer', self.audits[0]['identity']['site'])
        self.assertEqual(['/', '/child/'], [item['prefix'] for item in self.audits[0]['mounts']])
        self.assertEqual(
            ['/', '/child/'],
            [item['entry_prefix'] for item in self.audits[0]['routes']],
        )

    def test_plain_wsgi_mount_shares_audit_context(self):
        seen = []

        def wsgi_app(environ, start_response):
            seen.append(environ['bottle.audit'])
            start_response('200 OK', [('Content-Type', 'text/plain')])
            return [b'wsgi']

        self.app.mount('/plain', wsgi_app)
        self.assertBody('wsgi', '/plain/resource')
        self.assertIs(seen[0], bottle.request.audit)
        self.assertEqual('/plain', self.audits[0]['mounts'][-1]['prefix'])

    def test_same_bottle_app_mounted_at_two_sites(self):
        child = bottle.Bottle()

        @child.route('/stream')
        def stream():
            yield 'one'
            yield 'two'

        self.app.mount('/one/', child)
        self.app.mount('/two/', child)

        self.assertBody('onetwo', '/one/stream')
        self.assertBody('onetwo', '/two/stream')
        self.assertEqual('/one/', self.audits[0]['mounts'][1]['prefix'])
        self.assertEqual('/one/stream', self.audits[0]['routes'][-1]['entry_path'])
        self.assertEqual('/two/', self.audits[1]['mounts'][1]['prefix'])
        self.assertEqual('/two/stream', self.audits[1]['routes'][-1]['entry_path'])

    def test_404_keeps_known_mount_information(self):
        child = bottle.Bottle()
        another = bottle.Bottle()

        @child.error(404)
        def child_404(error):
            self.assertEqual(
                ['/', '/child/'],
                [item['prefix'] for item in bottle.request.audit.mounts],
            )
            return 'child 404'

        self.app.mount('/first/', another)
        self.app.mount('/child/', child)
        self.assertBody('child 404', '/child/missing')
        self.assertEqual(['/', '/child/'], [item['prefix'] for item in self.audits[0]['mounts']])
        self.assertEqual(2, len(self.audits[0]['routes']))
        self.assertIsNone(self.audits[0]['routes'][-1]['rule'])
        self.assertEqual('/child/missing', self.audits[0]['routes'][-1]['entry_path'])

    def test_application_404_keeps_known_route_information(self):
        @self.app.route('/known')
        def known():
            return 'known'

        @self.app.error(404)
        def app_404(error):
            audit = bottle.request.audit
            self.assertEqual('/', audit.mounts[-1]['prefix'])
            self.assertIsNone(audit.routes[-1]['rule'])
            self.assertEqual('/missing', audit.routes[-1]['entry_path'])
            return 'app 404'

        self.assertBody('app 404', '/missing')
        self.assertEqual(404, self.audits[0]['routes'][-1]['status'])

    def test_stream_completion_updates_audit_context(self):
        closed = []

        @self.app.route('/stream')
        def stream():
            yield 'first'
            closed.append(bottle.request.audit.snapshot())
            yield 'second'

        result = self.urlopen('/stream')
        self.assertEqual(b'firstsecond', result['body'])
        self.assertEqual(1, len(closed))
        self.assertEqual(1, len(self.audits[0]['routes']))
        self.assertEqual('dispatched', self.audits[0]['routes'][-1]['state'])
        self.assertEqual(0, self.audits[0]['routes'][-1]['chunks'])
        self.assertEqual('completed', bottle.request.audit.routes[-1]['state'])
        self.assertEqual(2, bottle.request.audit.routes[-1]['chunks'])

    def test_stream_error_keeps_partial_information(self):
        @self.app.route('/broken')
        def broken():
            yield 'first'
            raise RuntimeError('stream failed')

        with self.assertRaises(RuntimeError):
            self.urlopen('/broken')
        audit = bottle.request.audit
        self.assertEqual('error', audit.routes[-1]['state'])
        self.assertEqual(1, audit.routes[-1]['chunks'])
        self.assertEqual('/broken', audit.routes[-1]['entry_path'])
