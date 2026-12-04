# -*- coding: utf-8 -*-
import bottle

from .tools import ServerTestBase


class TestMaintenance(ServerTestBase):
    def setUp(self):
        ServerTestBase.setUp(self)
        self.child = bottle.Bottle()

        @self.app.route('/health', maintenance=True)
        def health():
            return 'parent-health'

        @self.app.route('/read/<name>')
        def read(name):
            return 'read:%s' % name

        @self.app.route('/protected')
        def protected():
            return 'parent-protected'

        @self.app.route('/protected', method='POST')
        def protected_write():
            return 'parent-write'

        @self.child.route('/health', maintenance=True)
        def child_health():
            return 'child-health'

        @self.child.route('/read/<name>')
        def child_read(name):
            return 'child-read:%s' % name

        @self.child.route('/protected')
        def child_protected():
            return 'child-protected'

        self.app.mount('/child/', self.child)

    def snapshot(self, routes):
        return dict((route, self.urlopen(route)) for route in routes)

    def assertMaintenanceResponse(self, route):
        result = self.urlopen(route)
        self.assertEqual(503, result['code'])
        self.assertEqual('Service Unavailable', result['status'])
        self.assertIn(b'maintenance', result['body'])
        return result

    def test_scope_status_and_recovery(self):
        routes = ['/health', '/read/a', '/protected', '/child/protected']
        before = self.snapshot(routes)
        for route in routes:
            self.assertEqual(200, before[route]['code'])

        self.assertFalse(self.app.maintenance_status('/protected'))
        self.assertEqual(200, self.app.maintenance_status('/protected'))

        self.app.maintenance = True
        self.app.maintenance_scope = ['/health', '/read/']

        status = self.app.maintenance_status('/health')
        self.assertTrue(status)
        self.assertTrue(status.active)
        self.assertFalse(status.blocked)
        self.assertEqual(200, status.status_code)
        blocked = self.app.maintenance_status('/protected')
        self.assertTrue(blocked.blocked)
        self.assertEqual(503, blocked.status_code)

        # Allowed probes are byte-for-byte unchanged during maintenance.
        for route in ['/health', '/read/a']:
            after = self.urlopen(route)
            self.assertEqual(before[route]['code'], after['code'])
            self.assertEqual(before[route]['body'], after['body'])

        reasons = [self.assertMaintenanceResponse(route)['body']
                   for route in ['/protected', '/child/protected']]
        self.assertIn(b'Service temporarily unavailable (maintenance).',
                      reasons[0])
        self.assertIn(b'Service temporarily unavailable (maintenance).',
                      reasons[1])

        self.assertStatus(503, '/not-found')

        self.app.maintenance = False
        after = self.snapshot(routes)
        for route in routes:
            self.assertEqual(before[route]['code'], after[route]['code'])
            self.assertEqual(before[route]['body'], after[route]['body'])

    def test_child_maintenance_starts_before_parent(self):
        routes = ['/health', '/protected', '/child/health', '/child/protected']
        before = self.snapshot(routes)

        self.child.maintenance = True
        self.child.maintenance_scope = ['/health', '/read/']
        self.assertFalse(self.app.maintenance_status('/protected').blocked)
        self.assertTrue(self.app.maintenance_status('/child/protected').blocked)

        self.assertEqual(before['/health']['body'],
                         self.urlopen('/health')['body'])
        self.assertEqual(before['/protected']['body'],
                         self.urlopen('/protected')['body'])
        self.assertEqual(before['/child/health']['body'],
                         self.urlopen('/child/health')['body'])
        self.assertMaintenanceResponse('/child/protected')

        self.app.maintenance = True
        self.app.maintenance_scope = ['/health', '/read/', '/child/health']
        self.assertMaintenanceResponse('/protected')
        self.assertMaintenanceResponse('/child/protected')
        self.assertEqual(before['/health']['body'],
                         self.urlopen('/health')['body'])
        self.assertEqual(before['/child/health']['body'],
                         self.urlopen('/child/health')['body'])

        self.child.maintenance = False
        self.assertMaintenanceResponse('/child/protected')
        self.assertEqual(before['/child/health']['body'],
                         self.urlopen('/child/health')['body'])

        self.app.maintenance = False
        after = self.snapshot(routes)
        for route in routes:
            self.assertEqual(before[route]['code'], after[route]['code'])
            self.assertEqual(before[route]['body'], after[route]['body'])

    def test_wsgi_mount_honors_child_maintenance(self):
        wsgi_child = bottle.Bottle()

        @wsgi_child.route('/health', maintenance=True)
        def wsgi_health():
            return 'wsgi-health'

        @wsgi_child.route('/wsgi-only')
        def wsgi_only():
            return 'child-only'

        # A non-slash prefix forces Bottle's generic WSGI mount proxy.
        self.app.mount('/wsgi', wsgi_child)
        wsgi_child.maintenance = True
        self.assertFalse(self.app.maintenance_status('/wsgi/health').blocked)
        self.assertTrue(self.app.maintenance_status('/wsgi/wsgi-only').blocked)
        self.assertStatus(200, '/wsgi/health')
        self.assertMaintenanceResponse('/wsgi/wsgi-only')

    def test_custom_503_error_handler_is_used(self):
        seen = []

        @self.app.error(503)
        def maintenance_page(error):
            seen.append(error)
            return 'custom:%s' % error.body

        self.app.maintenance = True
        self.assertBody('custom:Service temporarily unavailable '
                        '(maintenance).', '/protected')
        self.assertEqual(1, len(seen))
        self.assertEqual(503, seen[0].status_code)

    def test_retry_after_header(self):
        self.app.maintenance = {'retry_after': 120}
        result = self.urlopen('/protected')
        self.assertEqual('120', result['header'].get('Retry-After'))

    def test_route_level_allow_and_deny(self):
        self.app.maintenance = True
        self.assertStatus(200, '/health')

        @self.app.route('/always-open', maintenance=True)
        def always_open():
            return 'open'

        @self.app.route('/never-open', maintenance=False)
        def never_open():
            return 'closed'

        self.assertStatus(200, '/always-open')
        self.assertStatus(503, '/never-open')

        self.app.maintenance_scope = ['/never-open']
        self.assertStatus(503, '/never-open')

    def test_method_scope(self):
        self.app.maintenance = True
        self.app.maintenance_scope = ['/protected']
        self.app.maintenance_methods = ['GET', 'HEAD']
        self.assertStatus(200, '/protected')
        self.assertStatus(503, '/protected', method='POST')
