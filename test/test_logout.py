# -*- coding: utf-8 -*-
import unittest
import wsgiref.util
from http.cookies import SimpleCookie

import bottle


def call(app, path='/', method='GET'):
    env = {}
    wsgiref.util.setup_testing_defaults(env)
    env['REQUEST_METHOD'] = method
    env['PATH_INFO'] = path
    env['SERVER_PROTOCOL'] = 'HTTP/1.1'
    result = {'headers': []}

    def start_response(status, headers, exc_info=None):
        result['status'] = int(status.split()[0])
        result['headers'].extend(headers)

    result['body'] = b''.join(app(env, start_response))
    return result


def set_cookies(result):
    cookies = []
    for name, value in result['headers']:
        if name.lower() != 'set-cookie':
            continue
        parsed = SimpleCookie()
        parsed.load(value)
        morsel = next(iter(parsed.values()))
        cookies.append((morsel.key, morsel.value, morsel['path'],
                        morsel['domain'], morsel['max-age']))
    return cookies


def receipts(result):
    return [value for name, value in result['headers']
            if name.lower() == 'x-logout-receipt']


def header(result, name):
    values = [value for key, value in result['headers']
              if key.lower() == name.lower()]
    return values[-1] if values else None


class TestLogout(unittest.TestCase):
    def setUp(self):
        self.app = bottle.Bottle()

    def test_same_name_cookies_keep_path_identity(self):
        response = bottle.Response()
        response.set_cookie('sid', 'alpha', path='/alpha/')
        response.set_cookie('sid', 'beta', path='/beta/')
        response.delete_cookie('sid', path='/alpha/')
        cookies = set_cookies({'headers': response.headerlist})
        self.assertEqual([('sid', '', '/alpha/', '', '-1'),
                          ('sid', 'beta', '/beta/', '', '')], cookies)

    def test_normal_and_raised_logout_match_item_by_item(self):
        cookies = [('sid', '/alpha/'), ('sid', '/beta/')]

        @self.app.route('/normal')
        def normal():
            return bottle.Logout(cookies)

        @self.app.route('/raised')
        def raised():
            raise bottle.Logout(cookies)

        for path in ('/normal', '/raised'):
            result = call(self.app, path)
            self.assertEqual(200, result['status'])
            actions = set_cookies(result)
            server_receipts = receipts(result)
            self.assertEqual(['/alpha/', '/beta/'],
                             [item[2] for item in actions])
            self.assertEqual(['sid', 'sid'], [item[0] for item in actions])
            self.assertEqual(2, len(server_receipts))
            self.assertIn('path=/alpha/', server_receipts[0])
            self.assertIn('path=/beta/', server_receipts[1])
            self.assertEqual('2', header(result, 'X-Logout-Receipt-Count'))

    def test_mount_owner_disambiguates_same_name(self):
        alpha = bottle.Bottle()
        beta = bottle.Bottle()
        self.app.mount('/alpha/', alpha)
        self.app.mount('/beta/', beta)

        @self.app.route('/both')
        def both():
            return bottle.Logout([
                bottle.LogoutCookie('sid', owner=alpha),
                bottle.LogoutCookie('sid', owner=beta),
            ])

        result = call(self.app, '/both')
        actions = set_cookies(result)
        server_receipts = receipts(result)
        self.assertEqual(['/alpha/', '/beta/'],
                         [item[2] for item in actions])
        self.assertIn('source=/alpha/', server_receipts[0])
        self.assertIn('source=/beta/', server_receipts[1])
        self.assertEqual(['sid', 'sid'], [item[0] for item in actions])

    def test_child_logout_uses_its_mount_path(self):
        child = bottle.Bottle()

        @child.route('/logout')
        def logout():
            return bottle.Logout(['sid'])

        self.app.mount('/child/', child)
        result = call(self.app, '/child/logout')
        actions = set_cookies(result)
        self.assertEqual(1, len(actions))
        self.assertEqual('/child/', actions[0][2])
        self.assertIn('path=/child/', receipts(result)[0])
        self.assertIn('source=/child/', receipts(result)[0])

    def test_hook_order_and_late_redirect_keep_logout(self):
        events = []

        @self.app.hook('before_request')
        def before():
            events.append('before')

        @self.app.hook('after_request')
        def after():
            events.append('after')
            raise bottle.HTTPResponse('', 303, {'Location': '/next'})

        @self.app.route('/logout')
        def logout():
            events.append('route')
            return bottle.Logout([('sid', '/alpha/'), ('sid', '/beta/')])

        result = call(self.app, '/logout')
        self.assertEqual(['before', 'route', 'after'], events)
        self.assertEqual(303, result['status'])
        self.assertEqual('/next', header(result, 'Location'))
        self.assertEqual(['/alpha/', '/beta/'],
                         [item[2] for item in set_cookies(result)])
        self.assertEqual(2, len(receipts(result)))
        self.assertIn('path=/alpha/', receipts(result)[0])
        self.assertIn('path=/beta/', receipts(result)[1])

    def test_partial_batch_failure_renders_designated_page(self):
        @self.app.error(409)
        def conflict(error):
            return 'designated page'

        @self.app.route('/logout')
        def logout():
            return bottle.Logout(['sid', 'sid'], error_status=409)

        result = call(self.app, '/logout')
        self.assertEqual(409, result['status'])
        self.assertEqual(b'designated page', result['body'])
        self.assertEqual([], set_cookies(result))
        self.assertEqual([], receipts(result))

    def test_partial_batch_failure_rolls_back_successful_items(self):
        @self.app.error(409)
        def conflict(error):
            return 'designated page'

        @self.app.route('/logout')
        def logout():
            return bottle.Logout([('sid', '/alpha/'), {'name': 'bad name'}],
                                 error_status=409)

        result = call(self.app, '/logout')
        self.assertEqual(409, result['status'])
        self.assertEqual(b'designated page', result['body'])
        self.assertEqual([], set_cookies(result))
        self.assertEqual([], receipts(result))

    def test_explicit_redirect_status_survives_mount(self):
        child = bottle.Bottle()

        @child.route('/logout')
        def logout():
            return bottle.Logout(['sid'], redirect='/after')

        self.app.mount('/child/', child)
        result = call(self.app, '/child/logout')
        self.assertEqual(303, result['status'])
        self.assertTrue(header(result, 'Location').endswith('/after'))
        self.assertIn('path=/child/', receipts(result)[0])

    def test_response_logout_from_hook_keeps_route_body(self):
        @self.app.hook('after_request')
        def after():
            bottle.response.logout('sid', path='/alpha/')

        @self.app.route('/body')
        def body():
            return 'still here'

        result = call(self.app, '/body')
        self.assertEqual(b'still here', result['body'])
        self.assertEqual(['/alpha/'], [item[2] for item in set_cookies(result)])

    def test_wsgi_child_redirect_keeps_mount_owner_for_hook(self):
        child = bottle.Bottle()

        @child.route('/logout')
        def logout():
            raise bottle.HTTPResponse('', 302, {'Location': '/back'})

        @self.app.hook('after_request')
        def after():
            bottle.response.logout('sid')

        self.app.mount('/child', child)
        result = call(self.app, '/child/logout')
        self.assertEqual(302, result['status'])
        self.assertEqual('/back', header(result, 'Location'))
        self.assertEqual(['/child/'], [item[2] for item in set_cookies(result)])
        self.assertIn('source=/child/', receipts(result)[0])

    def test_wsgi_mounted_child_logout_emits_one_action_per_receipt(self):
        child = bottle.Bottle()

        @child.route('/logout')
        def logout():
            return bottle.Logout(['sid'])

        self.app.mount('/child', child)
        result = call(self.app, '/child/logout')
        actions = set_cookies(result)
        self.assertEqual(1, len(actions))
        self.assertEqual(['/child/'], [item[2] for item in actions])
        self.assertEqual(1, len(receipts(result)))
        self.assertIn('path=/child/', receipts(result)[0])

    def test_hook_may_return_an_explicit_logout(self):
        @self.app.hook('after_request')
        def after():
            return bottle.Logout(['sid'], path='/alpha/')

        @self.app.route('/body')
        def body():
            return 'still here'

        result = call(self.app, '/body')
        self.assertEqual(200, result['status'])
        self.assertEqual(b'still here', result['body'])
        self.assertEqual(['/alpha/'], [item[2] for item in set_cookies(result)])


if __name__ == '__main__':
    unittest.main()
