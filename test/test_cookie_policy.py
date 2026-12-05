# -*- coding: utf-8 -*-
import re

import bottle
from bottle import BaseResponse, HTTPResponse

from .tools import ServerTestBase


class TestCookiePolicy(ServerTestBase):
    def cookies(self, path):
        result = self.urlopen(path)
        header = result['header'].get('Set-Cookie', '')
        if not header:
            return []
        return [cookie.strip() for cookie in re.split(r', (?=[^,;=]+=)', header)]

    def test_route_plugin_and_hook_only_write_allowed_cookies(self):
        def plugin(callback):
            def wrapper(*args, **kwargs):
                bottle.response.set_cookie('audit', 'plugin')
                bottle.response.set_cookie('plugin_cookie', 'plugin')
                return callback(*args, **kwargs)
            return wrapper

        self.app.install(plugin)

        @self.app.hook('after_request')
        def after_request():
            bottle.response.set_cookie('audit', 'hook')
            bottle.response.set_cookie('hook_cookie', 'hook')

        @self.app.route('/', response_cookies=[
            'public', 'route_cookie', 'plugin_cookie', 'hook_cookie'])
        def index():
            bottle.response.set_cookie('audit', 'route')
            bottle.response.set_cookie('route_cookie', 'route')
            return 'ok'

        self.assertEqual(b'ok', self.urlopen('/')['body'])
        self.assertEqual(
            ['plugin_cookie=plugin', 'route_cookie=route', 'hook_cookie=hook'],
            self.cookies('/'))

    def test_error_handler_keeps_route_cookie_policy(self):
        @self.app.error(500)
        def error_handler(error):
            bottle.response.set_cookie('audit', 'error')
            bottle.response.set_cookie('public', 'error')
            return 'maintenance'

        @self.app.route('/maintenance', response_cookies=['public'])
        def maintenance():
            raise RuntimeError('maintenance')

        self.assertEqual(b'maintenance', self.urlopen('/maintenance')['body'])
        self.assertEqual(['public=error'], self.cookies('/maintenance'))

    def test_unauthorized_cookie_write_is_ignored(self):
        @self.app.route('/', response_cookies=['public'])
        def index():
            self.assertFalse(bottle.response.set_cookie('audit', 'blocked'))
            self.assertIsNone(bottle.response.set_cookie('public', 'allowed'))
            return 'ok'

        self.assertEqual(b'ok', self.urlopen('/')['body'])
        self.assertEqual(['public=allowed'], self.cookies('/'))

    def test_wildcard_policy_allows_all_cookie_writes(self):
        @self.app.route('/', response_cookies='*')
        def index():
            bottle.response.set_cookie('audit', 'allowed')
            bottle.response.set_cookie('public', 'allowed', path='/help')
            return 'ok'

        self.assertEqual(b'ok', self.urlopen('/')['body'])
        self.assertEqual(
            ['audit=allowed', 'public=allowed; Path=/help'],
            self.cookies('/'))

    def test_manual_policy_context_expands_after_scope(self):
        @self.app.route('/')
        def index():
            with self.app.response_cookie_policy([
                    {'name': 'public', 'path': '/help'}]):
                bottle.response.set_cookie('audit', 'blocked', path='/audit')
                bottle.response.set_cookie('public', 'ok', path='/help')
            bottle.response.set_cookie('after', 'allowed')
            return 'ok'

        self.assertEqual(b'ok', self.urlopen('/')['body'])
        self.assertEqual(
            ['public=ok; Path=/help', 'after=allowed'],
            self.cookies('/'))

    def test_help_error_handler_only_writes_allowed_public_cookie(self):
        @self.app.error(404)
        def help_page(error):
            bottle.response.set_cookie('audit', 'help')
            bottle.response.set_cookie('public', 'help')
            return 'help'

        @self.app.route('/missing', response_cookies=['public'])
        def missing():
            bottle.abort(404)

        self.assertEqual(b'help', self.urlopen('/missing')['body'])
        self.assertEqual(['public=help'], self.cookies('/missing'))

    def test_unmatched_route_keeps_default_cookie_permissions(self):
        @self.app.error(404)
        def help_page(error):
            bottle.response.set_cookie('public', 'help')
            return 'help'

        self.assertEqual(b'help', self.urlopen('/missing')['body'])
        self.assertEqual(['public=help'], self.cookies('/missing'))

    def test_logout_deletes_only_matching_audit_cookie(self):
        @self.app.route('/logout', response_cookies=[
            {'name': 'session', 'path': '/'},
            {'name': 'session', 'path': '/audit'},
            {'name': 'legacy', 'path': '/'},
        ])
        def logout():
            bottle.response.set_cookie('session', 'public', path='/')
            bottle.response.set_cookie('session', 'audit', path='/audit')
            bottle.response.set_cookie('legacy', 'old-public', path='/')
            bottle.response.delete_cookie('session', path='/audit')
            bottle.response.delete_cookie('legacy', path='/')
            return 'logout'

        self.assertEqual(b'logout', self.urlopen('/logout')['body'])
        cookies = self.cookies('/logout')
        self.assertIn('session=public; Path=/', cookies)
        self.assertIn(
            'session=""; expires=Thu, 01 Jan 1970 00:00:00 GMT; '
            'Max-Age=-1; Path=/audit',
            cookies)
        self.assertIn(
            'legacy=""; expires=Thu, 01 Jan 1970 00:00:00 GMT; '
            'Max-Age=-1; Path=/',
            cookies)
        self.assertEqual(3, len(cookies))

    def test_unauthorized_logout_does_not_delete_audit_cookie(self):
        @self.app.route('/logout', response_cookies=[
            {'name': 'session', 'path': '/audit'},
        ])
        def logout():
            bottle.response.set_cookie('session', 'audit', path='/audit')
            self.assertFalse(
                bottle.response.delete_cookie('session', path='/public'))
            return 'logout'

        self.assertEqual(b'logout', self.urlopen('/logout')['body'])
        self.assertEqual(
            ['session=audit; Path=/audit'],
            self.cookies('/logout'))

    def test_nested_app_uses_mounted_route_policy(self):
        subapp = bottle.Bottle()

        @subapp.route('/help', response_cookies=['public'])
        def help_page():
            bottle.response.set_cookie('audit', 'nested')
            bottle.response.set_cookie('public', 'nested')
            return 'help'

        self.app.mount('/nested/', subapp)

        self.assertEqual(b'help', self.urlopen('/nested/help')['body'])
        self.assertEqual(['public=nested'], self.cookies('/nested/help'))

    def test_response_keeps_same_named_cookies_for_different_paths(self):
        bottle.request.bind({})
        response = BaseResponse()
        response.set_cookie('session', 'public', path='/')
        response.set_cookie('session', 'audit', path='/audit')

        cookies = [value for name, value in response.headerlist
                   if name == 'Set-Cookie']
        self.assertEqual(
            ['session=public; Path=/', 'session=audit; Path=/audit'],
            cookies)

        response.delete_cookie('session', path='/audit')
        cookies = [value for name, value in response.headerlist
                   if name == 'Set-Cookie']
        self.assertEqual([
            'session=public; Path=/',
            'session=""; expires=Thu, 01 Jan 1970 00:00:00 GMT; '
            'Max-Age=-1; Path=/audit',
        ], cookies)

    def test_response_keeps_same_named_cookies_for_different_domains(self):
        bottle.request.bind({})
        response = BaseResponse()
        response.set_cookie(
            'session', 'public', domain='example.com', path='/')
        response.set_cookie(
            'session', 'audit', domain='audit.example.com', path='/')
        response.delete_cookie('session', domain='example.com', path='/')

        cookies = [value for name, value in response.headerlist
                   if name == 'Set-Cookie']
        self.assertEqual([
            'session=audit; Domain=audit.example.com; Path=/',
            'session=""; Domain=example.com; expires=Thu, 01 Jan 1970 '
            '00:00:00 GMT; Max-Age=-1; Path=/',
        ], cookies)

    def test_returned_response_cookies_are_filtered_by_route_policy(self):
        @self.app.route('/', response_cookies=['public'])
        def index():
            response = HTTPResponse()
            response.set_cookie('audit', 'forbidden')
            response.set_cookie('public', 'allowed')
            return response

        result = self.urlopen('/')
        self.assertEqual(200, result['code'])
        self.assertEqual('public=allowed', result['header'].get('Set-Cookie'))
