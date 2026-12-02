# -*- coding: utf-8 -*-
import unittest

import bottle
from bottle import Bottle, PluginError, RouteReset
from .tools import ServerTestBase


class NamedPlugin(object):
    """ Plugin that wraps the response so the execution order is observable. """

    def __init__(self, name, token=None, reset_once=False):
        self.name = name
        self.token = token if token is not None else name
        self.reset_once = reset_once
        self.reset_done = False
        self.applied_to = []

    def setup(self, app):
        self.app = app

    def apply(self, callback, route):
        def wrapper(*args, **kwargs):
            return '%s|%s' % (self.token, callback(*args, **kwargs))
        self.applied_to.append(route.rule)
        if self.reset_once and not self.reset_done:
            self.reset_done = True
            raise RouteReset(self)
        return wrapper


class TestRouteReview(ServerTestBase):

    def setUp(self):
        super(TestRouteReview, self).setUp()
        self.tenant = NamedPlugin('tenant', 'T')
        self.audit = NamedPlugin('audit', 'A')

    def _register_routes(self):
        @self.app.route('/public', name='public')
        def public():
            return 'public'

        @self.app.route('/protected', name='protected', protected=True,
                        requires=['tenant'])
        def protected():
            return 'protected'

        @self.app.route('/skip-tenant', name='skip-tenant', protected=True,
                        requires=['tenant'])
        def skip_tenant():
            return 'skip'

        return public, protected, skip_tenant

    def test_review_reports_name_method_order_and_skip_reason(self):
        self.app.install(self.tenant)
        self.app.install(self.audit)
        self._register_routes()
        skip_route = next(route for route in self.app.routes
                          if route.name == 'skip-tenant')
        skip_route.skiplist.append('tenant')

        reviews = {review.name: review for review in self.app.review_plugins()}

        protected = reviews['protected']
        self.assertEqual(protected.method, 'GET')
        self.assertEqual(protected.plugin_names, ['audit', 'tenant', 'template', 'json'])
        self.assertTrue(protected.satisfied)
        self.assertEqual(protected.skipped_reasons, [])

        skipped = reviews['skip-tenant']
        self.assertEqual(skipped.plugin_names, ['audit', 'template', 'json'])
        self.assertFalse(skipped.satisfied)
        label, reason = skipped.skipped_reasons[0]
        self.assertEqual(label, 'tenant')
        self.assertIn('tenant', reason)
        self.assertEqual(skipped.missing, ['tenant'])

    def test_review_supports_instance_and_name_skips(self):
        local = NamedPlugin('local', 'L')
        tenant_by_instance = NamedPlugin('tenant', 'T2')

        @self.app.route('/by-name', skip=['tenant'])
        @self.app.route('/by-instance', apply=[local], skip=[local, tenant_by_instance])
        @self.app.route('/by-class', skip=[NamedPlugin])
        @self.app.route('/skip-all', skip=[True])
        def view():
            return 'ok'

        self.app.install(self.tenant)
        self.app.install(tenant_by_instance)
        reviews = {review.rule: review for review in self.app.review_plugins()}

        by_name_labels = [label for label, _ in reviews['/by-name'].skipped_reasons]
        self.assertEqual(set(by_name_labels), {'tenant'})
        self.assertTrue(all('tenant' in reason
                            for _label, reason in reviews['/by-name'].skipped_reasons))
        instance_skips = dict(reviews['/by-instance'].skipped_reasons)
        self.assertIn('local', instance_skips)
        self.assertTrue(any(label == 'tenant' for label in instance_skips))
        class_skips = dict(reviews['/by-class'].skipped_reasons)
        self.assertEqual(set(class_skips), {'tenant'})
        all_skips = dict(reviews['/skip-all'].skipped_reasons)
        self.assertEqual(set(all_skips), {'tenant', 'json', 'template'})

    def test_required_protection_accepts_instance_and_name(self):
        local_guard = NamedPlugin('guard', 'G')

        self.app.install(self.tenant)
        @self.app.route('/by-name', protected=True, requires=['tenant'])
        @self.app.route('/by-instance', protected=True, requires=[local_guard],
                        apply=[local_guard])
        def view():
            return 'ok'

        reviews = {review.rule: review for review in self.app.review_plugins()}
        self.assertTrue(reviews['/by-name'].satisfied)
        self.assertTrue(reviews['/by-instance'].satisfied)

    def test_review_order_matches_actual_request_order(self):
        self.app.install(self.tenant)
        self.app.install(self.audit)
        self._register_routes()

        review = self.app.review_plugins(route=1)
        self.assertEqual(review.plugin_names, ['audit', 'tenant', 'template', 'json'])
        self.assertBody('T|A|protected', '/protected')

    def test_uninstall_keeps_whole_stack_when_protected_route_loses_plugin(self):
        self.app.install(self.tenant)
        self.app.install(self.audit)
        self._register_routes()
        original_stack = list(self.app.plugins)

        with self.assertRaises(PluginError) as ctx:
            self.app.uninstall('tenant')
        self.assertIn('protected', str(ctx.exception))
        self.assertEqual(self.app.plugins, original_stack)

        reviews = {review.name: review for review in self.app.review_plugins()}
        self.assertEqual(reviews['protected'].plugin_names,
                         ['audit', 'tenant', 'template', 'json'])
        self.assertBody('T|A|protected', '/protected')

    def test_install_is_rejected_without_mutating_protection_stack(self):
        self.app.install(self.tenant)

        @self.app.route('/strict', protected=True, requires=['tenant'])
        def strict():
            return 'strict'

        original_stack = list(self.app.plugins)
        replacement = NamedPlugin('tenant', 'NEW')
        with self.assertRaises(PluginError):
            self.app.uninstall('tenant')
        self.assertEqual(self.app.plugins, original_stack)
        self.app.install(replacement)
        self.assertEqual([plugin for plugin in self.app.plugins if plugin.name == 'tenant'],
                         [self.tenant, replacement])

    def test_ordinary_route_plugin_override_still_works(self):
        self.app.install(self.tenant)
        local = NamedPlugin('local', 'L')

        @self.app.route('/ordinary', apply=[local], skip=['tenant'])
        def ordinary():
            return 'ordinary'

        @self.app.route('/protected', protected=True, requires=['tenant'])
        def protected():
            return 'protected'

        review = self.app.review_plugins(route=0)
        self.assertEqual(review.plugin_names[0], 'local')
        self.assertNotIn('tenant', review.plugin_names)
        self.assertBody('L|ordinary', '/ordinary')

        with self.assertRaises(PluginError):
            self.app.uninstall('tenant')
        self.assertBody('L|ordinary', '/ordinary')

    def test_application_wide_required_plugins_protect_routes_by_default(self):
        self.app.required_plugins[:] = ['tenant']
        self.app.install(self.tenant)

        @self.app.route('/implicit')
        def implicit():
            return 'implicit'

        review = self.app.review_plugins(route=0)
        self.assertTrue(review.protected)
        self.assertTrue(review.satisfied)
        with self.assertRaises(PluginError):
            self.app.uninstall('tenant')

    def test_explicit_unprotected_route_is_exempt_from_rollback(self):
        self.app.required_plugins[:] = ['tenant']
        self.app.install(self.tenant)

        @self.app.route('/open', protected=False, skip=['tenant'])
        def open_view():
            return 'open'

        review = self.app.review_plugins(route=0)
        self.assertFalse(review.protected)
        removed = self.app.uninstall('tenant')
        self.assertEqual([plugin.name for plugin in removed], ['tenant'])
        self.assertBody('open', '/open')

    def test_add_route_rejects_unprotected_protected_route(self):
        self.app.install(self.tenant)
        route_count = len(self.app.routes)
        broken = bottle.Route(self.app, '/broken', 'GET', lambda: 'broken',
                              name='broken', protected=True,
                              requires=['tenant'], skiplist=['tenant'])
        with self.assertRaises(PluginError):
            self.app.add_route(broken)
        self.assertEqual(len(self.app.routes), route_count)

    def test_route_reset_rebuilds_with_same_order_as_review(self):
        resetting = NamedPlugin('audit', 'A', reset_once=True)
        self.app.install(self.tenant)
        self.app.install(resetting)

        @self.app.route('/reset', protected=True, requires=['tenant'])
        def reset_view():
            return 'reset'

        before = self.app.review_plugins(route=0)
        self.assertEqual(before.plugin_names, ['audit', 'tenant', 'template', 'json'])
        self.assertBody('T|A|reset', '/reset')
        self.assertTrue(resetting.reset_done)
        self.assertEqual(resetting.applied_to, ['/reset', '/reset'])

        after = self.app.review_plugins(route=0)
        self.assertEqual(after.plugin_names, before.plugin_names)
        self.assertBody('T|A|reset', '/reset')

    def test_route_reset_loop_is_detected(self):
        class LoopingPlugin(NamedPlugin):
            def apply(self, callback, route):
                raise RouteReset(self)

        self.app.install(LoopingPlugin('loop'))

        with self.assertRaises(PluginError):
            @self.app.route('/loop')
            def loop_view():
                return 'loop'


class TestRouteReviewUnit(unittest.TestCase):

    def test_review_is_side_effect_free(self):
        app = Bottle()
        plugin = NamedPlugin('tenant', 'T')
        app.install(plugin)

        @app.route('/x', protected=True, requires=['tenant'])
        def view():
            return 'x'

        route = app.routes[0]
        review = route.review()
        self.assertEqual(review.plugin_names, ['tenant', 'template', 'json'])
        applied_before = list(plugin.applied_to)
        cached_before = route.__dict__.get('call')
        route.review()
        self.assertIs(route.__dict__.get('call'), cached_before)
        self.assertEqual(plugin.applied_to, applied_before)


if __name__ == '__main__':
    unittest.main()
