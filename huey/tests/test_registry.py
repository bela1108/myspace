from huey import chord
from huey import group
from huey.exceptions import HueyException
from huey.tests.base import BaseTestCase


class TestRegistry(BaseTestCase):
    def setUp(self):
        super(TestRegistry, self).setUp()
        self.registry = self.huey._registry

    def test_register_unique(self):
        def task_a(): pass
        def task_b(): pass

        ta = self.huey.task()(task_a)
        self.assertRaises(ValueError, self.huey.task(), task_a)
        self.assertRaises(ValueError, self.huey.task(name='task_a'), task_b)

        # We can register task_b and re-register task_a providing a new name.
        tb = self.huey.task()(task_b)
        ta2 = self.huey.task(name='task_a2')(task_a)

        t1 = ta.s()
        t2 = ta2.s()
        self.assertTrue(t1.name != t2.name)

    def test_register_unregister(self):
        @self.huey.task()
        def task_a():
            pass

        self.assertTrue(task_a.unregister())
        self.assertFalse(task_a.unregister())

    def test_message_wrapping(self):
        @self.huey.task(retries=1)
        def task_a(p1, p2, p3=3, p4=None):
            pass

        task = task_a.s('v1', 'v2', p4='v4')
        message = self.registry.create_message(task)
        self.assertEqual(message.id, task.id)
        self.assertEqual(message.retries, 1)
        self.assertEqual(message.retry_delay, 0)
        self.assertEqual(message.args, ('v1', 'v2'))
        self.assertEqual(message.kwargs, {'p4': 'v4'})
        self.assertTrue(message.on_complete is None)
        self.assertTrue(message.on_error is None)
        self.assertTrue(message.expires is None)
        self.assertTrue(message.expires_resolved is None)

        task2 = self.registry.create_task(message)
        self.assertEqual(task2.id, task.id)
        self.assertEqual(task2.retries, 1)
        self.assertEqual(task2.retry_delay, 0)
        self.assertEqual(task2.args, ('v1', 'v2'))
        self.assertEqual(task2.kwargs, {'p4': 'v4'})
        self.assertTrue(task2.on_complete is None)
        self.assertTrue(task2.on_error is None)
        self.assertTrue(task2.expires is None)
        self.assertTrue(task2.expires_resolved is None)

    def test_user_task_kwarg_preserved(self):
        @self.huey.task()
        def task_t(**kwargs):
            return kwargs

        task = task_t.s(task='user-value')
        message = self.registry.create_message(task)
        self.assertEqual(message.kwargs, {'task': 'user-value'})

        task2 = self.registry.create_task(message)
        self.assertEqual(task2.kwargs, {'task': 'user-value'})
        self.assertEqual(task2.execute(), {'task': 'user-value'})

    def test_context_task_reserialization(self):
        @self.huey.task(context=True)
        def task_c(n, task=None):
            return (n, task.id)

        t = task_c.s(3)
        self.assertEqual(t.execute(), (3, t.id))

        # Executing a context task does not pollute its kwargs, so it can be
        # re-serialized (e.g. for retry) without leaking the task instance.
        self.assertEqual(t.kwargs, {})
        message = self.registry.create_message(t)
        self.assertEqual(message.kwargs, {})

    def test_missing_task(self):
        @self.huey.task()
        def task_a():
            pass

        # Serialize the task invocation.
        task = task_a.s()
        message = self.registry.create_message(task)

        # Unregister the task, which will raise an error when we try to
        # deserialize the message back into a task instance.
        self.assertTrue(task_a.unregister())
        self.assertRaises(HueyException, self.registry.create_task, message)

        # Similarly, we can no longer serialize the task to a message.
        self.assertRaises(HueyException, self.registry.create_message, task)

    def test_periodic_tasks(self):
        def task_fn(): pass
        self.huey.task(name='a')(task_fn)
        p1 = self.huey.periodic_task(lambda _: False, name='p1')(task_fn)
        p2 = self.huey.periodic_task(lambda _: False, name='p2')(task_fn)
        self.huey.task(name='b')(task_fn)

        periodic = sorted(t.name for t in self.registry.periodic_tasks)
        self.assertEqual(periodic, ['p1', 'p2'])

        self.assertTrue(p1.unregister())
        periodic = sorted(t.name for t in self.registry.periodic_tasks)
        self.assertEqual(periodic, ['p2'])

    def test_review_reaches_external_endpoints_without_execution(self):
        state = []

        @self.huey.task()
        def report():
            state.append('report')

        @self.huey.task()
        def cleanup():
            state.append('cleanup')

        @self.huey.task()
        def external():
            state.append('external')

        root = report.s().then(cleanup).then(external)
        root.error(cleanup.s())
        review = self.registry.review_tasks(
            root,
            external_tasks=[external],
            approved_external_task=external,
            require_error_callbacks=[
                self.registry.task_to_string(report.task_class)])

        self.assertTrue(review.allowed)
        self.assertEqual([endpoint.name for endpoint in review.endpoints],
                         [self.registry.task_to_string(external.task_class)])
        self.assertEqual(review.minimum_disabling_edges, [])
        self.assertEqual(state, [])

    def test_review_accepts_task_wrappers_and_registry_names(self):
        @self.huey.task()
        def report():
            pass

        @self.huey.task()
        def external():
            pass

        root = report.s().then(external)
        external_name = self.registry.task_to_string(external.task_class)
        review = self.huey.review_tasks(
            root,
            external_tasks=[external_name],
            approved_external_task=external)

        self.assertTrue(review.allowed)
        self.assertEqual(review.endpoints[0].name, external_name)

    def test_review_rejects_failure_route_and_preserves_shared_cleanup(self):
        @self.huey.task()
        def report():
            pass

        @self.huey.task()
        def cleanup():
            pass

        @self.huey.task()
        def external():
            pass

        root = report.s()
        root.then(cleanup).then(external)
        failure_cleanup = cleanup.s()
        failure_cleanup.on_complete = external.s()
        root.on_error = failure_cleanup
        review = self.registry.review_tasks(
            root,
            external_tasks=[external],
            approved_external_task=external)

        self.assertFalse(review.allowed)
        self.assertEqual([finding.code for finding in review.rejection_reasons],
                         ['external_failure_branch'])
        self.assertEqual(len(review.minimum_disabling_edges), 1)
        self.assertEqual(review.minimum_disabling_edge_count, 1)
        edge = review.minimum_disabling_edges[0]
        self.assertEqual(edge.branch, 'error')
        self.assertEqual(type(edge.target), cleanup.task_class)
        self.assertEqual(len(review.endpoints), 1)
        self.assertTrue(review.endpoints[0].reachable_on_error)

    def test_review_rejects_late_cycle_and_missing_error_callback(self):
        @self.huey.task()
        def report():
            pass

        @self.huey.task()
        def cleanup():
            pass

        root = report.s().then(cleanup)
        root.on_complete.on_complete = root
        review = self.registry.review_tasks(
            root,
            external_tasks=[],
            require_error_callbacks=[
                self.registry.task_to_string(report.task_class)])

        self.assertFalse(review.allowed)
        self.assertEqual(
            sorted(finding.code for finding in review.rejection_reasons),
            ['late_cycle_configuration', 'late_cycle_configuration',
             'missing_error_callback'])
        self.assertEqual([task.name for task in review.cycles],
                         ['cleanup', 'report'])

    def test_review_rejects_self_referential_cycle(self):
        @self.huey.task()
        def report():
            pass

        root = report.s()
        root.on_complete = root
        review = self.registry.review_tasks(root, external_tasks=[])

        self.assertFalse(review.allowed)
        self.assertEqual([finding.code for finding in review.rejection_reasons],
                         ['late_cycle_configuration'])
        self.assertEqual(review.cycles, [root])

    def test_review_rejects_unapproved_and_continuation_external_branch(self):
        @self.huey.task()
        def report():
            pass

        @self.huey.task()
        def external():
            pass

        @self.huey.task()
        def continuation():
            pass

        root = report.s().then(external).then(continuation)
        review = self.registry.review_tasks(root, external_tasks=[external])

        self.assertFalse(review.allowed)
        self.assertEqual(
            sorted(finding.code for finding in review.rejection_reasons),
            ['continuable_external_branch', 'unapproved_external_branch'])
        self.assertEqual(len(review.minimum_disabling_edges), 1)
        self.assertEqual(type(review.minimum_disabling_edges[0].source),
                         report.task_class)

    def test_review_allows_chain_between_external_endpoints(self):
        @self.huey.task()
        def report():
            pass

        @self.huey.task()
        def first_external():
            pass

        @self.huey.task()
        def second_external():
            pass

        root = report.s().then(first_external).then(second_external)
        review = self.registry.review_tasks(
            root,
            external_tasks=[first_external, second_external],
            approved_external_task=first_external)

        self.assertFalse(review.allowed)
        self.assertEqual(
            sorted(finding.code for finding in review.rejection_reasons),
            ['unapproved_external_branch'])
        self.assertFalse(any(endpoint.continues
                             for endpoint in review.endpoints))

    def test_review_flattens_group_and_chord_roots(self):
        @self.huey.task()
        def first():
            pass

        @self.huey.task()
        def second():
            pass

        @self.huey.task()
        def callback():
            pass

        plan = group([first.s(), chord([second.s()], callback.s())])
        review = self.registry.review_tasks(plan, external_tasks=[callback])

        self.assertFalse(review.allowed)
        self.assertEqual([endpoint.name for endpoint in review.endpoints],
                         [self.registry.task_to_string(callback.task_class)])

    def test_review_rejects_unregistered_static_callback(self):
        @self.huey.task()
        def report():
            pass

        @self.huey.task()
        def cleanup():
            pass

        root = report.s().error(cleanup)
        self.assertTrue(cleanup.unregister())
        review = self.registry.review_tasks(root, external_tasks=[])

        self.assertFalse(review.allowed)
        self.assertEqual([finding.code for finding in review.rejection_reasons],
                         ['unregistered_task'])

    def test_review_reports_unregistered_external_endpoint(self):
        @self.huey.task()
        def report():
            pass

        @self.huey.task()
        def external():
            pass

        external_name = self.registry.task_to_string(external.task_class)
        root = report.s().then(external)
        self.assertTrue(external.unregister())
        review = self.registry.review_tasks(
            root,
            external_tasks=[external_name],
            approved_external_task=external_name)

        self.assertFalse(review.allowed)
        self.assertEqual([endpoint.name for endpoint in review.endpoints],
                         [external_name])
        self.assertEqual(
            sorted(finding.code for finding in review.rejection_reasons),
            ['unregistered_task'])
