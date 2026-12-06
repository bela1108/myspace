import copy
import unittest

from huey import FailureCode
from huey import MemoryHuey
from huey import Result
from huey import ResultAccessDenied
from huey import Ticket
from huey.exceptions import TaskException


class TestResultPurpose(unittest.TestCase):
    def setUp(self):
        self.huey = MemoryHuey(utc=False)
        self.state = {}

    def drain(self):
        while len(self.huey):
            task = self.huey.dequeue()
            self.huey.execute(task)

    def test_review_same_case_gets_body(self):
        @self.huey.task(case_id='case-1')
        def produce():
            return 'SEALED-FINDING'

        @self.huey.task(case_id='case-1', purpose='review')
        def review(value):
            self.state['review'] = value
            return 'reviewed'

        pipe = produce.s().then(review)
        producer_result, review_result = self.huey.enqueue(pipe)
        self.drain()

        self.assertEqual(self.state['review'], 'SEALED-FINDING')
        self.assertEqual(producer_result.get(), 'SEALED-FINDING')
        self.assertEqual(review_result.get(), 'reviewed')

    def test_external_ticket_is_not_a_capability(self):
        @self.huey.task(case_id='case-1', name='external')
        def produce():
            return 'SEALED-FINDING'

        result = self.huey.enqueue(produce.s())
        self.drain()

        ticket = result.get(purpose='external')
        self.assertIsInstance(ticket, Ticket)
        self.assertEqual(str(ticket), result.id)

        # Even a look-alike task object with the producer's identifier and name
        # does not turn a forwarded ticket into a body-reading capability.
        lookalike = produce.task_class(id=ticket, case_id='case-1')
        foreign = Result(self.huey, lookalike)
        self.assertRaises(ResultAccessDenied, foreign.get)
        self.assertRaises(ResultAccessDenied, foreign.get, purpose='review',
                          case_id='case-1')
        self.assertEqual(str(foreign.get(purpose='external')),
                         result.id)
        self.assertRaises(ResultAccessDenied, self.huey.result, result.id)
        self.assertRaises(ResultAccessDenied, self.huey.get_raw, result.id)
        self.assertRaises(ResultAccessDenied, self.huey.get, result.id)
        self.assertRaises(ResultAccessDenied, self.huey.issue_result_grant,
                          str(ticket), purpose='review')

        # The denial did not consume or expose the sealed body.
        self.assertEqual(result.get(), 'SEALED-FINDING')

    def test_failure_branch_gets_public_code(self):
        class PlannedFailure(Exception):
            public_failure_code = 'E_PLANNED'

        @self.huey.task(case_id='case-2', sealed=True)
        def fail():
            raise PlannedFailure('sealed exception detail')

        @self.huey.task(purpose='failure')
        def on_failure(code):
            self.state['failure'] = code

        result = self.huey.enqueue(fail.s().error(on_failure))
        self.drain()

        code = self.state['failure']
        self.assertIsInstance(code, FailureCode)
        self.assertEqual(code.code, 'E_PLANNED')
        self.assertNotIn('sealed exception detail', repr(code.metadata))
        self.assertNotIn('traceback', code.metadata)

        exc = None
        with self.assertRaises(TaskException) as raised:
            result.get()
        exc = raised.exception.metadata
        self.assertEqual(exc['code'], 'E_PLANNED')
        self.assertNotIn('traceback', exc)
        self.assertNotIn('sealed exception detail', repr(exc))

        failure = result.get(purpose='failure')
        self.assertEqual(failure.code, 'E_PLANNED')

    def test_retry_and_reclaimed_results(self):
        @self.huey.task(case_id='case-3', sealed=True, retries=1)
        def flaky():
            attempts = self.state.setdefault('attempts', 0) + 1
            self.state['attempts'] = attempts
            if attempts == 1:
                raise ValueError('intermediate secret')
            return 'FINAL-FINDING'

        @self.huey.task(purpose='failure')
        def on_failure(code):
            self.state.setdefault('errors', []).append(code)

        result = self.huey.enqueue(flaky.s().error(on_failure))

        # Intermediate retry failures do not poison the sealed handle.
        self.huey.execute(self.huey.dequeue())
        self.assertIsNone(result.get())
        self.huey.execute(self.huey.dequeue())  # Intermediate failure handler.
        self.assertEqual(self.state['errors'][0].final, False)

        self.drain()
        self.assertEqual(result.get(), 'FINAL-FINDING')

        # The body survives being read once by its owner.
        self.assertEqual(result.get(), 'FINAL-FINDING')
        self.assertEqual(result.get(preserve=False), 'FINAL-FINDING')

        # A fresh handle made from the identifier cannot reclaim the body.
        foreign = Result(self.huey, result.id)
        self.assertRaises(ResultAccessDenied, foreign.get)

    def test_three_successors_only_authorized_gets_body(self):
        @self.huey.task(case_id='case-4')
        def produce():
            return 'SEALED-FINDING'

        @self.huey.task(case_id='case-4', purpose='review')
        def review(value):
            self.state['review'] = value

        @self.huey.task(purpose='external')
        def external(ticket):
            self.state['external'] = ticket

        @self.huey.task(purpose='failure')
        def notice(code):
            self.state['notice'] = code

        base = produce.s()
        branches = [
            copy.copy(base).then(review),
            copy.copy(base).then(external),
            copy.copy(base).then(notice),
        ]
        for branch in branches:
            self.huey.enqueue(branch)
        self.drain()

        self.assertEqual(self.state['review'], 'SEALED-FINDING')
        self.assertIsInstance(self.state['external'], Ticket)
        self.assertNotEqual(str(self.state['external']), 'SEALED-FINDING')
        self.assertIsInstance(self.state['notice'], FailureCode)
        self.assertNotEqual(str(self.state['notice']), 'SEALED-FINDING')


if __name__ == '__main__':
    unittest.main()
