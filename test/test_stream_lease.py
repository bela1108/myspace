# -*- coding: utf-8 -*-

import threading
import traceback
import unittest
import wsgiref.util
from concurrent.futures import ThreadPoolExecutor

import bottle


class Project:
    def __init__(self, project_id, records):
        self.id = project_id
        self.records = list(records)


class SealedArchive:
    def __init__(self, projects):
        self.projects = {project.id: project for project in projects}
        self.grants = []
        self.active_grants = set()
        self.released = []
        self.reads = []
        self.lock = threading.RLock()

    def grant_read(self, project_id):
        if project_id not in self.projects:
            raise KeyError(project_id)
        lease = bottle.ReadLease(
            resource=project_id,
            reader=self.read_record,
            release=self._release_lease,
            actions=('read',),
        )
        with self.lock:
            self.grants.append(lease)
            self.active_grants.add(lease)
        return lease

    def read_record(self, lease, index):
        lease.authorize(lease.resource, 'read')
        with self.lock:
            self.reads.append((lease.resource, index))
            return self.projects[lease.resource].records[index]

    def _release_lease(self, lease):
        with self.lock:
            self.active_grants.discard(lease)
            self.released.append(lease.resource)


class ReportGenerator:
    def __init__(self, archive, project_id, lease):
        self.archive = archive
        self.project_id = project_id
        self.lease = lease
        self.records = archive.projects[project_id].records
        self.position = 0
        self.closed = False

    def __iter__(self):
        return self

    def __next__(self):
        if self.closed:
            raise PermissionError('report generator is closed')
        self.lease.authorize(self.project_id, 'read')
        if self.position >= len(self.records):
            raise StopIteration
        record = self.archive.read_record(self.lease, self.position)
        self.position += 1
        return (record + '\n').encode('utf-8')

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.lease.release()


class StartResponseRecorder:
    def __init__(self):
        self.calls = []
        self.status = None
        self.headers = None

    def __call__(self, status, headers, exc_info=None):
        self.calls.append((status, list(headers), exc_info))
        self.status = status
        self.headers = list(headers)
        return lambda data: None


def make_environ(path):
    environ = {}
    wsgiref.util.setup_testing_defaults(environ)
    environ.update({
        'REQUEST_METHOD': 'GET',
        'PATH_INFO': path,
        'QUERY_STRING': '',
        'SERVER_NAME': 'testserver',
        'SERVER_PORT': '80',
    })
    return environ


def build_report_app(archive):
    app = bottle.Bottle()
    app.config['catchall'] = False

    @app.route('/reports/<project_id>')
    def report(project_id):
        lease = archive.grant_read(project_id)
        generator = ReportGenerator(archive, project_id, lease)
        return bottle.LeasedIterator(generator, lease)

    return app


def call_report(app, project_id):
    recorder = StartResponseRecorder()
    environ = make_environ('/reports/' + project_id)
    result = app(environ, recorder)
    return recorder, result


def consume(result):
    chunks = []
    try:
        for chunk in result:
            chunks.append(chunk)
    finally:
        bottle._try_close(result)
    return b''.join(chunks)


class ReadLeaseTest(unittest.TestCase):
    def test_lease_is_minimal_and_explicit(self):
        lease = bottle.ReadLease('project-a')
        self.assertTrue(lease.active)
        self.assertTrue(lease.authorize('project-a'))
        self.assertTrue(lease.authorize(action='read'))

        with self.assertRaises(PermissionError):
            lease.authorize('project-b')
        with self.assertRaises(PermissionError):
            lease.authorize(action='write')

        self.assertTrue(lease.release())
        self.assertFalse(lease.active)
        self.assertFalse(lease.release())
        with self.assertRaises(PermissionError):
            lease.authorize('project-a')

    def test_leased_iterator_closes_inner_and_lease_once(self):
        events = []

        def source():
            try:
                yield b'one'
                yield b'two'
            finally:
                events.append('source-close')

        lease = bottle.ReadLease(
            'project-a',
            release=lambda lease: events.append('lease-release'),
        )
        iterator = bottle.LeasedIterator(source(), lease)

        self.assertEqual(next(iterator), b'one')
        iterator.close()
        iterator.close()

        with self.assertRaises(PermissionError):
            next(iterator)
        self.assertEqual(events, ['source-close', 'lease-release'])


class ReportLifecycleTest(unittest.TestCase):
    def setUp(self):
        self.archive = SealedArchive([
            Project('alpha', ['alpha-1', 'alpha-2', 'alpha-3']),
            Project('beta', ['beta-1', 'beta-2', 'beta-3']),
        ])
        self.app = build_report_app(self.archive)

    def test_normal_wsgi_response_matches_project(self):
        recorder, result = call_report(self.app, 'alpha')
        body = consume(result)

        self.assertEqual(recorder.status, '200 OK')
        self.assertEqual(len(recorder.calls), 1)
        self.assertEqual(body, b'alpha-1\nalpha-2\nalpha-3\n')
        self.assertEqual(self.archive.reads, [
            ('alpha', 0), ('alpha', 1), ('alpha', 2)])
        self.assertEqual(self.archive.released, ['alpha'])
        self.assertEqual(self.archive.active_grants, set())

    def test_sequential_requests_on_same_thread_do_not_reuse_lease(self):
        alpha_recorder, alpha_result = call_report(self.app, 'alpha')
        alpha_body = consume(alpha_result)

        beta_recorder, beta_result = call_report(self.app, 'beta')
        beta_body = consume(beta_result)

        self.assertEqual(alpha_recorder.status, '200 OK')
        self.assertEqual(beta_recorder.status, '200 OK')
        self.assertEqual(alpha_body, b'alpha-1\nalpha-2\nalpha-3\n')
        self.assertEqual(beta_body, b'beta-1\nbeta-2\nbeta-3\n')
        self.assertEqual(self.archive.reads, [
            ('alpha', 0), ('alpha', 1), ('alpha', 2),
            ('beta', 0), ('beta', 1), ('beta', 2),
        ])
        self.assertEqual(self.archive.released, ['alpha', 'beta'])
        self.assertEqual(self.archive.active_grants, set())

    def test_two_generators_step_independently(self):
        archive = SealedArchive([
            Project('alpha', ['alpha-1', 'alpha-2']),
            Project('beta', ['beta-1', 'beta-2']),
        ])
        alpha = ReportGenerator(archive, 'alpha', archive.grant_read('alpha'))
        beta = ReportGenerator(archive, 'beta', archive.grant_read('beta'))

        self.assertEqual(next(alpha), b'alpha-1\n')
        self.assertEqual(next(beta), b'beta-1\n')
        self.assertEqual(next(alpha), b'alpha-2\n')
        self.assertEqual(next(beta), b'beta-2\n')

        alpha.close()
        with self.assertRaises(PermissionError):
            next(alpha)
        with self.assertRaises(PermissionError):
            archive.read_record(alpha.lease, 0)

        self.assertEqual(list(beta), [])
        beta.close()
        self.assertEqual([read[0] for read in archive.reads],
                         ['alpha', 'beta', 'alpha', 'beta'])
        self.assertEqual(archive.released, ['alpha', 'beta'])

    def test_interleaved_wsgi_iterators_and_early_close(self):
        alpha_recorder, alpha_result = call_report(self.app, 'alpha')
        beta_recorder, beta_result = call_report(self.app, 'beta')
        alpha_iterator = iter(alpha_result)
        beta_iterator = iter(beta_result)

        try:
            self.assertEqual(next(alpha_iterator), b'alpha-1\n')
            self.assertEqual(next(beta_iterator), b'beta-1\n')
            self.assertEqual(next(alpha_iterator), b'alpha-2\n')
            self.assertEqual(next(beta_iterator), b'beta-2\n')

            alpha_result.close()
            with self.assertRaises(PermissionError):
                next(alpha_iterator)

            beta_rest = list(beta_iterator)
            self.assertEqual(beta_rest, [b'beta-3\n'])
            beta_result.close()
        finally:
            bottle._try_close(alpha_result)
            bottle._try_close(beta_result)

        self.assertEqual(alpha_recorder.status, '200 OK')
        self.assertEqual(beta_recorder.status, '200 OK')
        self.assertEqual([read for read in self.archive.reads
                          if read[0] == 'alpha'],
                         [('alpha', 0), ('alpha', 1)])
        self.assertEqual([read for read in self.archive.reads
                          if read[0] == 'beta'],
                         [('beta', 0), ('beta', 1), ('beta', 2)])
        self.assertEqual(self.archive.released, ['alpha', 'beta'])
        self.assertEqual(self.archive.active_grants, set())

    def test_concurrent_requests_keep_project_permissions_separate(self):
        archive = SealedArchive([
            Project('alpha', ['alpha-1', 'alpha-2', 'alpha-3']),
            Project('beta', ['beta-1', 'beta-2', 'beta-3']),
        ])
        app = build_report_app(archive)
        barrier = threading.Barrier(8, timeout=5)
        original_read_record = archive.read_record

        def synchronized_read_record(lease, index):
            if index == 0:
                barrier.wait()
            return original_read_record(lease, index)

        archive.read_record = synchronized_read_record
        results = {}
        errors = []
        thread_identifiers = []
        identifiers_lock = threading.Lock()

        def worker(index):
            project_id = 'alpha' if index % 2 == 0 else 'beta'
            with identifiers_lock:
                thread_identifiers.append(threading.get_ident())
            try:
                recorder, result = call_report(app, project_id)
                body = consume(result)
                results[index] = (project_id, recorder.status, body)
            except Exception:
                errors.append(traceback.format_exc())

        threads = [threading.Thread(target=worker, args=(index,))
                   for index in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 8)
        expected = {
            'alpha': b'alpha-1\nalpha-2\nalpha-3\n',
            'beta': b'beta-1\nbeta-2\nbeta-3\n',
        }
        for index, (project_id, status, body) in results.items():
            self.assertEqual(status, '200 OK')
            self.assertEqual(body, expected[project_id])

        self.assertEqual(len(thread_identifiers), 8)
        self.assertEqual(archive.active_grants, set())
        self.assertEqual(sorted(archive.released), ['alpha'] * 4 + ['beta'] * 4)
        for project_id in ('alpha', 'beta'):
            reads = [index for resource, index in archive.reads
                     if resource == project_id]
            self.assertEqual(sorted(reads), [0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2])

    def test_single_worker_thread_reuses_thread_but_not_lease(self):
        def one_request(project_id):
            recorder, result = call_report(self.app, project_id)
            body = consume(result)
            return threading.get_ident(), recorder.status, body

        with ThreadPoolExecutor(max_workers=1) as executor:
            alpha_future = executor.submit(one_request, 'alpha')
            beta_future = executor.submit(one_request, 'beta')
            alpha_thread, alpha_status, alpha_body = alpha_future.result(10)
            beta_thread, beta_status, beta_body = beta_future.result(10)

        self.assertEqual(alpha_thread, beta_thread)
        self.assertEqual(alpha_status, '200 OK')
        self.assertEqual(beta_status, '200 OK')
        self.assertEqual(alpha_body, b'alpha-1\nalpha-2\nalpha-3\n')
        self.assertEqual(beta_body, b'beta-1\nbeta-2\nbeta-3\n')
        self.assertEqual(self.archive.released, ['alpha', 'beta'])


if __name__ == '__main__':
    unittest.main()
