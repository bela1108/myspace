# -*- coding: utf-8 -*-
'''Acceptance tests for the optional source report of MultiDict/request parsing.

The drill scenario: reviewers inspect a raw request document and must answer
which same-named values Bottle handed to the application. The report marks the
query string, url-encoded form and multipart upload channels, records input
order and raw byte spans for duplicates, keeps field names and lengths only,
and stays locatable after upload fields are spooled to temporary disk files.
'''

import json
import os
import unittest
import wsgiref.util
from io import BytesIO

import bottle
from bottle import (
    BaseRequest, BytesIO as MemoryBytesIO, FileUpload, FormsDict, MultiDict,
    SourceReport, SourceRecord, SOURCE_QUERY, SOURCE_FORM, SOURCE_UPLOAD, tob,
)

BOUNDARY = 'source-report-boundary-7f3a9c'
CRLF = bytes([13, 10])


def make_environ(query='', body=b'', content_type=None, method='POST'):
    env = {}
    wsgiref.util.setup_testing_defaults(env)
    env['REQUEST_METHOD'] = method
    env['PATH_INFO'] = '/review'
    env['QUERY_STRING'] = query
    if body is not None:
        env['wsgi.input'] = BytesIO(body)
        env['CONTENT_LENGTH'] = str(len(body))
    if content_type is not None:
        env['CONTENT_TYPE'] = content_type
    return env


def build_multipart(fields=(), files=(), boundary=BOUNDARY):
    '''Build a raw multipart/form-data document and return its bytes.'''
    delim = b'--' + boundary.encode('ascii')
    chunks = []
    for name, value in fields:
        chunks.append(delim)
        header = 'Content-Disposition: form-data; name="' + name + '"'
        chunks.append(header.encode('utf-8'))
        chunks.append(b'')
        chunks.append(tob(value))
    for name, filename, content, content_type in files:
        chunks.append(delim)
        disposition = ('Content-Disposition: form-data; name="' + name
                       + '"; filename="' + filename + '"')
        chunks.append(disposition.encode('utf-8'))
        chunks.append(('Content-Type: ' + content_type).encode('ascii'))
        chunks.append(b'')
        chunks.append(tob(content))
    chunks.append(delim + b'--')
    chunks.append(b'')
    return CRLF.join(chunks)


def multipart_environ(fields=(), files=(), boundary=BOUNDARY):
    body = build_multipart(fields, files, boundary)
    env = make_environ(
        body=body,
        content_type='multipart/form-data; boundary=' + boundary)
    return env, body


def call_wsgi(app, env):
    captured = {}

    def start_response(status, headers, exc_info=None):
        captured['status'] = status
        captured['headers'] = headers

    result = app(env, start_response)
    chunks = []
    try:
        for chunk in result:
            chunks.append(chunk)
    finally:
        bottle._try_close(result)
    return captured['status'], b''.join(chunks), captured['headers']


class TestSourceReportModel(unittest.TestCase):
    def test_record_exposes_name_length_and_provenance(self):
        report = SourceReport()
        record = report.add('ticket', 7, SOURCE_FORM, start=3, end=10)
        self.assertIsInstance(record, SourceRecord)
        self.assertEqual(record.name, 'ticket')
        self.assertEqual(record.length, 7)
        self.assertEqual(record.source, 'form')
        self.assertEqual(record.order, 1)
        self.assertEqual(record.index, 0)
        self.assertEqual(record.span, (3, 10))
        self.assertEqual(record.byte_span, (3, 10))
        self.assertEqual(record.range, (3, 10))
        self.assertEqual(record.offset, 3)
        self.assertIsNone(record.path)

    def test_report_groups_and_filters(self):
        report = SourceReport()
        report.add('a', 1, SOURCE_QUERY, start=0, end=1)
        report.add('a', 1, SOURCE_FORM, start=5, end=6)
        report.add('b', 2, SOURCE_UPLOAD, start=9, end=11, is_file=True)
        self.assertEqual(len(report), 3)
        self.assertEqual(report.names(), ['a', 'b'])
        self.assertEqual([r.source for r in report.getall('a')],
                         [SOURCE_QUERY, SOURCE_FORM])
        self.assertEqual(len(report.by_source(SOURCE_UPLOAD)), 1)
        self.assertEqual(len(report.filter(name='a', source=SOURCE_FORM)), 1)
        self.assertIn('a', report)
        self.assertNotIn('missing', report)
        summary = report.summary()
        self.assertEqual([r['source'] for r in summary['a']],
                         [SOURCE_QUERY, SOURCE_FORM])

    def test_report_serialization_contains_no_values(self):
        report = SourceReport()
        secret = 'TOP-SECRET-VALUE'
        report.add('secret_field', len(secret), SOURCE_FORM, start=0, end=16)
        data = report.as_dicts()
        self.assertEqual(set(data[0]), {
            'name', 'length', 'source', 'order', 'index', 'start', 'end',
            'span', 'location', 'is_file'})
        self.assertFalse(hasattr(report.records[0], '__dict__'))
        serialized = report.to_json()
        self.assertIn('secret_field', serialized)
        self.assertNotIn(secret, serialized)
        self.assertNotIn(secret, repr(report))
        self.assertEqual(json.loads(serialized)[0]['name'], 'secret_field')
        self.assertTrue(report())  # callable alias returns the report


class TestMultiDictSourceReport(unittest.TestCase):
    def test_reporting_disabled_by_default(self):
        multi = MultiDict(a='x')
        self.assertIsNone(multi.source_report)
        multi.append('a', 'y')
        self.assertEqual(multi.getall('a'), ['x', 'y'])

    def test_enable_with_flag_records_duplicates_in_order(self):
        multi = MultiDict(source_report=True)
        self.assertIsInstance(multi.source_report, SourceReport)
        multi.append('doc', 'IDENTICAL', source=SOURCE_FORM, start=0, end=9)
        multi.append('doc', 'IDENTICAL', source=SOURCE_FORM, start=12, end=21)
        records = multi.source_report.getall('doc')
        self.assertEqual(len(records), 2)
        self.assertEqual([r.length for r in records], [9, 9])
        self.assertEqual([r.index for r in records], [0, 1])
        self.assertEqual([r.order for r in records], [1, 2])
        self.assertNotEqual(records[0].span, records[1].span)
        self.assertEqual(multi.getall('doc'), ['IDENTICAL', 'IDENTICAL'])
        self.assertEqual(multi['doc'], 'IDENTICAL')

    def test_attach_report_after_creation(self):
        multi = MultiDict()
        report = multi.attach_source_report()
        self.assertIs(multi.source_report, report)
        multi.append('k', 'v', source=SOURCE_QUERY, start=1, end=2)
        self.assertEqual(len(report), 1)
        self.assertEqual(report[0].name, 'k')

    def test_string_length_uses_utf8_bytes(self):
        report = SourceReport()
        multi = FormsDict(source_report=report)
        multi.append('emoji', '瓶')  # three UTF-8 bytes
        record = report.getall('emoji')[0]
        self.assertEqual(record.length, 3)

    def test_shared_report_instance(self):
        report = SourceReport()
        first = FormsDict(source_report=report)
        second = FormsDict(source_report=report)
        first.append('a', '1', source=SOURCE_QUERY, start=0, end=1)
        second.append('a', '2', source=SOURCE_FORM, start=0, end=1)
        self.assertEqual([r.source for r in report.getall('a')],
                         [SOURCE_QUERY, SOURCE_FORM])


class TestRequestSourceReport(unittest.TestCase):
    def test_query_string_duplicates_keep_order_and_spans(self):
        query = 'a=same&a=same&q=%E7%93%B6'
        env = make_environ(query=query, body=b'', method='GET')
        request = BaseRequest(env)
        report = request.source_report

        records = report.for_name('a')
        self.assertEqual(len(records), 2)
        self.assertEqual({r.source for r in records}, {SOURCE_QUERY})
        raw_query = query.encode('latin-1')
        for record in records:
            self.assertEqual(record.length, 4)
            self.assertEqual(raw_query[record.start:record.end], b'same')
        self.assertEqual([r.index for r in records], [0, 1])
        self.assertNotEqual(records[0].start, records[1].start)
        self.assertEqual(request.query.getall('a'), ['same', 'same'])
        self.assertEqual(request.query['q'], '瓶')

    def test_two_identical_form_records_are_distinguishable(self):
        # Acceptance scenario: two form records with byte-identical values
        # must be told apart by order/index and raw byte span.
        secret = 'DRILL-IDENTICAL-VALUE-035'
        body = ('ticket=' + secret + '&ticket=' + secret).encode('utf-8')
        env = make_environ(body=body,
                           content_type='application/x-www-form-urlencoded')
        request = BaseRequest(env)
        report = request.source_report

        records = report.for_name('ticket')
        self.assertEqual(len(records), 2)
        self.assertTrue(all(r.source == SOURCE_FORM for r in records))
        self.assertEqual(records[0].length, records[1].length)
        self.assertEqual(records[0].length, len(secret.encode('utf-8')))
        self.assertEqual(records[0].index, 0)
        self.assertEqual(records[1].index, 1)
        self.assertEqual(records[0].order, 1)
        self.assertEqual(records[1].order, 2)
        self.assertNotEqual(records[0].span, records[1].span)
        self.assertEqual(body[records[0].start:records[0].end],
                         secret.encode('utf-8'))
        self.assertEqual(body[records[1].start:records[1].end],
                         secret.encode('utf-8'))
        self.assertEqual(request.forms.getall('ticket'), [secret, secret])
        self.assertEqual(request.forms['ticket'], secret)
        self.assertNotIn(secret, report.to_json())
        self.assertNotIn(secret, repr(report))

    def test_three_source_channels_are_distinguished(self):
        fields = [('note', 'multipart-note')]
        files = [('upload', 'doc.txt', b'file-bytes', 'text/plain')]
        mp_env, mp_body = multipart_environ(fields=fields, files=files)
        mp_env['QUERY_STRING'] = 'shared=from-query'
        request = BaseRequest(mp_env)
        report = request.source_report

        sources = {record.source for record in report.records}
        self.assertEqual(sources, {SOURCE_QUERY, SOURCE_FORM, SOURCE_UPLOAD})
        query_rec = report.for_name('shared')[0]
        self.assertEqual(query_rec.source, SOURCE_QUERY)
        raw_query = mp_env['QUERY_STRING'].encode('latin-1')
        self.assertEqual(raw_query[query_rec.start:query_rec.end],
                         b'from-query')
        note_rec = report.for_name('note')[0]
        self.assertEqual(note_rec.source, SOURCE_FORM)
        self.assertEqual(mp_body[note_rec.start:note_rec.end],
                         b'multipart-note')
        upload_rec = report.for_name('upload')[0]
        self.assertEqual(upload_rec.source, SOURCE_UPLOAD)
        self.assertTrue(upload_rec.is_file)
        self.assertEqual(mp_body[upload_rec.start:upload_rec.end],
                         b'file-bytes')
        self.assertIsNone(upload_rec.location)  # small part stays in memory
        self.assertEqual(request.forms['note'], 'multipart-note')
        self.assertIsInstance(request.files['upload'], FileUpload)
        self.assertEqual(request.params['shared'], 'from-query')

    def test_two_identical_multipart_fields_are_distinguished(self):
        fields = [('note', 'IDENTICAL'), ('note', 'IDENTICAL')]
        env, body = multipart_environ(fields=fields)
        request = BaseRequest(env)
        report = request.source_report

        records = report.for_name('note')
        self.assertEqual(len(records), 2)
        self.assertTrue(all(r.source == SOURCE_FORM for r in records))
        self.assertEqual([r.length for r in records], [9, 9])
        self.assertEqual([r.index for r in records], [0, 1])
        self.assertNotEqual(records[0].span, records[1].span)
        for record in records:
            self.assertEqual(body[record.start:record.end], b'IDENTICAL')
        self.assertEqual(request.forms.getall('note'),
                         ['IDENTICAL', 'IDENTICAL'])

    def test_upload_spooled_to_disk_stays_locatable(self):
        big_content = b'D' * (BaseRequest.MEMFILE_MAX + 4096)
        fields = [('note', 'small')]
        files = [('big', 'large.bin', big_content, 'application/octet-stream'),
                 ('tiny', 'tiny.txt', b'tiny', 'text/plain')]
        env, body = multipart_environ(fields=fields, files=files)
        request = BaseRequest(env)
        report = request.source_report
        self.addCleanup(self._close_request_files, request)

        big_rec = report.for_name('big')[0]
        self.assertEqual(big_rec.source, SOURCE_UPLOAD)
        self.assertEqual(big_rec.length, len(big_content))
        self.assertEqual(body[big_rec.start:big_rec.end], big_content)
        self.assertIsNotNone(big_rec.location)
        self.assertTrue(os.path.exists(big_rec.location))
        upload = request.files['big']
        self.assertIsInstance(upload, FileUpload)
        self.assertNotIsInstance(upload.file, MemoryBytesIO)
        upload.file.seek(0)
        self.assertEqual(upload.file.read(), big_content)
        tiny_rec = report.for_name('tiny')[0]
        self.assertIsNone(tiny_rec.location)
        tiny = request.files['tiny']
        tiny.file.seek(0)
        self.assertEqual(tiny.file.read(), b'tiny')

    @staticmethod
    def _close_request_files(request):
        for upload in list(request.files.values()):
            try:
                upload.file.close()
            except Exception:
                pass
        body_file = request.environ.get('bottle.request.body')
        if hasattr(body_file, 'close'):
            try:
                body_file.close()
            except Exception:
                pass

    def test_opt_in_via_constructor_and_environ(self):
        body = b'a=1&a=2'
        content_type = 'application/x-www-form-urlencoded'
        env = make_environ(body=body, content_type=content_type)
        flagged = BaseRequest(dict(env), source_report=True)
        self.assertIsInstance(flagged.environ['bottle.source_report'],
                             SourceReport)
        self.assertIs(flagged.source_report,
                      flagged.environ['bottle.source_report'])
        self.assertEqual(len(flagged.source_report), 2)

        env2 = make_environ(body=body, content_type=content_type)
        env2['bottle.source_report'] = True
        request2 = BaseRequest(env2)
        report2 = request2.source_report
        self.assertIsInstance(report2, SourceReport)
        self.assertEqual(len(report2.for_name('a')), 2)

        shared = SourceReport()
        env3 = make_environ(body=body, content_type=content_type)
        env3['bottle.source_report'] = shared
        request3 = BaseRequest(env3)
        self.assertIs(request3.source_report, shared)
        self.assertEqual(len(shared), 2)

    def test_on_demand_report_after_plain_access_is_complete(self):
        body = b'a=same&a=same'
        env = make_environ(body=body,
                           content_type='application/x-www-form-urlencoded')
        request = BaseRequest(env)
        self.assertEqual(request.forms.getall('a'), ['same', 'same'])
        report = request.source_report
        records = report.for_name('a')
        self.assertEqual(len(records), 2)
        self.assertEqual([r.index for r in records], [0, 1])
        self.assertIs(request.source_report, report)
        self.assertIs(request.get_source_report(), report)
        self.assertIs(request.source_report(), report)

    def test_report_disabled_by_default_keeps_dicts_plain(self):
        body = b'a=1'
        env = make_environ(body=body,
                           content_type='application/x-www-form-urlencoded')
        request = BaseRequest(env)
        self.assertIsNone(request.POST.source_report)
        self.assertEqual(request.forms['a'], '1')

    def test_report_works_inside_wsgi_application(self):
        app = bottle.Bottle()

        @app.post('/review')
        def review():
            report = bottle.request.source_report
            bottle.response.content_type = 'application/json'
            return report.to_json()

        secret = 'WSGI-DRILL-VALUE'
        body = ('doc=' + secret + '&doc=' + secret).encode('utf-8')
        env = make_environ(body=body,
                           content_type='application/x-www-form-urlencoded')
        env['PATH_INFO'] = '/review'
        status, response_body, _headers = call_wsgi(app, env)
        self.assertEqual(status, '200 OK')
        records = json.loads(response_body.decode('utf-8'))
        docs = [record for record in records if record['name'] == 'doc']
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0]['index'], 0)
        self.assertEqual(docs[1]['index'], 1)
        self.assertNotEqual(docs[0]['span'], docs[1]['span'])
        self.assertEqual(docs[0]['length'], docs[1]['length'])
        self.assertNotIn(secret, response_body.decode('utf-8'))


if __name__ == '__main__':
    unittest.main()
