# -*- coding: utf-8 -*-
from __future__ import with_statement
import os

import bottle
import sys
import unittest
import wsgiref
import wsgiref.util
import wsgiref.validate
import warnings
import inspect

import mimetypes
import uuid

from bottle import tob, BytesIO


def warn(msg):
    sys.stderr.write('WARNING: %s\n' % msg.strip())


def tobs(data):
    ''' Transforms bytes or unicode into a byte stream. '''
    return BytesIO(tob(data))


class chdir(object):
    def __init__(self, dir):
        if os.path.isfile(dir):
            dir = os.path.dirname(dir)
        self.wd = os.path.abspath(dir)
        self.old = os.path.abspath('.')

    def __enter__(self):
        os.chdir(self.wd)

    def __exit__(self, exc_type, exc_val, tb):
        os.chdir(self.old)


class assertWarn(object):
    def __init__(self, text):
        self.searchtext = text

    def __call__(self, func):
        def wrapper(*a, **ka):
            with warnings.catch_warnings(record=True) as wr:
                warnings.simplefilter("always")
                out = func(*a, **ka)
            messages = [repr(w.message) for w in wr]
            for msg in messages:
                if self.searchtext in msg:
                    return out
            raise AssertionError("Could not find phrase %r in any warning messaged: %r" % (self.searchtext, messages))
        return wrapper

def api(introduced, deprecated=None, removed=None):
    current    = tuple(map(int, bottle.__version__.split('-')[0].split('.')))
    introduced = tuple(map(int, introduced.split('.')))
    deprecated = tuple(map(int, deprecated.split('.'))) if deprecated else (99,99)
    removed    = tuple(map(int, removed.split('.')))    if removed    else (99,100)
    assert introduced < deprecated < removed

    def decorator(func):
        if   current < introduced:
            return None
        elif current < deprecated:
            return func
        elif current < removed:
            func.__doc__ = '(deprecated) ' + (func.__doc__ or '')
            return assertWarn('DeprecationWarning')(func)
        else:
            return None
    return decorator


def wsgistr(s):
    return s.encode('utf8').decode('latin1')


def wsgi_call(app, path='/', method='GET', post='', env=None, crash=None):
    """Call a WSGI application directly and collect status, headers and body."""
    result = {'code': 0, 'status': 'error', 'header': {}, 'body': tob('')}

    def start_response(status, header, exc_info=None):
        if crash == "start_response":
            raise RuntimeError("Unittest requested crash in start_response")
        result['code'] = int(status.split()[0])
        result['status'] = status.split(None, 1)[-1]
        for name, value in header:
            name = name.title()
            if name in result['header']:
                result['header'][name] += ', ' + value
            else:
                result['header'][name] = value

    env = env if env else {}
    wsgiref.util.setup_testing_defaults(env)
    env['REQUEST_METHOD'] = wsgistr(method.upper().strip())
    env['PATH_INFO'] = wsgistr(path)
    env['QUERY_STRING'] = wsgistr('')
    if post:
        env['REQUEST_METHOD'] = 'POST'
        env['CONTENT_LENGTH'] = str(len(tob(post)))
        env['wsgi.input'].write(tob(post))
        env['wsgi.input'].seek(0)
    response = app(env, start_response)
    try:
        for part in response:
            try:
                result['body'] += part
            except TypeError:
                raise TypeError('WSGI app yielded non-byte object %s', type(part))
    finally:
        bottle._try_close(response)
    return result


def _response_headers(response):
    return dict((name, list(values)) for name, values in response._headers.items())


class ResponseHeaderAudit(object):
    """Record every HTTPResponse.apply() call made during a local WSGI test.

    The audit records the headers that existed before the rewrite, the headers
    after it, and the headers that were dropped or changed. This makes it
    possible to name the stage that lost privacy-relevant headers instead of
    only comparing the final WSGI response.
    """

    def __init__(self):
        self.events = []
        self._original_apply = None

    def __enter__(self):
        self._original_apply = bottle.HTTPResponse.apply

        def audit_apply(response, other):
            before = _response_headers(other)
            stage = self._stage(response)
            self._original_apply(response, other)
            after = _response_headers(other)
            dropped = sorted(name for name in before if name not in after)
            changed = sorted(name for name in before
                         if name in after and before[name] != after[name])
            self.events.append({
                'stage': stage,
                'response_type': type(response).__name__,
                'before': before,
                'after': after,
                'dropped': dropped,
                'changed': changed,
            })

        bottle.HTTPResponse.apply = audit_apply
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        bottle.HTTPResponse.apply = self._original_apply

    def _stage(self, response):
        frames = [frame.function for frame in inspect.stack()[2:8]]
        if '_cast' in frames:
            return 'return value conversion'
        if '_handle' in frames:
            if isinstance(response, bottle.HTTPError):
                return 'HTTPError handler'
            return 'route callback or plugin'
        return frames[0] if frames else 'unknown'

    def dropped_headers(self):
        return [(event['stage'], name)
                for event in self.events for name in event['dropped']]

    def report(self):
        lines = []
        for event in self.events:
            changes = []
            if event['dropped']:
                changes.append('dropped: %s' % ', '.join(event['dropped']))
            if event['changed']:
                changes.append('changed: %s' % ', '.join(event['changed']))
            lines.append('%s (%s) %s' % (
                event['stage'], event['response_type'],
                '; '.join(changes) if changes else 'headers merged'))
        return lines or ['no HTTPResponse.apply() rewrites']

class ServerTestBase(unittest.TestCase):
    def setUp(self):
        ''' Create a new Bottle app set it as default_app '''
        self.port = 8080
        self.host = 'localhost'
        self.app = bottle.app.push()
        self.wsgiapp = wsgiref.validate.validator(self.app)

    def urlopen(self, path, method='GET', post='', env=None, crash=None):
        return wsgi_call(self.wsgiapp, path, method, post, env, crash)

    def postmultipart(self, path, fields, files):
        env = multipart_environ(fields, files)
        return self.urlopen(path, method='POST', env=env)

    def tearDown(self):
        bottle.app.pop()

    def assertStatus(self, code, route='/', **kargs):
        self.assertEqual(code, self.urlopen(route, **kargs)['code'])

    def assertBody(self, body, route='/', **kargs):
        self.assertEqual(tob(body), self.urlopen(route, **kargs)['body'])

    def assertInBody(self, body, route='/', **kargs):
        result = self.urlopen(route, **kargs)['body']
        if tob(body) not in result:
            self.fail('The search pattern "%s" is not included in body:\n%s' % (body, result))

    def assertHeader(self, name, value, route='/', **kargs):
        self.assertEqual(value, self.urlopen(route, **kargs)['header'].get(name))

    def assertHeaderAny(self, name, route='/', **kargs):
        self.assertTrue(self.urlopen(route, **kargs)['header'].get(name, None))

    def assertInError(self, search, route='/', **kargs):
        bottle.request.environ['wsgi.errors'].errors.seek(0)
        err = bottle.request.environ['wsgi.errors'].errors.read()
        if search not in err:
            self.fail('The search pattern "%s" is not included in wsgi.error: %s' % (search, err))

def multipart_environ(fields, files):
    boundary = 'lowerUPPER-1234'
    env = {'REQUEST_METHOD':'POST',
           'CONTENT_TYPE':  'multipart/form-data; boundary='+boundary}
    wsgiref.util.setup_testing_defaults(env)
    boundary = '--' + boundary 
    body = ''
    for name, value in fields:
        body += boundary + '\r\n'
        body += 'Content-Disposition: form-data; name="%s"\r\n\r\n' % name
        body += value + '\r\n'
    for name, filename, content in files:
        mimetype = str(mimetypes.guess_type(filename)[0]) or 'application/octet-stream'
        body += boundary + '\r\n'
        body += 'Content-Disposition: file; name="%s"; filename="%s"\r\n' % \
             (name, filename)
        body += 'Content-Type: %s\r\n\r\n' % mimetype
        body += content + '\r\n'
    body += boundary + '--\r\n'
    if isinstance(body, str):
        body = body.encode('utf8')
    env['CONTENT_LENGTH'] = str(len(body))
    env['wsgi.input'].write(body)
    env['wsgi.input'].seek(0)
    return env
