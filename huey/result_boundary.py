import pickle
import traceback
import uuid

from huey.exceptions import TaskException


def qualified_name(cls):
    module = getattr(cls, '__module__', None)
    name = getattr(cls, '__qualname__', getattr(cls, '__name__', None))
    if module and name:
        return '%s.%s' % (module, name)
    return name or 'Exception'


def safe_traceback(exception):
    tb = getattr(exception, '__traceback__', None)
    if tb is None:
        return ''
    try:
        return ''.join(traceback.format_tb(tb))
    except Exception:
        return ''


def safe_error_metadata(task, exception, reason=None):
    error_type = qualified_name(type(exception))
    if reason is None:
        reason = getattr(exception, 'safe_reason', None)
    if not isinstance(reason, str):
        reason = error_type.rsplit('.', 1)[-1]

    return {
        'error': reason,
        'error_type': error_type,
        'task_id': getattr(task, 'id', None),
        'retries': getattr(task, 'retries', 0),
        'traceback': safe_traceback(exception),
    }


class ResultBoundary(object):
    """Explicit contract for values and failures leaving a task.

    A boundary is opt-in and attached to a task with
    ``@huey.task(result_boundary=...)``. It projects successful return values
    before they are stored, passed to downstream tasks, or returned to the
    caller. Failures are converted to a :class:`TaskException` containing only
    safe metadata, so an exception argument cannot carry restricted data into
    an error-handler message or the result store.

    The default boundary projects values unchanged but strips exception
    payloads. Subclasses can override :meth:`project` and :meth:`reason`.
    """
    def __init__(self, project=None, reason=None):
        if project is not None:
            self.project = project
        if reason is not None:
            self.reason = reason

    def project(self, value):
        return value

    def reason(self, exception):
        return getattr(exception, 'safe_reason', None)

    def failure(self, task, exception):
        try:
            reason = self.reason(exception)
        except Exception:
            reason = None
        return TaskException(safe_error_metadata(task, exception, reason))


def fallback_failure(task, exception):
    return TaskException(safe_error_metadata(task, exception))


# Boundaries inherited by a downstream pipeline stage normally travel in the
# child task message. Local callables cannot be pickled, but they can still be
# used in the same process (the common case for tests and immediate mode), so
# fall back to a process-local reference.
_boundary_refs = {}


class BoundaryReference(object):
    def __init__(self, token):
        self.token = token

    def __repr__(self):
        return '<BoundaryReference %s>' % self.token


def boundary_for_message(boundary):
    try:
        pickle.dumps(boundary)
    except Exception:
        token = 'boundary:%s' % uuid.uuid4().hex
        _boundary_refs[token] = boundary
        return BoundaryReference(token)
    return boundary


def resolve_boundary_reference(value):
    if isinstance(value, BoundaryReference):
        try:
            return _boundary_refs[value.token]
        except KeyError:
            raise ValueError('Result boundary reference %r is not available '
                             'in this process' % value.token)
    return value


# ``ResultContract`` is an alias for code that prefers the contract spelling.
ResultContract = ResultBoundary
