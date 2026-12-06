import copy
import datetime
import inspect
import itertools
import logging
import re
import time
import traceback
import uuid
import warnings

from collections import deque
from functools import partial
from functools import wraps

from huey import signals as S
from huey.constants import EmptyData
from huey.consumer import Consumer
from huey.exceptions import CancelExecution
from huey.exceptions import ConfigurationError
from huey.exceptions import RateLimitExceeded
from huey.exceptions import RETRYING_EXCEPTIONS
from huey.exceptions import ResultTimeout
from huey.exceptions import RetryTask
from huey.exceptions import ResultAccessDenied
from huey.exceptions import TaskException
from huey.exceptions import TaskLockedException
from huey.exceptions import TaskTimeout
from huey.registry import Registry
from huey.security import BODY
from huey.security import FAILURE
from huey.security import FailureCode
from huey.security import ResultGrant
from huey.security import ResultPolicy
from huey.security import TICKET
from huey.security import Ticket
from huey.serializer import Serializer
from huey.storage import BlackHoleStorage
from huey.storage import CySqliteStorage
from huey.storage import FileStorage
from huey.storage import MemoryStorage
from huey.storage import PostgresStorage
from huey.storage import PriorityRedisExpireStorage
from huey.storage import PriorityRedisStorage
from huey.storage import RedisExpireStorage
from huey.storage import RedisStorage
from huey.storage import SqliteStorage
from huey.utils import ChordConfig
from huey.utils import Error
from huey.utils import SKIPPED
from huey.utils import noop_context
from huey.utils import normalize_expire_time
from huey.utils import normalize_time
from huey.utils import utcnow


logger = logging.getLogger('huey')
_sentinel = object()


class Huey(object):
    """
    Huey executes tasks by exposing function decorators that cause the function
    call to be enqueued for execution by a separate consumer process.

    :param name: a name for the task queue, e.g. your application's name.
    :param bool results: whether to store task results.
    :param bool store_none: whether to store ``None`` in the result store.
    :param bool store_intermediate_errors: when a task fails but has retries
        remaining, store the intermediate exception in the result store and run
        any ``on_error`` handler. When ``False``, the error is withheld until
        the task's retries are exhausted. Defaults to ``True`` for backwards
        compatibility.
    :param bool utc: use UTC internally by converting from local time.
    :param bool immediate: useful for debugging; causes tasks to be executed
        synchronously in the application.
    :param Serializer serializer: serializer implementation for tasks and
        result data. The default implementation uses pickle.
    :param bool compression: compress tasks and result data (gzip by default).
    :param bool use_zlib: use zlib for compression instead of gzip.
    :param bool immediate_use_memory: automatically switch to a local in-memory
        storage backend when immediate-mode is enabled.
    :param storage_kwargs: arbitrary keyword arguments that will be passed to
        the storage backend for additional configuration.

    Example usage::

        from huey import RedisHuey

        # Create a huey instance.
        huey = RedisHuey('my-app')

        @huey.task()
        def add_numbers(a, b):
            return a + b

        @huey.periodic_task(crontab(minute='0', hour='2'))
        def nightly_report():
            generate_nightly_report()
    """
    storage_class = None

    def __init__(self, name='huey', results=True, store_none=False, utc=True,
                 immediate=False, serializer=None, compression=False,
                 use_zlib=False, immediate_use_memory=True, storage_class=None,
                 store_intermediate_errors=True, guard_results=False,
                 secure_results=False, result_policy=None, result_secret=None,
                 **storage_kwargs):

        self.name = name
        self.results = results
        self.store_none = store_none
        self.store_intermediate_errors = store_intermediate_errors
        self.guard_results = bool(guard_results or secure_results)
        if isinstance(result_policy, ResultPolicy):
            self._result_policy = result_policy
        else:
            self._result_policy = ResultPolicy(
                name, secret=result_secret)
        self.utc = utc
        self._immediate = immediate
        self.immediate_use_memory = immediate_use_memory
        if serializer is None:
            serializer = Serializer(compression, use_zlib=use_zlib)
        self.serializer = serializer

        # Initialize storage.
        self.storage_kwargs = storage_kwargs
        if storage_class is not None:
            self.storage_class = storage_class
        self.storage = self.create_storage()

        # Allow overriding the default TaskWrapper implementation.
        self.task_wrapper_class = self.get_task_wrapper_class()

        self._locks = set()
        self._pre_execute = {}
        self._post_execute = {}
        self._startup = {}
        self._shutdown = {}
        self._registry = Registry()
        self._signal = S.Signal()
        self._tasks_in_flight = set()
        self._timeout_handler = None  # This is consumer-specific.
        self._sealed_ids = set()
        self._public_failures = {}

    @property
    def result_policy(self):
        return self._result_policy

    def get_task_wrapper_class(self):
        return TaskWrapper

    def create_storage(self):
        # When using immediate mode, the default behavior is to use an
        # in-memory broker rather than a live one like Redis or Sqlite, however
        # this can be overridden by specifying "immediate_use_memory=False"
        # when initializing Huey.
        if self._immediate and self.immediate_use_memory:
            return self.get_immediate_storage()

        return self.get_storage(**self.storage_kwargs)

    def get_immediate_storage(self):
        return MemoryStorage(self.name)

    def get_storage(self, **kwargs):
        if self.storage_class is None:
            warnings.warn('storage_class not specified when initializing '
                          'huey, will default to RedisStorage.')
            Storage = RedisStorage
        else:
            Storage = self.storage_class
        return Storage(self.name, **kwargs)

    @property
    def immediate(self):
        return self._immediate

    @immediate.setter
    def immediate(self, value):
        if self._immediate != value:
            self._immediate = value
            # If we are using different storage engines for immediate-mode
            # versus normal mode, we need to recreate the storage engine.
            if self.immediate_use_memory:
                self.storage = self.create_storage()

    def create_consumer(self, **options):
        return Consumer(self, **options)

    def task(self, retries=0, retry_delay=0, retry_backoff=0, priority=None,
             context=False, name=None, expires=None, timeout=None, **kwargs):
        TaskWrapper = self.task_wrapper_class
        def decorator(func):
            return TaskWrapper(
                self,
                func.func if isinstance(func, TaskWrapper) else func,
                context=context,
                name=name,
                default_retries=retries,
                default_retry_delay=retry_delay,
                default_retry_backoff=retry_backoff,
                default_priority=priority,
                default_expires=expires,
                default_timeout=timeout,
                **kwargs)
        return decorator

    def periodic_task(self, validate_datetime, retries=0, retry_delay=0,
                      retry_backoff=0, priority=None, context=False, name=None,
                      expires=None, timeout=None, **kwargs):
        TaskWrapper = self.task_wrapper_class
        def decorator(func):
            def method_validate(self, timestamp):
                return validate_datetime(timestamp)

            return TaskWrapper(
                self,
                func.func if isinstance(func, TaskWrapper) else func,
                context=context,
                name=name,
                default_retries=retries,
                default_retry_delay=retry_delay,
                default_retry_backoff=retry_backoff,
                default_priority=priority,
                default_expires=expires,
                default_timeout=timeout,
                validate_datetime=method_validate,
                task_base=PeriodicTask,
                **kwargs)

        return decorator

    def context_task(self, obj, as_argument=False, **kwargs):
        def context_decorator(fn):
            @wraps(fn)
            def inner(*a, **k):
                with obj as ctx:
                    if as_argument:
                        return fn(ctx, *a, **k)
                    else:
                        return fn(*a, **k)
            return inner
        def task_decorator(func):
            return self.task(**kwargs)(context_decorator(func))
        return task_decorator

    def pre_execute(self, name=None):
        def decorator(fn):
            self._pre_execute[name or fn.__name__] = fn
            return fn
        return decorator

    def unregister_pre_execute(self, name):
        if not isinstance(name, str):
            # Assume we were given the function itself.
            name = name.__name__
        return self._pre_execute.pop(name, None) is not None

    def post_execute(self, name=None):
        def decorator(fn):
            self._post_execute[name or fn.__name__] = fn
            return fn
        return decorator

    def unregister_post_execute(self, name):
        if not isinstance(name, str):
            # Assume we were given the function itself.
            name = name.__name__
        return self._post_execute.pop(name, None) is not None

    def on_startup(self, name=None):
        def decorator(fn):
            self._startup[name or fn.__name__] = fn
            return fn
        return decorator

    def unregister_on_startup(self, name):
        if not isinstance(name, str):
            # Assume we were given the function itself.
            name = name.__name__
        return self._startup.pop(name, None) is not None

    def on_shutdown(self, name=None):
        def decorator(fn):
            self._shutdown[name or fn.__name__] = fn
            return fn
        return decorator

    def unregister_on_shutdown(self, name=None):
        if not isinstance(name, str):
            # Assume we were given the function itself.
            name = name.__name__
        return self._shutdown.pop(name, None) is not None

    def notify_interrupted_tasks(self):
        while self._tasks_in_flight:
            try:
                task = self._tasks_in_flight.pop()
            except KeyError:
                break  # Task might have raced and finished.
            self._emit(S.SIGNAL_INTERRUPTED, task)

    def signal(self, *signals):
        def decorator(fn):
            self._signal.connect(fn, *signals)
            return fn
        return decorator

    def disconnect_signal(self, receiver, *signals):
        self._signal.disconnect(receiver, *signals)

    def _emit(self, signal, task, *args, **kwargs):
        self._signal.send(signal, task, *args, **kwargs)

    def serialize_task(self, task):
        message = self._registry.create_message(task)
        return self.serializer.serialize(message)

    def deserialize_task(self, data):
        message = self.serializer.deserialize(data)
        return self._registry.create_task(message)

    def enqueue(self, task, purpose=None, case_id=None, result_scope=None,
                sealed=None, subject=None):
        if isinstance(task, group):
            return ResultGroup([self.enqueue(t) for t in task.tasks])
        elif isinstance(task, chord):
            return self._enqueue_chord(task)

        if purpose is not None:
            task.purpose = purpose
        if case_id is not None:
            task.case_id = case_id
        if result_scope is not None:
            task.result_scope = result_scope
        if sealed is not None:
            task.sealed = sealed
        if subject is not None:
            task.subject = subject

        # Mark locally-enqueued task instances. This proves to
        # issue_result_grant() that a task object originated in this queue;
        # a bare identifier or a look-alike task object does not qualify.
        task._queue_token = self._result_policy.secret
        if self._is_sealed_task(task):
            self._sealed_ids.add(task.id)

        # Resolve the expiration time when the task is enqueued.
        if task.expires:
            task.resolve_expires(self.utc)

        self._emit(S.SIGNAL_ENQUEUED, task)

        if self._immediate:
            self.execute(task)
        else:
            self.storage.enqueue(self.serialize_task(task), task.priority)

        if not self.results:
            return

        results = self._pipeline_results(task)
        return ResultGroup(results) if len(results) > 1 else results[0]

    def _enqueue_chord(self, chord_obj):
        cid = str(uuid.uuid4())
        size = len(chord_obj.tasks)
        results = []
        for i, task in enumerate(chord_obj.tasks):
            if isinstance(task, group):
                raise ValueError('cannot use `group` as a chord member - '
                                 'use .then() to convert to a `chord` first.')

            config = ChordConfig(cid, size, i, chord_obj.callback)
            results.append(self._enqueue_chord_member(task, config))

        if not size:
            callback = copy.copy(chord_obj.callback)
            callback.extend_data(([],))
            self.enqueue(callback)

        pipeline = self._pipeline_results(chord_obj.callback)
        return ChordResult(results, pipeline[0],
                           ResultGroup(pipeline) if len(pipeline) > 1 else None)

    def _enqueue_chord_member(self, task, config):
        if isinstance(task, chord):
            head = task.callback
        else:
            head = task

        tail = head
        while tail.on_complete is not None:
            tail = tail.on_complete
        tail.chord_config = config

        if isinstance(task, chord):
            self._enqueue_chord(task)
        else:
            self.enqueue(head)

        return self._result_for_task(tail)

    def _pipeline_results(self, task):
        results = []
        while task is not None:
            results.append(self._result_for_task(task))
            task = task.on_complete
        return results

    def _result_for_task(self, task, purpose=None, case_id=None, subject=None):
        purpose = purpose if purpose is not None else getattr(task, 'purpose', None)
        case_id = case_id if case_id is not None else getattr(task, 'case_id', None)
        grant = self._result_policy.issue(
            task.id, case_id=case_id, purpose='owner', scope=BODY,
            subject=subject)
        return Result(self, task, grant=grant, purpose=purpose,
                      case_id=case_id, subject=subject)

    def issue_result_grant(self, result_or_task, purpose=None, case_id=None,
                           scope=None, subject=None):
        """Issue an unforgeable grant for a local result.

        The queue uses this internally to authorize review/results access. A
        ticket identifier is not accepted as a substitute for a task or an
        already-issued grant.
        """
        if isinstance(result_or_task, Result):
            if not result_or_task._grant or not result_or_task._verify_grant(
                    result_or_task._grant, scope=BODY):
                raise ResultAccessDenied(
                    'cannot grant access from an unowned result handle',
                    result_id=result_or_task.id, purpose=purpose,
                    case_id=case_id, required_scope=BODY)
            result_id = result_or_task.id
            case_id = case_id if case_id is not None else result_or_task.case_id
        elif isinstance(result_or_task, Task):
            if getattr(result_or_task, '_queue_token', None) != \
                    self._result_policy.secret:
                raise ResultAccessDenied(
                    'cannot grant access from an unknown task instance',
                    result_id=result_or_task.id, purpose=purpose,
                    case_id=case_id, required_scope=BODY)
            result_id = result_or_task.id
            case_id = case_id if case_id is not None else result_or_task.case_id
        elif isinstance(result_or_task, str):
            raise ResultAccessDenied(
                'a ticket identifier is not a capability',
                result_id=result_or_task, purpose=purpose, case_id=case_id,
                required_scope=BODY)
        else:
            raise ResultAccessDenied(
                'unrecognized result handle', purpose=purpose,
                case_id=case_id, required_scope=BODY)
        case_ok = (case_id is None or case_id ==
                   (result_or_task.case_id if isinstance(
                       result_or_task, (Result, Task)) else None))
        effective_scope = self._result_policy.scope_for(
            purpose=purpose, scope=scope, case_ok=case_ok)
        return self._result_policy.issue(
            result_id, case_id=case_id, purpose=purpose,
            scope=effective_scope, subject=subject)

    grant_result = issue_result_grant

    def check_result_purpose(self, result, purpose=None, case_id=None,
                             grant=None, scope=None):
        if not isinstance(result, Result):
            if isinstance(result, str):
                result = Result(
                    self, Task(id=result, sealed=result in self._sealed_ids),
                    grant=grant, purpose=purpose, case_id=case_id)
            else:
                result = self._result_for_task(result)
        return result.check_purpose(purpose=purpose, case_id=case_id,
                                    grant=grant, scope=scope)

    authorize_result = check_result_purpose

    def _failure_key(self, task_id):
        return '%s:failure:%s' % (self.name, task_id)

    def _is_sealed_task(self, task):
        return bool(self.guard_results or getattr(task, 'sealed', False) or
                    getattr(task, 'case_id', None) or
                    getattr(task, 'purpose', None) or
                    getattr(task, 'result_scope', None))

    def dequeue(self):
        data = self.storage.dequeue()
        if data is not None:
            return self.deserialize_task(data)

    def put(self, key, data):
        return self.storage.put_data(key, self.serializer.serialize(data))

    def put_result(self, key, data):
        return self.storage.put_data(key, self.serializer.serialize(data),
                                     is_result=True)

    def put_if_empty(self, key, data, ttl=None):
        return self.storage.put_if_empty(key, self.serializer.serialize(data),
                                         ttl)

    def _is_sealed_result_id(self, key):
        return isinstance(key, str) and key in self._sealed_ids

    def _check_storage_grant(self, key, grant=None):
        if not self._is_sealed_result_id(key):
            return True
        if isinstance(grant, ResultGrant) and self._result_policy.verify(
                grant, result_id=key, scope=BODY, require_case=False):
            return True
        raise ResultAccessDenied(
            'no body grant for sealed result %s' % key, result_id=key,
            required_scope=BODY)

    def get_raw(self, key, peek=False, grant=None):
        self._check_storage_grant(key, grant)
        if peek:
            return self.storage.peek_data(key)
        else:
            return self.storage.pop_data(key)

    def get(self, key, peek=False, grant=None):
        data = self.get_raw(key, peek, grant=grant)
        if data is not EmptyData:
            return self.serializer.deserialize(data)

    def delete(self, key):
        return self.storage.delete_data(key)

    def _timeout_context(self, task):
        if not task.timeout or self._timeout_handler is None:
            return noop_context()

        return self._timeout_handler(task.timeout)

    def _get_timestamp(self):
        return (utcnow() if self.utc else
                datetime.datetime.now())

    def execute(self, task, timestamp=None):
        if timestamp is None:
            timestamp = self._get_timestamp()

        if not self.ready_to_run(task, timestamp):
            self.add_schedule(task)
        elif self.is_revoked(task, timestamp, False):
            logger.warning('Task %s was revoked, not executing', task)
            self._emit(S.SIGNAL_REVOKED, task)
            self._abort_chord_member(task, SKIPPED)
        elif task.expires_resolved and task.expires_resolved < timestamp:
            logger.info('Task %s expired, not executing.', task)
            self._emit(S.SIGNAL_EXPIRED, task)
            self._abort_chord_member(task, SKIPPED)
        else:
            logger.info('Executing %s', task)
            self._emit(S.SIGNAL_EXECUTING, task)
            return self._execute(task, timestamp)

    def _execute(self, task, timestamp):
        if self._is_sealed_task(task):
            self._sealed_ids.add(task.id)
        if self._pre_execute:
            try:
                self._run_pre_execute(task)
            except CancelExecution:
                self._emit(S.SIGNAL_CANCELED, task)
                self._abort_chord_member(task, SKIPPED)
                return

        start = time.monotonic()
        exception = None
        retry_eta = None
        task_value = None

        if task.timeout:
            task._deadline = start + task.timeout

        try:
            self._tasks_in_flight.add(task)
            try:
                with self._timeout_context(task):
                    task_value = task.execute()
            finally:
                # notify_interrupted_tasks() may have already popped it.
                self._tasks_in_flight.discard(task)
                duration = time.monotonic() - start
        except TaskTimeout as exc:
            logger.warning('Task %s timed out after %ss.', task.id,
                           task.timeout)
            exception = exc
            self._emit(S.SIGNAL_TIMEOUT, task)
        except RateLimitExceeded as exc:
            delay = task.retry_delay or exc.delay
            if exc.retry or task.retries:
                logger.info('Task %s rate-limited on "%s", retrying in %s',
                            task.id, exc.key, delay)
                retry_eta = normalize_time(None, delay, self.utc)
                if exc.retry:
                    task.retries += 1
            else:
                logger.info('Task %s rate-limited on "%s"', task.id, exc.key)
            exception = exc
            self._emit(S.SIGNAL_RATE_LIMITED, task)
        except TaskLockedException as exc:
            logger.warning('Task %s not run, %s.', task.id, exc)
            exception = exc
            self._emit(S.SIGNAL_LOCKED, task)
        except RetryTask as exc:
            logger.info('Task %s raised RetryTask, retrying.', task.id)
            task.retries += 1
            if exc.eta or exc.delay is not None:
                retry_eta = normalize_time(exc.eta, exc.delay, self.utc)
            exception = exc
        except CancelExecution as exc:
            if exc.retry or (exc.retry is None and task.retries):
                task.retries = max(task.retries, 1)
                msg = '(task will be retried)'
            else:
                task.retries = 0
                msg = '(aborted, will not be retried)'
            logger.warning('Task %s raised CancelExecution %s.', task.id, msg)
            self._emit(S.SIGNAL_CANCELED, task)
            exception = exc
        except KeyboardInterrupt:
            logger.warning('Received exit signal, %s did not finish.', task.id)
            self._emit(S.SIGNAL_INTERRUPTED, task)
            return
        except Exception as exc:
            logger.exception('Unhandled exception in task %s.', task.id)
            exception = exc
            self._emit(S.SIGNAL_ERROR, task, exc)
        else:
            logger.info('%s executed in %0.3fs', task, duration)

        # Clear the flag if this instance of the task was revoked after it
        # began executing. Expiring storages implement pop_data as a peek.
        if not isinstance(task, PeriodicTask):
            self.delete(task.revoke_id)

        store = self.results and not isinstance(task, PeriodicTask)
        if exception is None:
            if store and (task_value is not None or self.store_none):
                self.put_result(task.id, task_value)
            self._public_failures.pop(task.id, None)
            self._run_post_execute(task, task_value, exception)
            self._emit(S.SIGNAL_COMPLETE, task)
            if task.on_complete:
                self._deliver_completion(task, task.on_complete, task_value)
                self.enqueue(task.on_complete)
            if task.chord_config is not None:
                self._check_chord(task.chord_config, task_value, task=task)
        else:
            final = not task.retries
            surface = final or (self.store_intermediate_errors and
                                not isinstance(exception, RETRYING_EXCEPTIONS))
            sealed = self._is_sealed_task(task)
            error = None
            if surface:
                public = self._public_failure(task, exception, final)
                self._public_failures[task.id] = public
                if sealed:
                    error = Error(self.build_public_error_result(
                        task, exception))
                else:
                    error = Error(self.build_error_result(task, exception))
                next_task = task if store else None
                # An intermediate retry error must not poison a sealed result
                # handle. Only final errors are stored as task results.
                if final or not sealed:
                    while next_task is not None:
                        if sealed and next_task is not task:
                            public = self._public_failure(task, exception,
                                                          final)
                            self.put_result(next_task.id, Error(
                                public.metadata))
                        else:
                            self.put_result(next_task.id, error)
                        next_task = (next_task.on_complete if final else None)
            self._run_post_execute(task, task_value, exception)
            if surface and task.on_error:
                # Copy, as on_error is shared across retries.
                handler = copy.copy(task.on_error)
                if sealed or self._is_failure_handler(handler):
                    payload = self._public_failure(task, exception, final)
                else:
                    payload = exception
                if not isinstance(payload, Exception):
                    payload = self._keyword_payload(
                        handler, payload,
                        ('code', 'failure_code', 'error', 'failure'))
                handler.extend_data(payload)
                self.enqueue(handler)
            if final:
                self._abort_chord_member(task, error)
            else:
                self._emit(S.SIGNAL_RETRYING, task)
                self._requeue_task(task, self._get_timestamp(), retry_eta)

        return task_value

    def _abort_chord_member(self, task, value):
        # The rest of the pipeline won't run, so report to its chord here.
        source = task
        while task is not None:
            if task.chord_config is not None:
                return self._check_chord(task.chord_config, value, source)
            task = task.on_complete

    def _check_chord(self, cc, value, task=None):
        chord_key = 'chord:%s' % cc.cid
        result_key = 'chord:%s:%s' % (cc.cid, cc.idx)
        self.put_result(result_key, value)

        if self.storage.incr(chord_key) == cc.size:
            self.storage.delete_counter(chord_key)

            # Expiring storages implement pop_data as a peek.
            results = []
            for idx in range(cc.size):
                key = 'chord:%s:%s' % (cc.cid, idx)
                results.append(self.get(key, peek=True))
                self.delete(key)

            callback = cc.callback
            if self._is_sealed_task(callback):
                case_ok = (task is not None and task.case_id is not None and
                           callback.case_id == task.case_id)
                scope = self.result_policy.scope_for(
                    purpose=callback.purpose, scope=callback.result_scope,
                    case_ok=case_ok)
                if scope == TICKET:
                    ticket_id = task.id if task is not None else None
                    case_id = task.case_id if task is not None else None
                    results = [Ticket(ticket_id, case_id, callback.purpose)]
                elif scope == FAILURE:
                    if task is None:
                        results = [FailureCode(final=True)]
                    else:
                        results = [self._public_failure(task, None, True)]
            callback.extend_data((results,))
            self.enqueue(callback)

    def _public_failure(self, task, exception=None, final=True):
        return self._result_policy.public_failure(
            task_id=getattr(task, 'id', None), exception=exception,
            retries=getattr(task, 'retries', 0),
            final=final, case_id=getattr(task, 'case_id', None))

    def _is_failure_handler(self, task):
        return self._result_policy.scope_for(
            purpose=getattr(task, 'purpose', None),
            scope=getattr(task, 'result_scope', None)) == FAILURE

    def _successor_scope(self, producer, successor):
        producer_case = getattr(producer, 'case_id', None)
        successor_case = getattr(successor, 'case_id', None)
        effective_case = (successor_case if successor_case is not None else
                          producer_case)
        case_ok = (producer_case is None or effective_case is None or
                   effective_case == producer_case)

        if not (self._is_sealed_task(producer) or
                self._is_sealed_task(successor)):
            return BODY

        if getattr(successor, 'purpose', None) is not None or \
                getattr(successor, 'result_scope', None) is not None:
            return self._result_policy.scope_for(
                purpose=getattr(successor, 'purpose', None),
                scope=getattr(successor, 'result_scope', None),
                case_ok=case_ok)
        return TICKET

    def _deliver_completion(self, producer, successor, task_value):
        scope = self._successor_scope(producer, successor)
        if scope == BODY:
            payload = task_value
        elif scope == TICKET:
            payload = Ticket(producer.id, getattr(producer, 'case_id', None),
                             getattr(successor, 'purpose', None))
        else:
            payload = self._public_failure(producer, None, True)

        if scope == TICKET:
            payload = self._keyword_payload(
                successor, payload,
                ('ticket', 'ticket_id', 'work_order', 'work_order_id'))
        elif scope == FAILURE:
            payload = self._keyword_payload(
                successor, payload,
                ('code', 'failure_code', 'error', 'failure'))
        elif not isinstance(payload, dict):
            payload = self._keyword_payload(
                successor, payload,
                ('result', 'value', 'finding', 'body', 'data'))
        successor.extend_data(payload)
        successor.parent_result_id = producer.id
        return payload

    def _keyword_payload(self, task, payload, names):
        func = getattr(task, 'original_func', None)
        if func is None:
            task_class = getattr(task, 'task_class', None)
            func = getattr(task_class, 'original_func', None) \
                    if task_class is not None else None
        if func is None:
            return payload
        try:
            params = inspect.signature(func).parameters
        except (TypeError, ValueError):
            return payload

        keyword_only = [name for name, param in params.items()
                        if name in names and param.kind == param.KEYWORD_ONLY]
        if keyword_only:
            return {keyword_only[0]: payload}

        positional = [param for param in params.values()
                      if param.kind in (param.POSITIONAL_ONLY,
                                        param.POSITIONAL_OR_KEYWORD)]
        has_var_kw = any(param.kind == param.VAR_KEYWORD
                         for param in params.values())
        if has_var_kw and not positional and names:
            return {names[0]: payload}
        return payload

    def _requeue_task(self, task, timestamp, retry_eta=None):
        task.retries -= 1
        logger.info('Requeueing %s, %s retries', task.id, task.retries)
        if retry_eta is not None:
            task.eta = retry_eta
            self.add_schedule(task)
        elif task.retry_delay:
            delay = datetime.timedelta(seconds=task.retry_delay)
            task.eta = timestamp + delay
            if task.retry_backoff:
                task.retry_delay *= task.retry_backoff
            self.add_schedule(task)
        else:
            self.enqueue(task)

    def _run_pre_execute(self, task):
        for name, callback in self._pre_execute.items():
            logger.debug('Pre-execute hook %s for %s.', name, task)
            try:
                callback(task)
            except CancelExecution:
                logger.warning('Task %s cancelled by %s (pre-execute).',
                               task, name)
                raise
            except Exception:
                logger.exception('Unhandled exception calling pre-execute '
                                 'hook %s for %s.', name, task)

    def _run_post_execute(self, task, task_value, exception):
        for name, callback in self._post_execute.items():
            logger.debug('Post-execute hook %s for %s.', name, task)
            try:
                callback(task, task_value, exception)
            except Exception:
                logger.exception('Unhandled exception calling post-execute '
                                 'hook %s for %s.', name, task)

    def build_public_error_result(self, task, exception):
        failure = self._public_failure(task, exception, True)
        return {
            'error': failure.code,
            'code': failure.code,
            'retries': task.retries,
            'task_id': task.id,
            'public': True,
        }

    def build_error_result(self, task, exception):
        tb = ''.join(traceback.format_exception(
            type(exception), exception, exception.__traceback__))
        if isinstance(exception, TaskException):
            error = exception.metadata.get('error') or repr(exception)
        else:
            error = repr(exception)

        return {
            'error': error,
            'retries': task.retries,
            'traceback': tb,
            'task_id': task.id,
        }

    def _task_key(self, task_class, key):
        if isinstance(task_class, TaskWrapper):
            task_class = task_class.task_class
        return ':'.join((key, self._registry.task_to_string(task_class)))

    def revoke_all(self, task_class, revoke_until=None, revoke_once=False):
        if revoke_until is not None:
            revoke_until = normalize_time(revoke_until, utc=self.utc)
        self.put(self._task_key(task_class, 'rt'), (revoke_until, revoke_once))

    def restore_all(self, task_class):
        return self.delete(self._task_key(task_class, 'rt'))

    def revoke(self, task, revoke_until=None, revoke_once=False):
        if revoke_until is not None:
            revoke_until = normalize_time(revoke_until, utc=self.utc)
        self.put(task.revoke_id, (revoke_until, revoke_once))

    def restore(self, task):
        # Return value indicates whether the task was in fact revoked.
        return self.delete(task.revoke_id)

    def revoke_by_id(self, id, revoke_until=None, revoke_once=False):
        return self.revoke(Task(id=id), revoke_until, revoke_once)

    def restore_by_id(self, id):
        return self.restore(Task(id=id))

    def _check_revoked(self, data, timestamp=None, peek=True):
        """
        Given raw revocation data, returns a 2-tuple indicating:

        1. Is task revoked?
        2. Should task be restored?
        """
        if data is EmptyData:
            return False, False

        revoke_until, revoke_once = self.serializer.deserialize(data)
        if revoke_until is not None and timestamp is None:
            timestamp = self._get_timestamp()

        if revoke_once:
            # This task *was* revoked for one run, but now it should be
            # restored to normal execution (unless we are just peeking).
            return True, not peek
        elif revoke_until is not None and revoke_until <= timestamp:
            # Task is no longer revoked and can be restored.
            return False, not peek
        else:
            # Task is still revoked. Do not restore.
            return True, False

    def _revoke_keys(self, task):
        if isinstance(task, TaskWrapper) or inspect.isclass(task):
            return [self._task_key(task, 'rt')]
        if isinstance(task, Result):
            task = task.task
        if isinstance(task, Task):
            return [task.revoke_id, self._task_key(type(task), 'rt')]
        return [Task(id=task).revoke_id]

    def is_revoked(self, task, timestamp=None, peek=True):
        keys = self._revoke_keys(task)
        data = self.storage.peek_many(keys)
        for key in keys:
            revoked, restore = self._check_revoked(
                data.get(key, EmptyData), timestamp, peek)
            if restore:
                self.delete(key)
            if revoked:
                return True
        return False

    def add_schedule(self, task):
        data = self.serialize_task(task)
        eta = task.eta or datetime.datetime.fromtimestamp(0)
        self.storage.add_to_schedule(data, eta)
        logger.info('Added task %s to schedule, eta %s', task.id, eta)
        self._emit(S.SIGNAL_SCHEDULED, task)

    def read_schedule(self, timestamp=None):
        if timestamp is None:
            timestamp = self._get_timestamp()
        return self._deserialize_all(self.storage.read_schedule(timestamp))

    def _deserialize_all(self, messages):
        accum = []
        for msg in messages:
            try:
                accum.append(self.deserialize_task(msg))
            except Exception:
                logger.exception('Unable to deserialize task.')
        return accum

    def read_periodic(self, timestamp):
        if timestamp is None:
            timestamp = self._get_timestamp()
        return [task for task in self._registry.periodic_tasks
                if task.validate_datetime(timestamp)]

    def ready_to_run(self, task, timestamp=None):
        if timestamp is None:
            timestamp = self._get_timestamp()
        return task.eta is None or task.eta <= timestamp

    def pending(self, limit=None):
        return self._deserialize_all(self.storage.enqueued_items(limit))

    def pending_count(self):
        return self.storage.queue_size()

    def scheduled(self, limit=None):
        return self._deserialize_all(self.storage.scheduled_items(limit))

    def scheduled_count(self):
        return self.storage.schedule_size()

    def all_results(self):
        return self.storage.result_items()

    def result_count(self):
        return self.storage.result_store_size()

    def __bool__(self):
        return True

    def __len__(self):
        return self.pending_count()

    def flush(self):
        self.storage.flush_all()

    def lock_task(self, lock_name, ttl=None):
        return TaskLock(self, lock_name, ttl)

    def is_locked(self, lock_name):
        return TaskLock(self, lock_name).is_locked()

    def flush_locks(self, *names):
        flushed = set()
        locks = self._locks
        if names:
            lock_template = '%s.lock.%%s' % self.name
            named_locks = (lock_template % name.strip() for name in names)
            locks = itertools.chain(locks, named_locks)

        for lock_key in locks:
            if self.delete(lock_key):
                flushed.add(lock_key.split('.lock.', 1)[-1])

        return flushed

    def rate_limit(self, name, limit, per, retry=True):
        return RateLimit(self, name, limit, per, retry=retry)

    def _result_handle(self, task):
        return self._result_for_task(task)

    def result(self, id, blocking=False, timeout=None, backoff=1.15,
               max_delay=1.0, revoke_on_timeout=False, preserve=False,
               purpose=None, case_id=None, grant=None, scope=None):
        sealed = id in self._sealed_ids
        task_result = Result(self, Task(id=id, case_id=case_id, sealed=sealed),
                             grant=grant, purpose=purpose, case_id=case_id)
        return task_result.get(
            blocking=blocking,
            timeout=timeout,
            backoff=backoff,
            max_delay=max_delay,
            revoke_on_timeout=revoke_on_timeout,
            preserve=preserve,
            purpose=purpose,
            case_id=case_id,
            grant=grant,
            scope=scope)


class Task(object):
    default_expires = None
    default_priority = None
    default_retries = 0
    default_retry_delay = 0
    default_retry_backoff = 0
    default_timeout = None
    default_case_id = None
    default_purpose = None
    default_result_scope = None
    default_sealed = None
    default_subject = None

    def __init__(self, args=None, kwargs=None, id=None, eta=None, retries=None,
                 retry_delay=None, priority=None, expires=None,
                 on_complete=None, on_error=None, expires_resolved=None,
                 timeout=None, chord_config=None, retry_backoff=None,
                 case_id=None, purpose=None, result_scope=None, sealed=None,
                 subject=None):
        self.name = type(self).__name__
        self.args = () if args is None else args
        self.kwargs = {} if kwargs is None else kwargs
        self.id = id or self.create_id()
        self.revoke_id = 'r:%s' % self.id
        self.eta = eta
        self.retries = retries if retries is not None else self.default_retries
        self.retry_delay = retry_delay if retry_delay is not None else \
                self.default_retry_delay
        self.retry_backoff = retry_backoff if retry_backoff is not None else \
                self.default_retry_backoff
        self.priority = priority if priority is not None else \
                self.default_priority
        self.expires = expires if expires is not None else self.default_expires
        self.expires_resolved = expires_resolved
        self.timeout = timeout if timeout is not None else self.default_timeout
        self.chord_config = chord_config
        self._deadline = None

        self.case_id = case_id if case_id is not None else \
                self._class_setting('case_id')
        self.purpose = purpose if purpose is not None else \
                self._class_setting('purpose')
        self.result_scope = result_scope if result_scope is not None else \
                self._class_setting('result_scope')
        self.sealed = sealed if sealed is not None else \
                self._class_setting('sealed')
        self.subject = subject if subject is not None else \
                self._class_setting('subject')

        self.on_complete = on_complete
        self.on_error = on_error

    def _class_setting(self, name):
        default = getattr(type(self), 'default_%s' % name, None)
        if default is not None:
            return default
        for alias in _CLASS_SETTING_ALIASES.get(name, (name,)):
            if alias in type(self).__dict__:
                return type(self).__dict__[alias]
        return None

    @property
    def data(self):
        return (self.args, self.kwargs)

    def __repr__(self):
        rep = '%s.%s: %s' % (self.__module__, self.name, self.id)
        if self.eta:
            rep += ' @%s' % self.eta
        if self.expires:
            if self.expires_resolved and self.expires != self.expires_resolved:
                rep += ' exp=%s (%s)' % (self.expires, self.expires_resolved)
            else:
                rep += ' exp=%s' % self.expires
        if self.priority:
            rep += ' p=%s' % self.priority
        if self.retries:
            rep += ' %s retries' % self.retries
        if self.timeout:
            rep += ' timeout=%s' % self.timeout
        if self.on_complete:
            rep += ' -> %s' % self.on_complete
        if self.on_error:
            rep += ', on error %s' % self.on_error
        if self.chord_config:
            rep += ', chord %s' % self.chord_config.cid
        if self.case_id:
            rep += ', case %s' % self.case_id
        if self.purpose:
            rep += ', purpose=%s' % self.purpose
        return rep

    def __hash__(self):
        return hash(self.id)

    def create_id(self):
        return str(uuid.uuid4())

    def resolve_expires(self, utc=True):
        if self.expires:
            self.expires_resolved = normalize_expire_time(self.expires, utc)
        return self.expires_resolved

    @property
    def time_remaining(self):
        if self._deadline:
            return max(0, self._deadline - time.monotonic())
        return float('inf')

    @property
    def is_timed_out(self):
        return self._deadline and time.monotonic() >= self._deadline

    def check_timeout(self):
        if self.is_timed_out:
            raise TaskTimeout('timeout %ss' % self.timeout)

    def extend_data(self, data):
        if data is None or data == ():
            return

        if isinstance(data, tuple):
            self.args += data
        elif isinstance(data, dict):
            # XXX: alternate would be self.kwargs.update(data), but this will
            # stomp on user-provided parameters.
            for key, value in data.items():
                self.kwargs.setdefault(key, value)
        else:
            self.args = self.args + (data,)

    def then(self, task, *args, **kwargs):
        options = _pop_result_options(task, kwargs)
        successor = _signature(task, args, kwargs)
        _apply_result_options(successor, options)
        if self.on_complete:
            tail = self.on_complete
            while tail.on_complete is not None:
                tail = tail.on_complete
            tail.on_complete = successor
        else:
            self.on_complete = successor
        return self

    def error(self, task, *args, **kwargs):
        options = _pop_result_options(task, kwargs, error=True)
        handler = _signature(task, args, kwargs)
        _apply_result_options(handler, options, error=True)
        if self.on_error:
            tail = self.on_error
            while tail.on_error is not None:
                tail = tail.on_error
            tail.on_error = handler
        else:
            self.on_error = handler
        return self

    def execute(self):
        # Implementation provided by subclass, see: TaskWrapper.create_task().
        raise NotImplementedError

    def __eq__(self, rhs):
        if not isinstance(rhs, Task):
            return False

        return (
            self.id == rhs.id and
            self.eta == rhs.eta and
            type(self) == type(rhs))


def _signature(task, args=(), kwargs=None):
    if not isinstance(task, Task):
        return task.s(*args, **(kwargs or {}))
    if args: task.extend_data(args)
    if kwargs: task.extend_data(kwargs)
    return task


_RESULT_OPTION_ALIASES = (
    ('purpose', ('_purpose', 'result_purpose', '_result_purpose')),
    ('case_id', ('_case_id', 'result_case_id', '_case')),
    ('result_scope', ('_scope', 'result_scope', '_result_scope')),
    ('sealed', ('_sealed',)),
    ('subject', ('_subject',)),
)

_CLASS_SETTING_ALIASES = {
    'case_id': ('case_id', 'case', 'case_key', 'tenant'),
    'purpose': ('purpose', 'access_purpose', 'role'),
    'result_scope': ('result_scope', 'scope', 'access_scope'),
    'sealed': ('sealed', 'sealed_result'),
    'subject': ('subject', 'principal'),
}


def _task_accepts_kwarg(task, name):
    func = getattr(task, 'original_func', None)
    task_class = getattr(task, 'task_class', None)
    if func is None and task_class is not None:
        func = getattr(task_class, 'original_func', None)
    if func is None and not isinstance(task, Task):
        return None
    if func is None:
        return False
    try:
        params = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return None
    return (name in params or any(p.kind == p.VAR_KEYWORD
                                  for p in params.values()))


def _pop_result_options(task, kwargs, error=False):
    options = {}
    for canonical, aliases in _RESULT_OPTION_ALIASES:
        for alias in aliases:
            if alias in kwargs:
                value = kwargs.pop(alias)
                if value is not None:
                    options[canonical] = value
                break

    # Also accept the natural names when they are not part of the task
    # function's signature. This makes ``then(review, purpose='review')``
    # convenient without breaking tasks that legitimately use these names.
    natural_names = {
        'purpose': 'purpose', 'access_purpose': 'purpose',
        'role': 'purpose', 'audience': 'purpose',
        'case_id': 'case_id', 'case': 'case_id', 'case_key': 'case_id',
        'tenant': 'case_id',
        'result_scope': 'result_scope', 'scope': 'result_scope',
        'access_scope': 'result_scope',
        'sealed': 'sealed', 'sealed_result': 'sealed',
        'subject': 'subject', 'principal': 'subject',
    }
    for name, canonical in natural_names.items():
        if name not in kwargs:
            continue
        accepts = _task_accepts_kwarg(task, name)
        if accepts is False:
            options.setdefault(canonical, kwargs.pop(name))
        else:
            options.setdefault(canonical, kwargs[name])
    return options


def _apply_result_options(task, options, error=False):
    for name, value in options.items():
        if value is not None:
            setattr(task, name, value)
    return task


class PeriodicTask(Task):
    def validate_datetime(self, timestamp):
        return False


class TaskWrapper(object):
    task_base = Task

    def __init__(self, huey, func, context=False, name=None, task_base=None,
                 **settings):
        self.__doc__ = getattr(func, '__doc__', None)
        self.huey = huey
        self.func = func
        self.context = context
        self.name = name
        self.settings = settings
        if task_base is not None:
            self.task_base = task_base

        # Dynamically create task class and register with Huey instance.
        self.task_class = self.create_task(func, context, name, **settings)
        self.huey._registry.register(self.task_class)

    @property
    def retries(self):
        return self.task_class.default_retries

    @property
    def retry_delay(self):
        return self.task_class.default_retry_delay

    def unregister(self):
        return self.huey._registry.unregister(self.task_class)

    def create_task(self, func, context=False, name=None, **settings):
        if inspect.iscoroutinefunction(func):
            raise ConfigurationError(
                'huey does not support async functions. Wrap the coroutine '
                'with asyncio.run() in a regular function.')

        def execute(self):
            args, kwargs = self.data
            if self.context:
                # Copy, so a retry doesn't serialize the task into its kwargs.
                kwargs = dict(kwargs, task=self)
            return func(*args, **kwargs)

        attrs = {
            'context': context,
            'execute': execute,
            'original_func': staticmethod(func),
            '__module__': func.__module__,
            '__doc__': func.__doc__}
        attrs.update(settings)

        if not name:
            name = func.__name__

        return type(name, (self.task_base,), attrs)

    def is_revoked(self, timestamp=None, peek=True):
        return self.huey.is_revoked(self.task_class, timestamp, peek)

    def revoke(self, revoke_until=None, revoke_once=False):
        self.huey.revoke_all(self.task_class, revoke_until, revoke_once)

    def restore(self):
        return self.huey.restore_all(self.task_class)

    def schedule(self, args=None, kwargs=None, eta=None, delay=None,
                 priority=None, retries=None, retry_delay=None,
                 retry_backoff=None, expires=None, timeout=None, id=None):
        if eta is None and delay is None:
            if isinstance(args, (int, float)):
                delay = args
            elif isinstance(args, datetime.timedelta):
                delay = args.total_seconds()
            elif isinstance(args, datetime.datetime):
                eta = args
            else:
                raise ValueError('schedule() missing required eta= or delay=')
            args = None

        if kwargs is not None and not isinstance(kwargs, dict):
            raise ValueError('schedule() kwargs argument must be a dict.')

        eta = normalize_time(eta, delay, self.huey.utc)
        task = self.task_class(
            args or (),
            kwargs or {},
            id=id,
            eta=eta,
            retries=retries,
            retry_delay=retry_delay,
            retry_backoff=retry_backoff,
            priority=priority,
            expires=expires,
            timeout=timeout)
        return self.huey.enqueue(task)

    def _apply(self, it):
        return [self.s(*(i if isinstance(i, tuple) else (i,))) for i in it]

    def map(self, it):
        results = [self.huey.enqueue(t) for t in self._apply(it)]
        if self.huey.results:
            return ResultGroup(results)

    def __call__(self, *args, **kwargs):
        return self.huey.enqueue(self.s(*args, **kwargs))

    def call_local(self, *args, **kwargs):
        return self.func(*args, **kwargs)

    def s(self, *args, **kwargs):
        options = _pop_result_options(self, kwargs)
        eta = kwargs.pop('eta', None)
        delay = kwargs.pop('delay', None)
        if delay is not None and isinstance(delay, datetime.timedelta):
            delay = delay.total_seconds()
        if eta is not None or delay is not None:
            eta = normalize_time(eta, delay, self.huey.utc)

        return self.task_class(args, kwargs,
                               id=kwargs.pop('id', None),
                               eta=eta,
                               retries=kwargs.pop('retries', None),
                               retry_delay=kwargs.pop('retry_delay', None),
                               retry_backoff=kwargs.pop('retry_backoff', None),
                               priority=kwargs.pop('priority', None),
                               expires=kwargs.pop('expires', None),
                               timeout=kwargs.pop('timeout', None),
                               case_id=options.get('case_id'),
                               purpose=options.get('purpose'),
                               result_scope=options.get('result_scope'),
                               sealed=options.get('sealed'),
                               subject=options.get('subject'))


class TaskLock(object):
    """
    Utilize the Storage key/value APIs to implement simple locking. For more
    details see :py:meth:`Huey.lock_task`.
    """
    def __init__(self, huey, name, ttl=None):
        self._huey = huey
        self._name = name
        self._ttl = ttl
        self._key = '%s.lock.%s' % (self._huey.name, self._name)
        self._huey._locks.add(self._key)

    def is_locked(self):
        return self._huey.storage.has_data_for_key(self._key)
    locked = is_locked

    def __call__(self, fn):
        @wraps(fn)
        def inner(*args, **kwargs):
            with self:
                return fn(*args, **kwargs)
        return inner

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._huey.delete(self._key)

    def acquire(self):
        if not self._huey.put_if_empty(self._key, '1', self._ttl):
            raise TaskLockedException('unable to acquire lock %s' % self._name)
        return True

    def clear(self):
        return self._huey.delete(self._key)
    release = clear


class RateLimit(object):
    """
    Utilize the Storage API counter to implement fixed window rate-limit.
    """
    def __init__(self, huey, name, limit, per, retry=True):
        self._huey = huey
        self._name = name
        self._limit = limit
        self._per = per
        self._retry = retry
        self._counter_key = '%s.rl.%s' % (self._huey.name, self._name)
        self._window_key = '%s.rl.%s.w' % (self._huey.name, self._name)

    def _current_window(self, now):
        return int(now) // self._per

    def _time_until_reset(self, now):
        window_end = (self._current_window(now) + 1) * self._per
        return window_end - now

    def reset(self):
        self._huey.delete(self._window_key)
        self._huey.storage.delete_counter(self._counter_key)

    def acquire(self):
        now = time.time()
        window = self._current_window(now)

        stored = self._huey.get(self._window_key, peek=True)
        if stored != window:
            self._huey.storage.delete_counter(self._counter_key)
            self._huey.put(self._window_key, window)

        count = self._huey.storage.incr(self._counter_key)
        if count > self._limit:
            ttr = self._time_until_reset(now)
            raise RateLimitExceeded(self._name, ttr, retry=self._retry)

    def current_usage(self):
        return self._huey.storage.incr(self._counter_key, 0)

    def __call__(self, fn):
        @wraps(fn)
        def inner(*args, **kwargs):
            with self:
                return fn(*args, **kwargs)
        return inner

    def __enter__(self):
        self.acquire()

    def __exit__(self, exc_type, exc_val, exc_tb):
        pass


class group(object):
    def __init__(self, tasks):
        self.tasks = tasks

    def then(self, task, *args, **kwargs):
        options = _pop_result_options(task, kwargs)
        callback = _signature(task, args, kwargs)
        _apply_result_options(callback, options)
        return chord(self.tasks, callback)

    def error(self, *args, **kwargs):
        for task in self.tasks:
            task.error(*args, **kwargs)
        return self


class chord(object):
    def __init__(self, tasks, callback):
        self.tasks = tasks
        self.callback = _signature(callback)

    def then(self, task, *args, **kwargs):
        self.callback.then(task, *args, **kwargs)
        return self

    def error(self, task, *args, **kwargs):
        self.callback.error(task, *args, **kwargs)
        return self


class Result(object):
    """
    Wrapper around task result data. When a task is executed, an instance of
    ``Result`` is returned to provide access to the return value.

    To retrieve the task's result value, you can simply call the wrapper::

        @huey.task()
        def my_task(a, b):
            return a + b

        result = my_task(1, 2)

        # After a moment, when the consumer has executed the task and put
        # the result in the result storage, we can retrieve the value.
        print result()  # Prints 3

        # If you want to block until the result is ready, you can pass
        # blocking=True. We'll also specify a 4 second timeout so we don't
        # block forever if the consumer goes down:
        result2 = my_task(2, 3)
        print(result(blocking=True, timeout=4))
    """
    def __init__(self, huey, task, grant=None, purpose=None, case_id=None,
                 sealed=None, subject=None):
        self.huey = huey
        if isinstance(task, str):
            bare = True
            task = Task(id=task, case_id=case_id, purpose=purpose,
                        sealed=True if sealed is None else sealed,
                        subject=subject)
        else:
            bare = False
        self.task = task
        self.revoke_id = task.revoke_id
        self._result = EmptyData
        self._grant = grant
        self.bare = bare
        self.purpose = purpose if purpose is not None else \
                getattr(task, 'purpose', None)
        self.case_id = case_id if case_id is not None else \
                getattr(task, 'case_id', None)
        self.subject = subject if subject is not None else \
                getattr(task, 'subject', None)

    def __repr__(self):
        return '<Result: task %s>' % self.id

    @property
    def id(self):
        return self.task.id

    def __call__(self, *args, **kwargs):
        return self.get(*args, **kwargs)

    def is_ready(self, purpose=None, case_id=None, grant=None, scope=None):
        try:
            value = self.get_raw_result(purpose=purpose, case_id=case_id,
                                        grant=grant, scope=scope)
        except ResultAccessDenied:
            return False
        return value is not None and value is not EmptyData

    @property
    def is_sealed(self):
        if getattr(self.huey, 'guard_results', False):
            return True
        return bool(getattr(self.task, 'sealed', False) or
                    self.case_id is not None or
                    self.purpose is not None or
                    getattr(self.task, 'result_scope', None) or
                    self.bare)

    sealed = is_sealed

    @property
    def ticket_id(self):
        return self.id

    @property
    def work_order_id(self):
        return self.id

    def _failure_key(self):
        key_factory = getattr(self.huey, '_failure_key', None)
        if key_factory is not None:
            return key_factory(self.id)
        return 'failure:%s' % self.id

    def _ticket(self):
        return Ticket(self.id, self.case_id, self.purpose)

    def ticket(self):
        return self._ticket()

    def receipt(self):
        return self._ticket()

    get_ticket = ticket

    def _read_public_failure(self, blocking=False, timeout=None, backoff=1.15,
                             max_delay=1.0):
        cached = getattr(self.huey, '_public_failures', {}).get(self.id)
        if cached is not None:
            return cached
        if blocking:
            # Wait for the task to finish, but never read the result key.
            self.huey.storage.wait_result(self.id, timeout, backoff, max_delay)
            cached = getattr(self.huey, '_public_failures', {}).get(self.id)
            if cached is not None:
                return cached
        key = self._failure_key()
        res = self.huey.get_raw(key, peek=True)
        if res is EmptyData:
            return None
        value = self.huey.serializer.deserialize(res)
        if isinstance(value, FailureCode):
            return value
        return None

    def public_failure(self, default=None):
        value = self._read_public_failure()
        if value is None:
            value = default or FailureCode(
                task_id=self.id, case_id=self.case_id,
                final=False)
        return value

    def _case_matches(self, case_id):
        task_case = getattr(self.task, 'case_id', None)
        requested = case_id if case_id is not None else self.case_id
        if task_case is None:
            return True
        if requested is None:
            return True
        return task_case == requested

    def _resolve_scope(self, purpose=None, scope=None, case_id=None):
        case_ok = self._case_matches(case_id)
        if purpose is None and scope is None:
            if self._grant is not None and self._verify_grant(
                    self._grant, scope=BODY, case_id=case_id):
                return BODY
            if not self.is_sealed:
                return BODY
            purpose = self.purpose
            if purpose is None:
                # No purpose was declared and no body capability is present:
                # fail closed rather than treating the identifier as access.
                return BODY
        return self.huey.result_policy.scope_for(
            purpose=purpose, scope=scope, case_ok=case_ok)

    def _verify_grant(self, grant, purpose=None, scope=None, case_id=None):
        return self.huey.result_policy.verify(
            grant, result_id=self.id, purpose=purpose, scope=scope,
            case_id=case_id, require_case=False)

    def _get(self, preserve=False):
        task_id = self.id
        if self._result is EmptyData:
            res = self.huey.get_raw(task_id, peek=preserve,
                                    grant=self._grant)

            if res is not EmptyData:
                self._result = self.huey.serializer.deserialize(res)
                return self._result
            else:
                return res
        else:
            return self._result

    def get_raw_result(self, blocking=False, timeout=None, backoff=1.15,
                       max_delay=1.0, revoke_on_timeout=False, preserve=False,
                       purpose=None, case_id=None, grant=None, scope=None):
        scope = self._resolve_scope(purpose, scope, case_id)

        if scope == TICKET:
            return self._ticket()
        elif scope == FAILURE:
            value = self._read_public_failure(
                blocking, timeout, backoff, max_delay)
            if value is not None:
                return value
            return FailureCode(task_id=self.id, case_id=self.case_id,
                               final=False)

        request_grant = grant if grant is not None else self._grant
        if self.is_sealed and not self._verify_grant(
                request_grant, purpose=None, scope=BODY, case_id=case_id):
            raise ResultAccessDenied(
                'no body grant for result %s (case=%s, purpose=%s)' % (
                    self.id, self.case_id, self.purpose),
                result_id=self.id, purpose=self.purpose,
                case_id=self.case_id, required_scope=BODY)

        res = self._get(preserve)
        if res is not EmptyData:
            return res
        elif not blocking:
            return

        if self.huey.storage.wait_result(self.id, timeout, backoff, max_delay):
            res = self._get(preserve)
            if res is not EmptyData:
                return res

        if revoke_on_timeout:
            self.revoke()
        raise ResultTimeout('timed out waiting for result')

    def get(self, blocking=False, timeout=None, backoff=1.15, max_delay=1.0,
            revoke_on_timeout=False, preserve=False, purpose=None,
            case_id=None, grant=None, scope=None):
        result = self.get_raw_result(blocking, timeout, backoff, max_delay,
                                     revoke_on_timeout, preserve,
                                     purpose=purpose, case_id=case_id,
                                     grant=grant, scope=scope)
        if result is not None and isinstance(result, Error):
            raise TaskException(result.metadata)
        return result

    def check_purpose(self, purpose=None, case_id=None, grant=None,
                      scope=None):
        scope = self._resolve_scope(purpose, scope, case_id)
        if scope == TICKET:
            return Ticket(self.id, case_id or self.case_id, purpose)
        if scope == FAILURE:
            return self.public_failure()
        if not self.is_sealed:
            return BODY
        request_grant = grant if grant is not None else self._grant
        if not self._verify_grant(request_grant, scope=BODY,
                                  case_id=case_id):
            raise ResultAccessDenied(
                'purpose check failed for result %s' % self.id,
                result_id=self.id, purpose=purpose, case_id=case_id,
                required_scope=BODY)
        return BODY

    verify_purpose = check_purpose
    validate_purpose = check_purpose

    def is_authorized(self, purpose=None, case_id=None, grant=None,
                      scope=None):
        requested = purpose if purpose is not None else self.purpose
        try:
            result = self.check_purpose(purpose, case_id, grant, scope)
        except ResultAccessDenied:
            return False
        if scope is None:
            normalized = str(requested or '').strip().lower()
            if normalized in self.huey.result_policy.body_purposes:
                return result == BODY
        return True

    def granted(self, purpose=None, case_id=None, scope=None, subject=None):
        """Return a new handle carrying a narrowed body grant."""
        grant = self.huey.issue_result_grant(
            self, purpose=purpose, case_id=case_id, scope=scope,
            subject=subject)
        return Result(self.huey, self.task, grant=grant, purpose=purpose,
                      case_id=case_id if case_id is not None else self.case_id,
                      subject=subject)

    for_purpose = granted
    with_purpose = granted
    authorize = granted

    def is_revoked(self):
        return self.huey.is_revoked(self.task, peek=True)

    def revoke(self, revoke_once=True):
        self.huey.revoke(self.task, revoke_once=revoke_once)

    def restore(self):
        return self.huey.restore(self.task)

    def reschedule(self, eta=None, delay=None, expires=None, priority=None,
                   preserve_pipeline=True):
        # Rescheduling works by revoking the currently-scheduled task (nothing
        # is done to check if the task has already run, however). Then the
        # original task's data is used to enqueue a new task with a new task ID
        # and execution_time.
        self.revoke()
        if eta is not None or delay is not None:
            eta = normalize_time(eta, delay, self.huey.utc)
        if preserve_pipeline:
            on_complete = self.task.on_complete
            on_error = self.task.on_error
        else:
            on_complete = on_error = None

        task = type(self.task)(
            self.task.args,
            self.task.kwargs,
            eta=eta,
            retries=self.task.retries,
            retry_delay=self.task.retry_delay,
            retry_backoff=self.task.retry_backoff,
            priority=priority if priority is not None else self.task.priority,
            expires=expires if expires is not None else self.task.expires,
            timeout=self.task.timeout,
            chord_config=self.task.chord_config,
            on_complete=on_complete,
            on_error=on_error,
            case_id=self.task.case_id,
            purpose=self.task.purpose,
            result_scope=self.task.result_scope,
            sealed=self.task.sealed,
            subject=self.task.subject)
        return self.huey.enqueue(task)

    def reset(self):
        self._result = EmptyData

ResultHandle = Result


class ResultGroup(object):
    def __init__(self, results):
        self._results = results

    def get(self, *args, **kwargs):
        return [result.get(*args, **kwargs) for result in self._results]
    __call__ = get

    def __getitem__(self, idx):
        return self._results[idx].get(True)
    def __iter__(self):
        return iter(self._results)
    def __len__(self):
        return len(self._results)
    def as_completed(self, backoff=1.15, max_delay=1.0):
        res = deque(self._results)
        delay = {r.id: 0. for r in res}
        while res:
            r = res.popleft()
            if delay[r.id]:
                time.sleep(delay[r.id])
            if r._get() is EmptyData:
                res.append(r)
                delay[r.id] = min((delay[r.id] or 0.1) * backoff, max_delay)
            else:
                yield r.get()


class ChordResult(object):
    def __init__(self, results, callback_result, pipeline=None):
        self.results = ResultGroup(results)
        self.callback = callback_result
        self.pipeline_results = pipeline

    def get(self, *args, **kwargs):
        return self.callback.get(*args, **kwargs)
    __call__ = get

    def reset(self):
        self.callback.reset()


dash_re = re.compile(r'(\d+)-(\d+)(?:/(\d+))?')
every_re = re.compile(r'\*\/(\d+)')


def crontab(minute='*', hour='*', day='*', month='*', day_of_week='*', strict=False):
    """
    Convert a "crontab"-style set of parameters into a test function that will
    return True when the given datetime matches the parameters set forth in
    the crontab.

    For day-of-week, 0=Sunday and 6=Saturday.

    Acceptable inputs:
    * = every distinct value
    */n = run every "n" times, i.e. hours='*/4' == 0, 4, 8, 12, 16, 20
    m-n = run every time m..n
    m,n = run on m and n

    The strict parameter will cause crontab to raise a ValueError if an input
    does not match a supported crontab input format. This provides backwards
    compatibility.
    """
    validation = (
        ('m', month, range(1, 13)),
        ('d', day, range(1, 32)),
        ('w', day_of_week, range(8)), # 0-6, but also 7 for Sunday.
        ('H', hour, range(24)),
        ('M', minute, range(60))
    )
    cron_settings = []

    for (date_str, value, acceptable) in validation:
        settings = set([])

        if isinstance(value, int):
            value = str(value)

        for piece in value.split(','):
            if piece == '*':
                settings.update(acceptable)
                continue

            if piece.isdigit():
                piece = int(piece)
                if piece not in acceptable:
                    raise ValueError('%d is not a valid input' % piece)
                elif date_str == 'w':
                    piece %= 7
                settings.add(piece)
                continue

            dash_match = dash_re.fullmatch(piece)
            if dash_match:
                lhs, rhs, step = dash_match.groups()
                lhs, rhs, step = int(lhs), int(rhs), int(step or 1)
                if lhs not in acceptable or rhs not in acceptable:
                    raise ValueError('%s is not a valid input' % piece)
                if lhs <= rhs:
                    values = list(range(lhs, rhs + 1))
                else:
                    hi = 6 if date_str == 'w' else acceptable[-1]
                    values = (list(range(lhs, hi + 1)) +
                              list(range(acceptable[0], rhs + 1)))
                values = values[::step]
                if date_str == 'w':
                    values = [v % 7 for v in values]
                settings.update(values)
                continue

            # Handle stuff like */3, */6.
            every_match = every_re.fullmatch(piece)
            if every_match:
                if date_str == 'w':
                    raise ValueError('Cannot perform this kind of matching'
                                     ' on day-of-week.')
                interval = int(every_match.groups()[0])
                settings.update(acceptable[::interval])
                continue

            # Older versions of Huey would, at this point, ignore the unmatched piece.
            if strict:
                raise ValueError('%s is not a valid input' % piece)

        if not settings:
            raise ValueError('%s matches no values' % value)
        cron_settings.append(sorted(list(settings)))

    def validate_date(timestamp):
        _, m, d, H, M, _, w, _, _ = timestamp.timetuple()

        # fix the weekday to be sunday=0
        w = (w + 1) % 7

        for (date_piece, selection) in zip((m, d, w, H, M), cron_settings):
            if date_piece not in selection:
                return False

        return True

    return validate_date


# Convenience helpers.
crontab.hourly = partial(crontab, minute='0')
crontab.daily = partial(crontab, minute='0', hour='0')


# Convenience wrappers for the various storage implementations.
class BlackHoleHuey(Huey):
    storage_class = BlackHoleStorage

class MemoryHuey(Huey):
    storage_class = MemoryStorage

class SqliteHuey(Huey):
    storage_class = SqliteStorage

class CySqliteHuey(Huey):
    storage_class = CySqliteStorage

class PostgresHuey(Huey):
    storage_class = PostgresStorage

class RedisHuey(Huey):
    storage_class = RedisStorage

class RedisExpireHuey(RedisHuey):
    storage_class = RedisExpireStorage

class PriorityRedisHuey(RedisHuey):
    storage_class = PriorityRedisStorage

class PriorityRedisExpireHuey(RedisHuey):
    storage_class = PriorityRedisExpireStorage

class FileHuey(Huey):
    storage_class = FileStorage
