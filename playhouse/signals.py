"""
Provide django-style hooks for model events.

In addition to the instance-level signals (``pre_save``, ``post_save``,
``pre_delete``, ``post_delete`` and ``pre_init``), this module exposes signals
for bulk writes.  A receiver can opt into commit-time delivery, in which case
it is routed through :meth:`Database.after_commit`; a companion
``on_rollback`` callable can be supplied to record an attempted-but-failed
operation.  See the signals documentation for details.
"""
import contextvars

from peewee import InterfaceError
from peewee import Model as _Model
from peewee import ModelDelete
from peewee import ModelInsert
from peewee import ModelUpdate
from peewee import classmethod_only


_suppress_bulk = contextvars.ContextVar('peewee_signals_suppress_bulk',
                                        default=False)


class Signal(object):
    def __init__(self, defer=False, after_commit=False, transactional=False,
                 commit=False):
        self._default_defer = (defer or after_commit or transactional or
                               commit)
        self._flush()

    def _flush(self):
        self._receivers = set()
        self._receiver_list = []

    def connect(self, receiver, name=None, sender=None, defer=None,
                after_commit=False, transactional=False, commit=False,
                on_rollback=None):
        name = name or receiver.__name__
        key = (name, sender)
        if defer is None:
            defer = self._default_defer
        defer = defer or after_commit or transactional or commit
        if key not in self._receivers:
            self._receivers.add(key)
            self._receiver_list.append(
                (name, receiver, sender, defer, on_rollback))
        else:
            raise ValueError('receiver named %s (for sender=%s) already '
                             'connected' % (name, sender or 'any'))

    def disconnect(self, receiver=None, name=None, sender=None):
        if receiver:
            name = name or receiver.__name__
        if not name:
            raise ValueError('a receiver or a name must be provided')

        key = (name, sender)
        if key not in self._receivers:
            raise ValueError('receiver named %s for sender=%s not found.' %
                             (name, sender or 'any'))

        self._receivers.remove(key)
        self._receiver_list = [(n, r, s, d, o)
                               for n, r, s, d, o in self._receiver_list
                               if (n, s) != key]

    def __call__(self, name=None, sender=None, **options):
        def decorator(fn):
            self.connect(fn, name, sender, **options)
            return fn
        return decorator

    def _matches(self, receiver_sender, sender, instance):
        if receiver_sender is None:
            return True
        if instance is not None:
            return isinstance(instance, receiver_sender)
        try:
            return issubclass(sender, receiver_sender)
        except TypeError:
            return False

    def _call(self, receiver, sender, instance, args, kwargs):
        if instance is None:
            return receiver(sender, *args, **kwargs)
        return receiver(sender, instance, *args, **kwargs)

    def _send(self, sender, instance, database, args, kwargs):
        responses = []
        for n, r, s, defer, on_rollback in self._receiver_list:
            if not self._matches(s, sender, instance):
                continue
            if defer and database is not None:
                def dispatch(receiver=r, rsender=sender, rinstance=instance,
                             rargs=args, rkwargs=kwargs):
                    return self._call(receiver, rsender, rinstance, rargs,
                                      rkwargs)
                database.after_commit(dispatch)
                if on_rollback is not None:
                    def failed(callback=on_rollback, rsender=sender,
                               rinstance=instance, rargs=args,
                               rkwargs=kwargs):
                        return self._call(callback, rsender, rinstance, rargs,
                                          rkwargs)
                    database.after_rollback(failed)
                responses.append((r, None))
            else:
                responses.append((r, self._call(r, sender, instance, args,
                                                 kwargs)))
        return responses

    @staticmethod
    def _database_for(obj):
        try:
            return obj._meta.get_database_instance()
        except (AttributeError, TypeError):
            return None

    def send(self, instance, *args, **kwargs):
        sender = type(instance)
        return self._send(sender, instance, self._database_for(instance),
                          args, kwargs)

    def send_model(self, model, *args, **kwargs):
        """Dispatch a bulk-write signal with ``model`` as the sender."""
        return self._send(model, None, self._database_for(model), args, kwargs)


pre_save = Signal()
post_save = Signal()
pre_delete = Signal()
post_delete = Signal()
pre_init = Signal()

pre_bulk_insert = Signal()
post_bulk_insert = Signal()
pre_bulk_update = Signal()
post_bulk_update = Signal()
pre_bulk_delete = Signal()
post_bulk_delete = Signal()

# Convenience aliases for the bulk-write signals.
pre_insert = pre_bulk_insert
post_insert = post_bulk_insert
pre_update = pre_bulk_update
post_update = post_bulk_update


class _SignalWriteQuery(object):
    _operation = None
    _bulk = True

    def execute(self, database=None):
        database = self._database if database is None else database
        if not database:
            raise InterfaceError('Query must be bound to a database in order '
                                 'to call "execute".')
        if self._bulk:
            pre = globals()['pre_bulk_%s' % self._operation]
            pre.send_model(self.model, self)
        result = super(_SignalWriteQuery, self).execute(database)
        if self._bulk:
            post = globals()['post_bulk_%s' % self._operation]
            post.send_model(self.model, self, result)
        return result


class _SignalInsert(_SignalWriteQuery, ModelInsert):
    _operation = 'insert'


class _SignalUpdate(_SignalWriteQuery, ModelUpdate):
    _operation = 'update'


class _SignalDelete(_SignalWriteQuery, ModelDelete):
    _operation = 'delete'


class Model(_Model):
    def __init__(self, *args, **kwargs):
        super(Model, self).__init__(*args, **kwargs)
        pre_init.send(self)

    @classmethod
    def insert(cls, __data=None, **insert):
        query = _SignalInsert(cls, cls._normalize_data(__data, insert))
        query._bulk = not _suppress_bulk.get()
        return query

    @classmethod
    def insert_many(cls, rows, fields=None):
        query = _SignalInsert(cls, insert=rows, columns=fields)
        query._bulk = True
        return query

    @classmethod
    def insert_from(cls, query, fields):
        columns = [getattr(cls, field) if isinstance(field, str)
                   else field for field in fields]
        signal_query = _SignalInsert(cls, insert=query, columns=columns)
        signal_query._bulk = True
        return signal_query

    @classmethod
    def update(cls, __data=None, **update):
        query = _SignalUpdate(cls, cls._normalize_data(__data, update))
        query._bulk = not _suppress_bulk.get()
        return query

    @classmethod_only
    def delete(cls):
        query = _SignalDelete(cls)
        query._bulk = not _suppress_bulk.get()
        return query

    def save(self, force_insert=False, only=None):
        pk_value = self._pk if self._meta.primary_key else True
        created = force_insert or not bool(pk_value)
        pre_save.send(self, created=created)
        token = _suppress_bulk.set(True)
        try:
            ret = super(Model, self).save(force_insert, only)
        finally:
            _suppress_bulk.reset(token)
        post_save.send(self, created=created)
        return ret

    def delete_instance(self, *args, **kwargs):
        pre_delete.send(self)
        token = _suppress_bulk.set(True)
        try:
            ret = super(Model, self).delete_instance(*args, **kwargs)
        finally:
            _suppress_bulk.reset(token)
        post_delete.send(self)
        return ret
