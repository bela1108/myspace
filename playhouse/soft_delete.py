"""
Optional soft-delete retention policy for peewee models.

Revoking a record hides its content from the public query view, while
related records carrying a statutory retention duty may still query a
*minimal identifier* (primary key, revocation timestamp and a content
digest) through the retained view.

The policy is implemented across three layers:

* query generation -- select() only exposes active rows and rewrites
  joins (including backref traversals and lazy foreign-key loads) so that
  revoked rows never leak into the public view;
* model relations -- revoke() / restore() use atomic compare-and-set
  updates so concurrent restores and revokes are safe, and direct writes
  to policy fields are rejected;
* transactions -- purge() performs ordinary cleanup inside a transaction
  but cannot erase rows belonging to a committed legal-hold chain (legal
  rows plus everything they reference, transitively).
"""
import datetime
import hashlib
import threading

from peewee import JOIN
from peewee import CharField
from peewee import DateTimeField
from peewee import Join
from peewee import Model
from peewee import ModelAlias
from peewee import ModelObjectCursorWrapper
from peewee import ModelSelect
from peewee import is_model


RETENTION_STANDARD = 'standard'
RETENTION_LEGAL = 'legal'
RETENTION_CLASSES = (RETENTION_STANDARD, RETENTION_LEGAL)


class RetentionError(Exception):
    """Raised when a write would violate the soft-delete retention policy."""


# Reentrancy flag letting save() route its internal UPDATE past the
# direct-write guard (save() itself already rejects dirty policy fields).
_policy_local = threading.local()


class RetainedObjectCursorWrapper(ModelObjectCursorWrapper):
    """Masks the content of revoked rows down to their minimal identifier."""
    def process_row(self, row):
        obj = super(RetainedObjectCursorWrapper, self).process_row(row)
        if isinstance(obj, SoftDeleteModel) and obj.revoked_at is not None:
            obj._apply_retention_mask()
        return obj


class RetentionSelect(ModelSelect):
    """ModelSelect that enforces the retention scope of the public view.

    In 'public' mode joins against other soft-delete models get an
    additional ON predicate excluding revoked rows, so revoked content
    cannot leak through joins, backrefs or filter() traversals.
    """
    def __init__(self, model, fields_or_models, is_default=False,
                 retention_mode='public'):
        self._retention_mode = retention_mode
        super(RetentionSelect, self).__init__(model, fields_or_models,
                                              is_default=is_default)

    def join(self, dest, join_type=JOIN.INNER, on=None, src=None, attr=None):
        # Note: join() is @Node.copy -- it returns a mutated clone.
        clone = super(RetentionSelect, self).join(dest, join_type, on, src,
                                                  attr)
        if clone._retention_mode != 'public' or join_type == JOIN.CROSS:
            return clone
        if is_model(dest):
            dest_model = dest
        elif isinstance(dest, ModelAlias):
            dest_model = dest.model
        else:
            return clone
        if (isinstance(dest_model, type) and
                issubclass(dest_model, SoftDeleteModel) and
                dest_model is not SoftDeleteModel):
            join_node = clone._from_list[-1]
            if isinstance(join_node, Join):
                predicate = dest.revoked_at.is_null(True)
                join_node._on = (predicate if join_node._on is None
                                 else (join_node._on & predicate))
        return clone

    def _get_model_cursor_wrapper(self, cursor):
        if (self._retention_mode == 'retained' and
                len(self._from_list) == 1 and not self._joins):
            return RetainedObjectCursorWrapper(cursor, self.model,
                                               self._returning, self.model)
        return super(RetentionSelect, self)._get_model_cursor_wrapper(cursor)


class SoftDeleteModel(Model):
    """Model base class adding an optional soft-delete retention policy.

    * revoked_at -- set when the record is revoked (soft-deleted).
    * retention -- 'standard' (purgeable) or 'legal' (statutory retention
      duty; protected from ordinary cleanup).
    * revoked_digest -- hash of the minimal identifier, computed at revoke
      time, exposed by the retained view in place of the content.

    Subclasses may set retention_identity to a tuple of field names that
    make up the minimal identifier digest (defaults to the primary key).
    """
    revoked_at = DateTimeField(null=True, index=True)
    retention = CharField(default=RETENTION_STANDARD, index=True,
                          choices=((RETENTION_STANDARD, 'standard'),
                                   (RETENTION_LEGAL, 'legal duty')))
    revoked_digest = CharField(null=True, max_length=64)

    retention_identity = None

    _policy_field_names = ('revoked_at', 'retention', 'revoked_digest')

    # -- query generation ------------------------------------------------

    @classmethod
    def _scoped_select(cls, mode, *fields):
        is_default = not fields
        if not fields:
            fields = cls._meta.sorted_fields
        query = RetentionSelect(cls, fields, is_default=is_default,
                                retention_mode=mode)
        if mode == 'public':
            query = query.where(cls.revoked_at.is_null(True))
        return query

    @classmethod
    def select(cls, *fields):
        """Public view: active rows only, joins filtered as well."""
        return cls._scoped_select('public', *fields)

    @classmethod
    def select_with_revoked(cls, *fields):
        """Unfiltered view (administration / audit): all rows, full data."""
        return cls._scoped_select('all', *fields)

    @classmethod
    def select_retained(cls):
        """Retained view: active rows in full, revoked rows masked down to
        their minimal identifier (pk, revoked_at, retention, digest)."""
        return cls._scoped_select('retained')

    @classmethod
    def get_with_revoked(cls, pk):
        return (cls.select_with_revoked()
                .where(cls._meta.primary_key == pk).get())

    # -- minimal identifier ----------------------------------------------

    @property
    def is_revoked(self):
        return self.revoked_at is not None

    @property
    def is_content_masked(self):
        return getattr(self, '_content_masked', False)

    def _identity_fields(self):
        if self.retention_identity is None:
            return (self._meta.primary_key,)
        return tuple(getattr(type(self), name) if isinstance(name, str)
                     else name for name in self.retention_identity)

    def _compute_digest(self):
        parts = [type(self).__name__]
        for field in self._identity_fields():
            parts.append(repr(getattr(self, field.name)))
        return hashlib.sha256('|'.join(parts).encode('utf-8')).hexdigest()

    def _apply_retention_mask(self):
        keep = set(self._policy_field_names)
        keep.add(self._meta.primary_key.name)
        for name in self.__data__:
            if name not in keep:
                self.__data__[name] = None
        self.__rel__.clear()
        self._dirty.clear()
        self._content_masked = True

    def minimal_identifier(self):
        """The only data a statutory-retention related record may see."""
        return {
            'model': type(self).__name__,
            'pk': self._pk,
            'revoked_at': self.revoked_at,
            'retention': self.retention,
            'digest': self.revoked_digest}

    # -- state transitions (atomic compare-and-set) ----------------------

    @classmethod
    def _policy_update(cls, data):
        # Internal escape hatch that bypasses the direct-write guard.
        return super(SoftDeleteModel, cls).update(data)

    def revoke(self, retention=None):
        """Hide this record's content. Returns True if this call performed
        the revocation (atomic: a concurrent restore/revoke cannot both
        win)."""
        if self._pk is None:
            raise RetentionError('cannot revoke an unsaved instance')
        now = datetime.datetime.now()
        data = {type(self).revoked_at: now,
                type(self).revoked_digest: self._compute_digest()}
        if retention is not None:
            if retention not in RETENTION_CLASSES:
                raise ValueError('unknown retention class: %r' % retention)
            data[type(self).retention] = retention
        n = (self._policy_update(data)
             .where(self._pk_expr(), type(self).revoked_at.is_null(True))
             .execute())
        if n:
            self.__data__.update((field.name, value)
                                 for field, value in data.items())
            self._dirty.difference_update(self._policy_field_names)
        return n == 1

    def restore(self):
        """Undo a revocation. Returns True if this call performed the
        restore; safe to run concurrently with revoke()/restore() from
        other connections -- exactly one transition wins."""
        if self._pk is None:
            raise RetentionError('cannot restore an unsaved instance')
        cls = type(self)
        n = (self._policy_update({cls.revoked_at: None,
                                  cls.revoked_digest: None})
             .where(self._pk_expr(), cls.revoked_at.is_null(False))
             .execute())
        if n:
            self.__data__.update(revoked_at=None, revoked_digest=None)
            self._dirty.difference_update(self._policy_field_names)
        return n == 1

    def place_legal_hold(self):
        """Mark the record as carrying a statutory retention duty. Once
        committed, neither it nor the chain it anchors can be purged."""
        return self._set_retention(RETENTION_LEGAL)

    def release_legal_hold(self):
        """Privileged, explicit release of a statutory retention duty."""
        return self._set_retention(RETENTION_STANDARD)

    def _set_retention(self, value):
        if self._pk is None:
            raise RetentionError('cannot change retention of an unsaved '
                                 'instance')
        n = (self._policy_update({type(self).retention: value})
             .where(self._pk_expr()).execute())
        if n:
            self.__data__['retention'] = value
            self._dirty.discard('retention')
        return n == 1

    # -- direct-write guards ---------------------------------------------

    @classmethod
    def update(cls, __data=None, **update):
        data = cls._normalize_data(__data, update)
        policy_fields = set(getattr(cls, name)
                            for name in cls._policy_field_names)
        offenders = policy_fields.intersection(data)
        if offenders and not getattr(_policy_local, 'in_save', False):
            names = ', '.join(sorted(field.name for field in offenders))
            raise RetentionError(
                'direct writes to retention policy field(s) [%s] are not '
                'allowed; use revoke(), restore() or place_legal_hold()'
                % names)
        return super(SoftDeleteModel, cls).update(__data, **update)

    @classmethod
    def delete(cls):
        raise RetentionError(
            'hard deletes are disabled for %s; use revoke() to hide '
            'content or purge() for policy-enforced cleanup'
            % cls.__name__)

    def delete_instance(self, recursive=False, delete_nullable=False):
        if recursive:
            raise RetentionError('recursive delete is not supported for '
                                 'soft-delete models; revoke related '
                                 'records explicitly')
        return 1 if self.revoke() else 0

    def save(self, force_insert=False, only=None):
        if getattr(self, '_content_masked', False):
            raise RetentionError('cannot save a masked retained-view '
                                 'instance')
        if not force_insert and self._pk is not None:
            if self._dirty.intersection(self._policy_field_names):
                raise RetentionError(
                    'retention policy fields may only be changed via '
                    'revoke(), restore() or place_legal_hold()')
        # Model.save() issues its internal UPDATE through self.update();
        # since the guard above has vetted the policy fields, let it pass.
        previous = getattr(_policy_local, 'in_save', False)
        _policy_local.in_save = True
        try:
            return super(SoftDeleteModel, self).save(
                force_insert=force_insert, only=only)
        finally:
            _policy_local.in_save = previous

    # -- policy-enforced cleanup -----------------------------------------

    @classmethod
    def _soft_delete_family(cls):
        """All soft-delete models bound to the same database."""
        database = cls._meta.database
        seen, stack = set(), [SoftDeleteModel]
        while stack:
            for sub in stack.pop().__subclasses__():
                if sub not in seen:
                    seen.add(sub)
                    stack.append(sub)
        return [model for model in seen
                if model._meta.database is database
                and model._meta.primary_key is not None
                and model.table_exists()]

    @classmethod
    def _legal_hold_closure(cls):
        """Map of model -> set of primary keys protected by the committed
        legal-hold chain: legal rows plus everything reachable from them
        by following foreign keys, transitively."""
        models = cls._soft_delete_family()
        protected = {}
        for model in models:
            rows = (model.select_with_revoked(model._meta.primary_key)
                    .where(model.retention == RETENTION_LEGAL).tuples())
            protected[model] = set(row[0] for row in rows)
        changed = True
        while changed:
            changed = False
            for model in models:
                if not protected[model]:
                    continue
                for fk, rel in model._meta.refs.items():
                    if rel not in protected:
                        continue
                    rows = (model.select_with_revoked(fk)
                            .where(model._meta.primary_key.in_(
                                list(protected[model])), fk.is_null(False))
                            .tuples())
                    new = set(row[0] for row in rows) - protected[rel]
                    if new:
                        protected[rel].update(new)
                        changed = True
        return protected

    @classmethod
    def purge(cls, where=None, dry_run=False):
        """Ordinary cleanup: hard-delete revoked, non-legal rows that are
        not protected by a committed legal-hold chain. Runs in a
        transaction; returns the number of rows deleted (or, with
        dry_run, the number that would be deleted)."""
        database = cls._meta.database
        with database.atomic():
            protected = cls._legal_hold_closure()[cls]
            predicate = (cls.revoked_at.is_null(False) &
                         (cls.retention != RETENTION_LEGAL))
            if protected:
                predicate &= cls._meta.primary_key.not_in(list(protected))
            if where is not None:
                predicate &= where
            if dry_run:
                return cls.select_with_revoked().where(predicate).count()
            return (super(SoftDeleteModel, cls).delete()
                    .where(predicate).execute())
