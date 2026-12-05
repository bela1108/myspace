"""Retention planning driven by Peewee model metadata.

This module builds a retention plan for a set of expired rows and is able to
both *preview* the plan (a dry-run pre-check) and *apply* it inside a single
transaction.  Three distinct outcomes are supported:

* **delete** -- an expired row that nothing retained still needs is removed.
* **detach** -- a nullable foreign key that points at a row being deleted is
  set to ``NULL`` so the referencing row can be kept.
* **retain closure** -- every row frozen by a reviewer, plus every row still
  reachable through its (possibly cyclic) foreign keys, is preserved.

The plan is derived solely from model metadata (``Model._meta.refs`` /
``backrefs``), so callers never have to describe their schema by hand.
"""


def _row_key(row):
    """Stable identity of a persisted row."""
    return type(row), row._pk


def _is_frozen(row):
    """Default frozen predicate: a truthy ``frozen`` flag on the row."""
    return bool(getattr(row, 'frozen', False))


class RetentionConflict(Exception):
    """Raised when a retained row has a hard dependency on a deleted row.

    A non-nullable foreign key owned by a retained row points at a row the
    plan would have to delete.  Detaching is impossible for such a key, so the
    plan cannot be carried out without violating the retention closure.
    """

    def __init__(self, source, field, target):
        self.source = source
        self.field = field
        self.target = target
        super(RetentionConflict, self).__init__(
            'Retained row %r requires deleted row via non-nullable field %r'
            % (_row_key(source), field.name))


class RetentionPlan(object):
    """Pre-check and apply a retention schedule for expired rows.

    Args:
        database: the :class:`~peewee.Database` the models are bound to.
        expired: iterable of model instances that are past their retention
            period and therefore candidates for deletion.
        is_frozen: callable taking a row and returning ``True`` when the row
            is frozen by the review group and must never be removed.
        models: optional iterable of models limiting the universe that is
            scanned.  Defaults to every model reachable from the expired rows
            through the foreign-key metadata graph.
    """

    def __init__(self, database, expired, is_frozen=_is_frozen, models=None):
        self.database = database
        self.is_frozen = is_frozen
        self._expired_keys = {_row_key(row) for row in expired}
        if models is None:
            models = self._discover_models(row_type for row_type, _pk
                                           in self._expired_keys)
        self.models = list(models)

        # Populated by build().
        self.frozen = set()           # row keys explicitly frozen
        self.retain = set()           # frozen set + retained FK closure
        self.delete = set()           # row keys that will be removed
        self.detach = []              # (row key, fk field) set to NULL
        self.conflicts = []           # RetentionConflict objects
        self._rows = {}               # row key -> reloaded instance
        self._build()

    # ------------------------------------------------------------------ utils
    @staticmethod
    def _discover_models(seed_models):
        """Walk refs/backrefs metadata to collect every related model."""
        pending = list(seed_models)
        seen = set()
        while pending:
            model = pending.pop()
            if model in seen:
                continue
            seen.add(model)
            for related in model._meta.model_refs:
                if related not in seen:
                    pending.append(related)
            for related in model._meta.model_backrefs:
                if related not in seen:
                    pending.append(related)
        return seen

    def _load_all_rows(self):
        """Load every row of every in-scope table, keyed by (model, pk)."""
        rows = {}
        for model in self.models:
            for row in model.select():
                rows[_row_key(row)] = row
        return rows

    def _outgoing(self, row):
        """Yield (fk_field, target row key or None) for every outgoing FK."""
        for field in row._meta.refs:
            value = getattr(row, field.object_id_name)
            if value is None:
                target_key = None
            else:
                target_key = (field.rel_model, value)
            yield field, target_key

    def _incoming(self, rows):
        """Map target key -> list of (source row, fk_field) referencing it."""
        incoming = {}
        for key, row in rows.items():
            for field, target_key in self._outgoing(row):
                if target_key is not None:
                    incoming.setdefault(target_key, []).append((row, field))
        return incoming

    # ------------------------------------------------------------------ build
    def _build(self):
        rows = self._load_all_rows()
        self._rows = rows

        frozen = {key for key, row in rows.items() if self.is_frozen(row)}
        self.frozen = frozen

        incoming = self._incoming(rows)

        # Hard edges are non-nullable FKs (cannot be detached); soft edges are
        # nullable FKs (can be reset to NULL).  The retention closure is the
        # undirected connected component over hard edges that contains a frozen
        # row.  Walking both directions keeps both the objects a frozen row
        # depends on and the association rows reviewers must trace back to it,
        # including rows joined through cyclic hard edges.  Soft edges never
        # propagate retention because they can always be severed in phase 2.
        hard_neighbours = {key: set() for key in rows}
        for key, row in rows.items():
            for field, target_key in self._outgoing(row):
                if target_key is None or field.null:
                    continue
                hard_neighbours[key].add(target_key)
                hard_neighbours[target_key].add(key)

        retain = set()
        for root in frozen:
            if root in retain:
                continue
            stack = [root]
            while stack:
                key = stack.pop()
                if key in retain:
                    continue
                retain.add(key)
                stack.extend(hard_neighbours[key] - retain)

        detach = []
        conflicts = []

        delete = set(self._expired_keys) - retain

        # An expired row pinned inside the retention closure by a non-nullable
        # edge cannot be removed or detached -- frozen reviewer testimony still
        # requires it.  Report every hard edge that pins a requested deletion
        # target as a pre-check conflict.
        for target_key in (self._expired_keys & retain):
            for source, field in incoming.get(target_key, ()):
                if field.null or _row_key(source) not in retain:
                    continue
                conflict = RetentionConflict(source, field,
                                             rows[target_key])
                if not any(c.source is source and c.field is field
                           for c in conflicts):
                    conflicts.append(conflict)

        # Phase 2: deletion fixpoint.  Rows referencing a deleted row:
        #   * via a soft edge are detached and survive;
        #   * via a hard edge while retained raise a hard conflict;
        #   * via a hard edge otherwise cascade into the deletion set, taking
        #     whole cyclic hard clusters together.
        queue = list(delete)
        while queue:
            target_key = queue.pop()
            for source, field in incoming.get(target_key, ()):
                source_key = _row_key(source)
                if field.null:
                    if (source_key, field) not in detach:
                        detach.append((source_key, field))
                    continue
                if source_key in retain:
                    conflict = RetentionConflict(source, field,
                                                 rows[target_key])
                    if not any(c.source is source and c.field is field
                               for c in conflicts):
                        conflicts.append(conflict)
                    continue
                if source_key not in delete:
                    delete.add(source_key)
                    queue.append(source_key)

        # Detach nullable outgoing edges from retained rows onto deleted rows
        # that the worklist above did not already cover.
        for key in retain:
            row = rows[key]
            for field, target_key in self._outgoing(row):
                if (field.null and target_key in delete
                        and (key, field) not in detach):
                    detach.append((key, field))

        self.retain = retain
        self.delete = delete
        self.detach = detach
        self.conflicts = conflicts

    # ----------------------------------------------------------------- preview
    @property
    def is_executable(self):
        return not self.conflicts

    def check(self):
        """Raise if the pre-check found any hard retention conflict."""
        if self.conflicts:
            raise self.conflicts[0]

    def preview(self):
        """Return a plain-data snapshot of what applying the plan would do."""
        return {
            'frozen': sorted(self.frozen, key=repr),
            'retain': sorted(self.retain, key=repr),
            'delete': sorted(self.delete, key=repr),
            'detach': sorted(
                ((model.__name__, pk, field.name)
                 for (model, pk), field in self.detach),
                key=repr),
            'conflicts': [
                {
                    'source': _row_key(conflict.source),
                    'field': conflict.field.name,
                }
                for conflict in self.conflicts
            ],
        }

    # ------------------------------------------------------------------- apply
    def apply(self, recheck=None, max_iterations=10):
        """Pre-check, re-adjudicate against live data, then execute.

        The whole execution runs in ``database.atomic()`` which opens a real
        transaction when the caller has none or a savepoint when the caller is
        already inside a transaction.  An existing caller transaction is
        therefore always respected and never committed or rolled back here.

        A fresh plan is rebuilt from the current row state before any write.
        When ``recheck`` mutates rows (e.g. a reviewer publishes a new frozen
        version mid-execution), planning is rebuilt and re-adjudicated until
        two consecutive adjudications agree, so the executed plan reflects
        every frozen-version update observed while applying.

        Args:
            recheck: optional callback invoked with ``(fresh_plan, changed)``
                after each rebuild.  ``changed`` means the plan differs from
                the previous adjudication.
            max_iterations: guard against callbacks that never settle.

        Returns:
            The fresh :class:`RetentionPlan` that was actually executed.
        """
        self.check()
        with self.database.atomic():
            previous = self
            current = self._rebuild()
            for _ in range(max_iterations):
                changed = not self._same_adjudication(previous, current)
                if recheck is not None:
                    recheck(current, changed)
                current.check()
                nxt = self._rebuild()
                if self._same_adjudication(current, nxt):
                    nxt._execute()
                    return nxt
                previous, current = current, nxt
            raise RuntimeError(
                'Retention adjudication did not stabilize within %d rounds'
                % max_iterations)

    def _rebuild(self):
        return RetentionPlan(
            self.database,
            expired=[self._rows[key] for key in self._expired_keys],
            is_frozen=self.is_frozen,
            models=self.models)

    @staticmethod
    def _same_adjudication(left, right):
        return (left.frozen == right.frozen
                and left.retain == right.retain
                and left.delete == right.delete
                and left.detach == right.detach)

    def _execute(self):
        # Null out nullable foreign keys first so nothing retained still
        # points at a row that is about to disappear.
        for (model, pk), field in self.detach:
            (model.update(**{field.name: None})
             .where(model._meta.primary_key == pk)
             .execute())

        delete_by_model = {}
        for model, pk in self.delete:
            delete_by_model.setdefault(model, set()).add(pk)
        for model, pks in delete_by_model.items():
            model.delete().where(model._meta.primary_key.in_(pks)).execute()
