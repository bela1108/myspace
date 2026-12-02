"""Commit contracts for JSON Patch transactions.

This module layers a *commit contract* on top of :mod:`jsonpatch`.  Business
code registers cross-field :class:`FieldRelation` objects (for example
"an approval limit above X requires dual approval"); a patch is then only
committed when the **final** document satisfies every relation.

Validation model
----------------
Operations are applied one by one to an in-memory candidate copy of the
document.  Intermediate states may violate relations -- they exist only in
memory and are never observable by the caller.  Once all operations have
been applied, every registered relation is validated with both the
*before* (original) and *after* (candidate) documents, so relations may
reason about how values changed across the whole transaction.  If any
relation fails, the candidate is discarded and :class:`ContractViolation`
is raised; the transaction log records which final relation(s) caused the
failure.

Entry rules
-----------
The three entry points have distinct, explicit guarantees:

``read(doc)``
    Returns an isolated deep-copy snapshot.  Mutating the snapshot never
    affects the source document.

``apply_copy(doc, patch)``
    Never mutates ``doc``.  Returns a new, fully validated document.

``apply_in_place(doc, patch)``
    Validates a candidate copy first; the live document is only mutated
    after every final relation passes.  On violation the live document is
    left untouched and the candidate is discarded.  As with
    :meth:`jsonpatch.JsonPatch.apply`, use the return value because a root
    replacement returns a new object.
"""

import copy

from jsonpatch import JsonPatch, JsonPatchException
from jsonpointer import JsonPointer, JsonPointerException

__all__ = [
    'MISSING',
    'CommitContract',
    'ContractViolation',
    'FieldRelation',
    'get_path',
]


class _MissingType:
    def __repr__(self):
        return 'MISSING'


#: Sentinel returned by :func:`get_path` when a pointer does not resolve.
MISSING = _MissingType()


def get_path(doc, path, pointer_cls=JsonPointer):
    """Resolve a JSON pointer against *doc*, returning :data:`MISSING` when unset."""
    try:
        return pointer_cls(path).resolve(doc)
    except (JsonPointerException, JsonPatchException):
        return MISSING


class ContractViolation(JsonPatchException):
    """Raised when the final candidate document violates registered relations.

    :ivar failures: list of ``(relation_name, message)`` pairs that failed.
    :ivar log: the transaction log entries recorded up to the discard.
    """

    def __init__(self, failures, log):
        self.failures = list(failures)
        self.log = list(log)
        message = '; '.join(
            "relation '%s' violated: %s" % (name, detail)
            for name, detail in self.failures
        )
        super().__init__('commit discarded: ' + message)


class FieldRelation:
    """A business-registered cross-field relation.

    :param name: stable identifier used in logs and violations.
    :param paths: JSON pointers of the fields this relation spans
                  (informational, used for auditing).
    :param check: callable ``check(before, after)`` invoked with the
                  document state before and after the whole transaction.
                  It returns ``None`` when the relation holds, or a string
                  describing the violation.
    """

    def __init__(self, name, paths, check):
        self.name = name
        self.paths = tuple(paths)
        self.check = check

    def validate(self, before, after):
        """Return ``None`` if the relation holds, else the violation message."""
        return self.check(before, after)


class CommitContract:
    """Validates and commits JSON patches against registered field relations."""

    def __init__(self, relations=(), pointer_cls=JsonPointer):
        self.relations = tuple(relations)
        self.pointer_cls = pointer_cls
        self._entries = []

    @property
    def log(self):
        """Transaction log entries accumulated across all transactions.

        Each entry is a dict with an ``event`` key:

        - ``begin``: transaction started (``mode``, ``ops`` count)
        - ``op``: one operation applied to the in-memory candidate
          (``status`` is ``applied`` or ``failed``)
        - ``relation``: final relation check (``status`` is ``pass`` or
          ``fail``, with ``message`` on failure)
        - ``commit``: candidate committed (``mode`` is ``copy``/``in-place``)
        - ``discard``: candidate discarded; ``failed_relations`` names the
          final relations that caused the failure
        - ``abort``: a patch operation itself failed before validation
        """
        return [dict(entry) for entry in self._entries]

    def read(self, doc):
        """Entry rule: return an isolated deep-copy snapshot of *doc*."""
        return copy.deepcopy(doc)

    def apply_copy(self, doc, patch):
        """Entry rule: validate *patch* on a copy; never mutate *doc*."""
        return self._transact(doc, patch, mode='copy')

    def apply_in_place(self, doc, patch):
        """Entry rule: mutate *doc* only after the final state validates."""
        return self._transact(doc, patch, mode='in-place')

    def _transact(self, doc, patch, mode):
        entries = []
        patch_obj = patch if isinstance(patch, JsonPatch) else JsonPatch(patch, pointer_cls=self.pointer_cls)
        ops = list(patch_obj)
        entries.append({'event': 'begin', 'mode': mode, 'ops': len(ops)})

        before = copy.deepcopy(doc)
        candidate = copy.deepcopy(doc)
        for index, op in enumerate(ops):
            entry = {'event': 'op', 'index': index, 'op': op.get('op'), 'path': op.get('path')}
            try:
                candidate = JsonPatch([op], pointer_cls=self.pointer_cls).apply(candidate, in_place=True)
            except JsonPatchException as exc:
                entry['status'] = 'failed'
                entry['error'] = str(exc)
                entries.append(entry)
                entries.append({'event': 'abort', 'index': index})
                self._entries.extend(entries)
                raise
            entry['status'] = 'applied'
            entries.append(entry)

        failures = []
        for relation in self.relations:
            message = relation.validate(before, candidate)
            entries.append({
                'event': 'relation',
                'name': relation.name,
                'status': 'fail' if message else 'pass',
                'message': message,
            })
            if message:
                failures.append((relation.name, message))

        if failures:
            entries.append({
                'event': 'discard',
                'failed_relations': [name for name, _ in failures],
            })
            self._entries.extend(entries)
            raise ContractViolation(failures, entries)

        entries.append({'event': 'commit', 'mode': mode})
        self._entries.extend(entries)
        if mode == 'copy':
            return candidate
        return patch_obj.apply(doc, in_place=True)
