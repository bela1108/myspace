"""
Explicit, durable record of the *approved parameter version* used by each
task execution.

The compliance support desk can only see the final value stored for a task,
which is not enough to reconstruct the configuration that was in effect when
the task ran.  This module keeps that information separate from the task
result store so that:

* the parameter version is pinned at the actual execution instant, meaning a
  configuration change while a task is being retried is recorded per attempt;
* audit records survive the task result expiring or being deleted;
* records can be archived to an append-only journal that is rebuilt after a
  process restart.

Only in-memory storage is used and callers work with made-up/fictional
parameters.  Fields that look like secrets are never recorded.
"""

import copy
import datetime
import hashlib
import json
import os
import threading


# Field names (matched case-insensitively, on any nesting level) whose values
# must never be written to an audit record.
SECRET_FIELD_NAMES = frozenset((
    'password', 'passwd', 'secret', 'token', 'api_key', 'apikey',
    'access_key', 'secret_key', 'private_key', 'credential', 'credentials',
))
REDACTED = '***REDACTED***'


def _is_secret_field(name):
    normalized = name.lower().replace('-', '_')
    if normalized in SECRET_FIELD_NAMES:
        return True
    tokens = normalized.split('_')
    return any(token in SECRET_FIELD_NAMES for token in tokens)


def redact_secrets(value):
    """Return a deep copy of ``value`` with secret fields replaced.

    Mapping keys are inspected by name at every nesting level.  Secret values
    are replaced with :data:`REDACTED` rather than copied, so no secret data
    ever reaches the audit trail.
    """
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            if isinstance(key, str) and _is_secret_field(key):
                redacted[key] = REDACTED
            else:
                redacted[key] = redact_secrets(item)
        return redacted
    if isinstance(value, (list, tuple, set)):
        cleaned = [redact_secrets(item) for item in value]
        if isinstance(value, tuple):
            return tuple(cleaned)
        if isinstance(value, set):
            return set(cleaned)
        return cleaned
    return copy.deepcopy(value)


class ParameterVersion(object):
    """An immutable, approved snapshot of a set of task parameters."""

    __slots__ = ('version', 'parameters', 'approved_at', 'checksum')

    def __init__(self, version, parameters, approved_at, checksum):
        self.version = version
        self.parameters = parameters
        self.approved_at = approved_at
        self.checksum = checksum

    def to_dict(self):
        return {
            'version': self.version,
            'parameters': self.parameters,
            'approved_at': self.approved_at,
            'checksum': self.checksum,
        }


class ParameterRegistry(object):
    """In-memory registry of approved parameter versions.

    Publishing a new version never removes or mutates previous versions, so an
    in-flight or retrying task always resolves to a concrete, immutable
    snapshot.  Secret fields are stripped before anything is retained.
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._versions = {}
        self._order = []

    def publish(self, version, parameters, approved_at=None):
        """Register an approved parameter version and return the snapshot."""
        clean = redact_secrets(parameters)
        payload = json.dumps(clean, sort_keys=True,
                             default=str).encode('utf-8')
        checksum = hashlib.sha256(payload).hexdigest()
        snapshot = ParameterVersion(version, clean, approved_at, checksum)
        with self._lock:
            if version not in self._versions:
                self._order.append(version)
            self._versions[version] = snapshot
        return snapshot

    def resolve(self, version=None):
        """Return the snapshot for ``version`` or the latest approved one."""
        with self._lock:
            if version is None:
                if not self._order:
                    raise KeyError('no approved parameter versions published')
                version = self._order[-1]
            try:
                return self._versions[version]
            except KeyError:
                raise KeyError(
                    'approved parameter version %r not found' % (version,))

    def has_version(self, version):
        with self._lock:
            return version in self._versions

    def versions(self):
        with self._lock:
            return [self._versions[key] for key in self._order]


class AuditRecord(object):
    """The approved parameter version bound to one task execution attempt."""

    __slots__ = ('task_id', 'task_name', 'attempt', 'version', 'checksum',
                 'parameters', 'approved_at', 'executed_at', 'status')

    def __init__(self, task_id, task_name, attempt, version, checksum,
                 parameters, approved_at, executed_at, status):
        self.task_id = task_id
        self.task_name = task_name
        self.attempt = attempt
        self.version = version
        self.checksum = checksum
        self.parameters = parameters
        self.approved_at = approved_at
        self.executed_at = executed_at
        self.status = status

    def to_dict(self):
        return {
            'task_id': self.task_id,
            'task_name': self.task_name,
            'attempt': self.attempt,
            'version': self.version,
            'checksum': self.checksum,
            'parameters': self.parameters,
            'approved_at': self.approved_at,
            'executed_at': self.executed_at,
            'status': self.status,
        }

    @classmethod
    def from_dict(cls, data):
        return cls(**{key: data[key] for key in cls.__slots__})


class ParameterAuditLog(object):
    """Stores :class:`AuditRecord` instances separately from task results.

    The log intentionally does not touch Huey's result store: deleting or
    expiring a task result has no effect on the audit trail.  An optional
    append-only archive file makes the records durable across restarts; the
    archive is replayed when a new log instance is created for the same path.
    """

    def __init__(self, archive_path=None):
        self._lock = threading.RLock()
        self._records = {}
        self._task_attempts = {}
        self.archive_path = archive_path
        if archive_path is not None:
            self._replay_archive()

    def _archive(self, record):
        if self.archive_path is None:
            return
        directory = os.path.dirname(self.archive_path)
        if directory and not os.path.exists(directory):
            os.makedirs(directory)
        line = json.dumps({'event': 'record',
                           'record': record.to_dict()},
                          sort_keys=True, default=str)
        with open(self.archive_path, 'a', encoding='utf-8') as handle:
            handle.write(line + '\n')
            handle.flush()
            os.fsync(handle.fileno())

    def _archive_status(self, task_id, attempt, status):
        if self.archive_path is None:
            return
        line = json.dumps({'event': 'status', 'task_id': task_id,
                           'attempt': attempt, 'status': status},
                          sort_keys=True, default=str)
        with open(self.archive_path, 'a', encoding='utf-8') as handle:
            handle.write(line + '\n')
            handle.flush()
            os.fsync(handle.fileno())

    def _replay_archive(self):
        if not os.path.exists(self.archive_path):
            return
        with open(self.archive_path, 'r', encoding='utf-8') as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                event = json.loads(line)
                if event['event'] == 'record':
                    self._index(AuditRecord.from_dict(event['record']))
                elif event['event'] == 'status':
                    record = self._records.get(
                        (event['task_id'], event['attempt']))
                    if record is not None:
                        record.status = event['status']

    def _index(self, record):
        key = (record.task_id, record.attempt)
        self._records[key] = record
        attempts = self._task_attempts.setdefault(record.task_id, [])
        if record.attempt not in attempts:
            attempts.append(record.attempt)
            attempts.sort()

    def record_attempt(self, task_id, task_name, attempt, snapshot,
                       executed_at, status):
        """Bind an approved parameter snapshot to an execution attempt.

        Re-recording the same ``(task_id, attempt)`` is idempotent, which keeps
        the journal consistent if an archiving process is restarted after the
        record was written but before the journal flush completed.
        """
        record = AuditRecord(
            task_id=task_id,
            task_name=task_name,
            attempt=attempt,
            version=snapshot.version,
            checksum=snapshot.checksum,
            parameters=snapshot.parameters,
            approved_at=snapshot.approved_at,
            executed_at=executed_at,
            status=status)
        with self._lock:
            key = (task_id, attempt)
            if key not in self._records:
                self._archive(record)
            self._index(record)
        return record

    def update_status(self, task_id, attempt, status):
        """Update an attempt's terminal status, appending to the journal."""
        with self._lock:
            record = self._records.get((task_id, attempt))
            if record is None or record.status == status:
                return
            self._archive_status(task_id, attempt, status)
            record.status = status

    def get_attempt(self, task_id, attempt):
        with self._lock:
            record = self._records.get((task_id, attempt))
            return None if record is None else record

    def for_task(self, task_id):
        """Return every recorded attempt for a task, oldest attempt first."""
        with self._lock:
            attempts = list(self._task_attempts.get(task_id, ()))
        return [self._records[(task_id, attempt)] for attempt in attempts]

    def latest_for_task(self, task_id):
        with self._lock:
            attempts = self._task_attempts.get(task_id)
            if not attempts:
                return None
            return self._records[(task_id, attempts[-1])]

    def all_records(self):
        with self._lock:
            return [self._records[key] for key in sorted(self._records)]

    def __len__(self):
        return len(self._records)


class ExecutionAuditor(object):
    """Bind approved parameter versions to Huey task execution attempts.

    The auditor connects to Huey's lifecycle signals and performs no writes
    to the task result store.  The approved parameter version is resolved at
    the moment each execution attempt starts, so a configuration published
    while a task is waiting to retry only affects subsequent attempts.

    :param huey: the :class:`~huey.api.Huey` instance to observe.
    :param registry: a :class:`ParameterRegistry` of approved versions.
    :param audit_log: a :class:`ParameterAuditLog` separate from results.
    :param version_resolver: optional callable taking the task and returning
        the approved version to use; defaults to the latest published version.
    """

    # Signals that mark the end of one execution attempt.  Error-like signals
    # may be followed by ``retrying`` for the same attempt, in which case the
    # journaled status is updated via an explicit status event.
    _TERMINAL_SIGNALS = (
        ('SIGNAL_COMPLETE', 'complete'),
        ('SIGNAL_ERROR', 'error'),
        ('SIGNAL_TIMEOUT', 'timeout'),
        ('SIGNAL_LOCKED', 'locked'),
        ('SIGNAL_CANCELED', 'canceled'),
        ('SIGNAL_RATE_LIMITED', 'rate_limited'),
        ('SIGNAL_INTERRUPTED', 'interrupted'),
        ('SIGNAL_RETRYING', 'retrying'),
    )

    def __init__(self, huey, registry, audit_log, version_resolver=None):
        self.huey = huey
        self.registry = registry
        self.audit_log = audit_log
        self.version_resolver = version_resolver
        self._lock = threading.RLock()
        self._attempt_counts = {}
        self._pending = {}
        self._connected = False
        self.connect()

    def connect(self):
        if self._connected:
            return
        from huey import signals as S
        self.huey.signal(S.SIGNAL_EXECUTING)(self._on_executing)
        for signal_name, status in self._TERMINAL_SIGNALS:
            self.huey.signal(getattr(S, signal_name))(
                self._make_terminal_handler(status))
        self._connected = True

    def _next_attempt(self, task_id):
        with self._lock:
            attempt = self._attempt_counts.get(task_id, 0) + 1
            self._attempt_counts[task_id] = attempt
            return attempt

    def _recover_attempt(self, task_id):
        # After an archiver/process restart the in-memory counter is empty,
        # so continue numbering from whatever the audit journal already knows.
        recorded = self.audit_log.for_task(task_id)
        highest = max((record.attempt for record in recorded), default=0)
        with self._lock:
            attempt = max(self._attempt_counts.get(task_id, 0), highest) + 1
            self._attempt_counts[task_id] = attempt
            return attempt

    def begin_attempt(self, task, executed_at=None):
        """Resolve the approved snapshot at the execution instant."""
        task_id = task.id
        with self._lock:
            if task_id in self._attempt_counts:
                attempt = self._next_attempt(task_id)
            else:
                attempt = self._recover_attempt(task_id)
            version = None
            if self.version_resolver is not None:
                version = self.version_resolver(task)
            snapshot = self.registry.resolve(version)
            if executed_at is None:
                executed_at = datetime.datetime.now(
                    datetime.timezone.utc).isoformat()
            context = {
                'task_name': task.name,
                'attempt': attempt,
                'snapshot': snapshot,
                'executed_at': executed_at,
            }
            self._pending[task_id] = context
        return context

    def finish_attempt(self, task_id, status):
        with self._lock:
            context = self._pending.get(task_id)
            if context is None:
                # Terminal signal without a tracked start (e.g. the auditor
                # was attached after the attempt began); nothing to record.
                return
            attempt = context['attempt']
        existing = self.audit_log.get_attempt(task_id, attempt)
        if existing is None:
            self.audit_log.record_attempt(
                task_id, context['task_name'], attempt, context['snapshot'],
                context['executed_at'], status)
        else:
            self.audit_log.update_status(task_id, attempt, status)
        if status != 'retrying':
            with self._lock:
                self._pending.pop(task_id, None)

    def _on_executing(self, signal, task):
        try:
            self.begin_attempt(task)
        except KeyError:
            # No approved snapshot published yet: do not block task execution,
            # there is simply no approved configuration to audit against.
            pass

    def _make_terminal_handler(self, status):
        def handler(signal, task):
            self.finish_attempt(task.id, status)
        return handler
