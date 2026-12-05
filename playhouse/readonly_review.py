"""
Request-scoped read-only review guards for SQLite/Peewee services.

The guard combines four independent checks:

* A model graph is temporarily bound to the request's read database.
* Every enrolled ledger connection receives a SQLite authorizer and
  ``PRAGMA query_only=ON``.
* Peewee SQL is classified before execution so ORM, query-builder and
  ``execute_sql`` paths receive a structured rejection immediately.
* An optional private in-memory workspace provides local temporary
  calculation without touching the shared ledger.

Rejection codes are stable string values and are intended for logs, API
error envelopes and test assertions.
"""

from __future__ import annotations

from contextlib import ExitStack
from contextlib import contextmanager
from dataclasses import dataclass
from dataclasses import replace
import enum
import re
import sqlite3
import threading
import traceback
from typing import Any
from typing import Iterable
from typing import Iterator
from typing import List
from typing import Optional
from typing import Sequence
from typing import Tuple

from peewee import DatabaseError as PeeweeDatabaseError
from peewee import ForeignKeyField
from peewee import SqliteDatabase

__all__ = (
    'DenialPath',
    'ReadOnlyPolicy',
    'ReadOnlyReview',
    'ReadOnlyReviewError',
    'Rejection',
    'RejectionCode',
    'LocalTemporaryWorkspace',
    'guard_sqlite_connection',
)


class RejectionCode(str, enum.Enum):
    GUARD_BYPASS = 'readonly.guard_bypass'
    SCHEMA_MUTATION = 'readonly.schema_mutation'
    COMPLIANCE_VIEW_WRITE = 'readonly.compliance_view_write'
    CONTROLLED_EXCEPTION_WRITE = 'readonly.controlled_exception_write'
    RESTRICTED_TABLE_WRITE = 'readonly.restricted_table_write'
    RELATIONSHIP_UPDATE = 'readonly.relationship_update'
    BATCH_COMMAND = 'readonly.batch_command'
    ORM_INSTANCE_SAVE = 'readonly.orm_instance_save'
    ORDINARY_TABLE_WRITE = 'readonly.ordinary_table_write'
    UNSUPPORTED_CONNECTION = 'readonly.unsupported_connection'
    UNKNOWN_WRITE = 'readonly.unknown_write'


class DenialPath(str, enum.Enum):
    ORM_INSTANCE_SAVE = 'orm_instance_save'
    RELATIONSHIP_UPDATE = 'relationship_update'
    QUERY_BUILDER_BATCH = 'query_builder_batch'
    RAW_CONNECTION_BATCH = 'raw_connection_batch'
    SQL_COMMAND = 'sql_command'
    AUTHORIZER = 'sqlite_authorizer'
    EXCEPTION_MAPPING = 'exception_mapping'
    UNKNOWN = 'unknown'


@dataclass(frozen=True)
class Rejection:
    code: str
    operation: str
    target: Optional[str] = None
    column: Optional[str] = None
    execution_path: str = DenialPath.UNKNOWN.value
    sql: Optional[str] = None
    detail: str = ''

    def to_dict(self) -> dict:
        return {
            'code': self.code,
            'operation': self.operation,
            'target': self.target,
            'column': self.column,
            'execution_path': self.execution_path,
            'sql': self.sql,
            'detail': self.detail,
        }


class ReadOnlyReviewError(PermissionError):
    def __init__(self, rejection: Rejection):
        self.rejection = rejection
        self.code = rejection.code
        message = '%s: %s' % (rejection.code, rejection.operation)
        if rejection.target:
            message += ' on %s' % rejection.target
        if rejection.column:
            message += '(%s)' % rejection.column
        if rejection.execution_path != DenialPath.UNKNOWN.value:
            message += ' [path=%s]' % rejection.execution_path
        super().__init__(message)


def normalize_identifier(value: Any) -> str:
    if value is None:
        return ''
    if hasattr(value, '_meta'):
        value = value._meta.table_name
    text = str(value).strip().rstrip(';').strip()
    matches = list(re.finditer(
        r'"([^"]+)"|`([^`]+)`|\[([^\]]+)\]|([A-Za-z_][\w$]*)',
        text,
    ))
    components = [next(group for group in match.groups() if group)
                  for match in matches]
    return components[-1] if components else text.strip('"`[]')


_WRITE_OPERATIONS = (
    'INSERT', 'REPLACE', 'UPDATE', 'DELETE', 'CREATE', 'DROP', 'ALTER',
    'ATTACH', 'DETACH', 'REINDEX', 'ANALYZE',
)

_DDL_OPERATIONS = frozenset({
    'CREATE', 'DROP', 'ALTER', 'ATTACH', 'DETACH', 'REINDEX', 'ANALYZE',
})

_ACTION_OPERATIONS = {
    getattr(sqlite3, 'SQLITE_CREATE_INDEX', 1): 'CREATE',
    getattr(sqlite3, 'SQLITE_CREATE_TABLE', 2): 'CREATE',
    getattr(sqlite3, 'SQLITE_CREATE_TEMP_INDEX', 3): 'CREATE_TEMP',
    getattr(sqlite3, 'SQLITE_CREATE_TEMP_TABLE', 4): 'CREATE_TEMP',
    getattr(sqlite3, 'SQLITE_CREATE_TEMP_TRIGGER', 5): 'CREATE_TEMP',
    getattr(sqlite3, 'SQLITE_CREATE_TEMP_VIEW', 6): 'CREATE_TEMP',
    getattr(sqlite3, 'SQLITE_CREATE_TRIGGER', 7): 'CREATE',
    getattr(sqlite3, 'SQLITE_CREATE_VIEW', 8): 'CREATE',
    getattr(sqlite3, 'SQLITE_DELETE', 9): 'DELETE',
    getattr(sqlite3, 'SQLITE_DROP_INDEX', 10): 'DROP',
    getattr(sqlite3, 'SQLITE_DROP_TABLE', 11): 'DROP',
    getattr(sqlite3, 'SQLITE_DROP_TEMP_INDEX', 12): 'DROP_TEMP',
    getattr(sqlite3, 'SQLITE_DROP_TEMP_TABLE', 13): 'DROP_TEMP',
    getattr(sqlite3, 'SQLITE_DROP_TEMP_TRIGGER', 14): 'DROP_TEMP',
    getattr(sqlite3, 'SQLITE_DROP_TEMP_VIEW', 15): 'DROP_TEMP',
    getattr(sqlite3, 'SQLITE_DROP_TRIGGER', 16): 'DROP',
    getattr(sqlite3, 'SQLITE_DROP_VIEW', 17): 'DROP',
    getattr(sqlite3, 'SQLITE_INSERT', 18): 'INSERT',
    getattr(sqlite3, 'SQLITE_PRAGMA', 19): 'PRAGMA',
    getattr(sqlite3, 'SQLITE_UPDATE', 23): 'UPDATE',
    getattr(sqlite3, 'SQLITE_ATTACH', 24): 'ATTACH',
    getattr(sqlite3, 'SQLITE_DETACH', 25): 'DETACH',
    getattr(sqlite3, 'SQLITE_ALTER_TABLE', 26): 'ALTER',
    getattr(sqlite3, 'SQLITE_REINDEX', 27): 'REINDEX',
    getattr(sqlite3, 'SQLITE_ANALYZE', 28): 'ANALYZE',
    getattr(sqlite3, 'SQLITE_CREATE_VTABLE', 29): 'CREATE',
    getattr(sqlite3, 'SQLITE_DROP_VTABLE', 30): 'DROP',
}


def _statement_parts(sql: str) -> Tuple[str, Optional[str], bool]:
    stripped = sql.strip()
    if not stripped:
        return 'UNKNOWN', None, False

    if re.match(r'(?is)^PRAGMA\b', stripped):
        return 'PRAGMA', None, True

    leading = re.match(
        r'(?is)^(?:WITH\s+.*?\s+)?'
        r'(INSERT\s+OR\s+[A-Z]+\s+INTO|INSERT\s+INTO|REPLACE\s+INTO|'
        r'UPDATE(?:\s+OR\s+[A-Z]+)?|DELETE\s+FROM|'
        r'CREATE\s+(?:TEMP(?:ORARY)?\s+)?(?:UNIQUE\s+)?'
        r'(?:TABLE|VIEW|INDEX|TRIGGER|VIRTUAL\s+TABLE)|'
        r'DROP\s+(?:TABLE|VIEW|INDEX|TRIGGER)|ALTER\s+TABLE|'
        r'ATTACH\s+DATABASE|DETACH\s+DATABASE|REINDEX|ANALYZE)\b',
        stripped,
    )
    if not leading:
        return 'SELECT', None, False

    statement = re.sub(r'\s+', ' ', leading.group(1).upper())
    operation = statement.split()[0]
    target = _extract_target(stripped, operation)
    return operation, target, True


def _extract_target(sql: str, operation: str) -> Optional[str]:
    patterns = {
        'INSERT': r'\bINSERT\s+(?:OR\s+[A-Z]+\s+)?INTO\s+([^\s(]+)',
        'REPLACE': r'\bREPLACE\s+INTO\s+([^\s(]+)',
        'UPDATE': r'\bUPDATE\s+(?:OR\s+[A-Z]+\s+)?([^\s(]+)',
        'DELETE': r'\bDELETE\s+FROM\s+([^\s(]+)',
        'CREATE': (
            r'\bCREATE\s+(?:TEMP(?:ORARY)?\s+)?(?:UNIQUE\s+)?'
            r'(?:TABLE|VIEW|INDEX|TRIGGER|VIRTUAL\s+TABLE)'
            r'(?:\s+IF\s+NOT\s+EXISTS)?\s+([^\s(]+)'
        ),
        'DROP': r'\bDROP\s+(?:TABLE|VIEW|INDEX|TRIGGER)(?:\s+IF\s+EXISTS)?\s+([^\s(]+)',
        'ALTER': r'\bALTER\s+TABLE\s+([^\s(]+)',
        'ATTACH': r'\bATTACH\s+DATABASE\s+([^\s]+)',
        'DETACH': r'\bDETACH\s+DATABASE\s+([^\s]+)',
        'REINDEX': r'\bREINDEX\s+([^\s;]+)',
        'ANALYZE': r'\bANALYZE(?:\s+([^\s;]+))?',
    }
    pattern = patterns.get(operation)
    if not pattern:
        return None
    match = re.search(pattern, sql, re.IGNORECASE | re.DOTALL)
    return normalize_identifier(match.group(1)) if match and match.group(1) else None


def _set_columns(sql: str) -> set:
    match = re.search(r'(?is)\bSET\s+(.*?)(?:\bWHERE\b|$)', sql)
    if not match:
        return set()
    columns = set()
    for assignment in re.split(r',(?![^()]*\))', match.group(1)):
        column_match = re.match(
            r'\s*(?:"([^"]+)"|`([^`]+)`|\[([^\]]+)\]|'
            r'([A-Za-z_][\w$]*))\s*=',
            assignment,
        )
        if column_match:
            columns.add(normalize_identifier(next(
                group for group in column_match.groups() if group
            )))
    return columns


class ReadOnlyPolicy:
    def __init__(
        self,
        restricted_tables: Iterable[Any] = (),
        compliance_views: Iterable[Any] = (),
        controlled_exception_tables: Iterable[Any] = (),
        relationship_tables: Iterable[Any] = (),
        foreign_key_columns: Optional[dict] = None,
    ):
        self.restricted_tables = self._name_set(restricted_tables)
        self.compliance_views = self._name_set(compliance_views)
        self.controlled_exception_tables = self._name_set(
            controlled_exception_tables,
        )
        self.relationship_tables = self._name_set(relationship_tables)
        self.foreign_key_columns = {
            str(table): set(columns)
            for table, columns in (foreign_key_columns or {}).items()
        }
        self.known_tables = set()
        self._lock = threading.RLock()
        self.rejections: List[Rejection] = []
        self._last_rejection: Optional[Rejection] = None

    @staticmethod
    def _name_set(values: Iterable[Any]) -> set:
        if isinstance(values, (str, bytes)):
            values = (values,)
        return {normalize_identifier(value) for value in values}

    def register_models(self, models: Iterable[Any]) -> None:
        for model in models:
            meta = getattr(model, '_meta', None)
            if meta is None:
                continue
            table_name = meta.table_name
            self.known_tables.add(table_name)
            for field in getattr(meta, 'sorted_fields', ()):
                if isinstance(field, ForeignKeyField):
                    self.foreign_key_columns.setdefault(
                        table_name, set(),
                    ).add(field.column_name)
            for many_to_many in getattr(meta, 'manytomany', {}).values():
                through_model = getattr(many_to_many, 'through_model', None)
                if through_model is not None:
                    self.relationship_tables.add(
                        through_model._meta.table_name,
                    )

    def record(self, rejection: Rejection) -> Rejection:
        with self._lock:
            self.rejections.append(rejection)
            self._last_rejection = rejection
        return rejection

    @property
    def last_rejection(self) -> Optional[Rejection]:
        with self._lock:
            return self._last_rejection

    def target_kind(self, target: Optional[str]) -> str:
        name = normalize_identifier(target)
        if name in self.compliance_views:
            return 'compliance_view'
        if name in self.controlled_exception_tables:
            return 'controlled_exception'
        if name in self.restricted_tables:
            return 'restricted_table'
        if name in self.relationship_tables:
            return 'relationship_table'
        return 'ordinary_table'

    def classify_sql(
        self,
        sql: str,
        stack: Optional[Sequence[traceback.FrameSummary]] = None,
    ) -> Optional[Rejection]:
        operation, target, is_write = _statement_parts(sql)
        if operation == 'PRAGMA':
            return self._classify_pragma(sql, stack)
        if not is_write:
            return None

        columns = _set_columns(sql) if operation == 'UPDATE' else set()
        fk_column = next(
            (column for column in columns
             if column in self.foreign_key_columns.get(target or '', set())),
            None,
        )
        path = self._infer_path(stack or traceback.extract_stack(),
                                sql, target, fk_column)
        if path == DenialPath.UNKNOWN.value:
            path = DenialPath.SQL_COMMAND.value
        kind = self.target_kind(target)
        code = self._code_for(kind, operation, path, fk_column)
        return Rejection(
            code=code.value,
            operation=operation,
            target=target,
            column=fk_column,
            execution_path=path,
            sql=sql,
            detail='Request review is read-only.',
        )

    def classify_authorizer(
        self,
        action: int,
        arg1: Optional[str],
        arg2: Optional[str],
        database_name: Optional[str] = None,
        trigger_name: Optional[str] = None,
        stack: Optional[Sequence[traceback.FrameSummary]] = None,
    ) -> Optional[Rejection]:
        operation = _ACTION_OPERATIONS.get(action)
        if operation is None:
            return None
        if operation.endswith('_TEMP'):
            return None
        if operation == 'PRAGMA':
            if arg2 is None:
                return None
            pragma_sql = 'PRAGMA %s = %s' % (arg1 or '', arg2)
            rejection = self._classify_pragma(
                pragma_sql,
                stack or traceback.extract_stack(),
            )
            if rejection is not None:
                return replace(rejection, execution_path=DenialPath.AUTHORIZER.value)
            return None

        target = normalize_identifier(arg1)
        column = arg2 if operation == 'UPDATE' else None
        path = self._infer_path(stack or traceback.extract_stack(),
                                None, target, column)
        if path == DenialPath.UNKNOWN.value:
            path = DenialPath.AUTHORIZER.value
        kind = self.target_kind(target)
        code = self._code_for(kind, operation, path, column)
        return Rejection(
            code=code.value,
            operation=operation,
            target=target,
            column=column,
            execution_path=path,
            detail='SQLite authorizer denied a persistent write.',
        )

    def classify_exception(self, exc: BaseException) -> Optional[Rejection]:
        message = str(exc)
        view_match = re.search(
            r'(?i)cannot modify\s+["\'`\[]?([\w.]+)["\'`\]]?\s+'
            r'because it is a view',
            message,
        )
        if view_match:
            target = normalize_identifier(view_match.group(1))
            return Rejection(
                code=RejectionCode.COMPLIANCE_VIEW_WRITE.value,
                operation='UPDATE',
                target=target,
                execution_path=DenialPath.EXCEPTION_MAPPING.value,
                detail=message,
            )
        if 'not authorized' in message.lower():
            return self.last_rejection
        if 'readonly database' in message.lower():
            return Rejection(
                code=RejectionCode.UNKNOWN_WRITE.value,
                operation='WRITE',
                execution_path=DenialPath.EXCEPTION_MAPPING.value,
                detail=message,
            )
        return None

    def _classify_pragma(
        self,
        sql: str,
        stack: Optional[Sequence[traceback.FrameSummary]] = None,
    ) -> Optional[Rejection]:
        match = re.match(
            r'(?is)^\s*PRAGMA\s+(?:"([^"]+)"|`([^`]+)`|\[([^\]]+)\]|'
            r'([A-Za-z_][\w.]*))?\s*(?:=\s*(.+?))?\s*$',
            sql.strip(),
        )
        if not match:
            return None
        name = normalize_identifier(next(
            group for group in match.groups()[:4] if group
        )) if any(match.groups()[:4]) else ''
        value = match.group(5)
        if value is None:
            return None
        normalized_value = value.strip().strip('"\'`')
        if name.lower() == 'query_only' and normalized_value.lower() in {
            '1', 'on', 'true', 'yes',
        }:
            return None
        code = (RejectionCode.GUARD_BYPASS if name.lower() == 'query_only'
                else RejectionCode.SCHEMA_MUTATION)
        path = self._infer_path(stack or traceback.extract_stack(),
                                sql, name, None)
        return Rejection(
            code=code.value,
            operation='PRAGMA',
            target=name or None,
            execution_path=path,
            sql=sql,
            detail='A read-only review guard cannot be disabled or '
                   'mutated through PRAGMA.',
        )

    def _infer_path(
        self,
        stack: Sequence[traceback.FrameSummary],
        sql: Optional[str],
        target: Optional[str],
        column: Optional[str],
    ) -> str:
        frames = list(stack)
        names = [frame.name for frame in frames]
        lines = [frame.line or '' for frame in frames]
        user_frames = [
            frame for frame in frames
            if not frame.filename.endswith('peewee.py')
            and not frame.filename.endswith('readonly_review.py')
        ]
        user_lines = [frame.line or '' for frame in user_frames]

        if any('executemany' in line or 'executescript' in line
               for line in lines):
            return DenialPath.RAW_CONNECTION_BATCH.value
        if any(name in {'bulk_create', 'bulk_update'} for name in names):
            return DenialPath.QUERY_BUILDER_BATCH.value
        if any(frame.filename.endswith('peewee.py')
               and frame.name in {'add', 'remove', 'clear'}
               for frame in frames):
            return DenialPath.RELATIONSHIP_UPDATE.value
        if any(frame.filename.endswith('peewee.py') and frame.name == 'save'
               for frame in frames):
            fk_columns = self.foreign_key_columns.get(target or '', set())
            if column or (sql and _set_columns(sql) & fk_columns):
                return DenialPath.RELATIONSHIP_UPDATE.value
            return DenialPath.ORM_INSTANCE_SAVE.value
        if any('execute_sql(' in line for line in user_lines):
            return DenialPath.SQL_COMMAND.value
        if any('connection_context()' in line for line in user_lines):
            return DenialPath.QUERY_BUILDER_BATCH.value
        if sql and re.match(r'(?is)\s*(?:INSERT|UPDATE|DELETE|REPLACE)\b', sql):
            if any(frame.filename.endswith('peewee.py')
                   and frame.name in {'_execute', 'execute'}
                   for frame in frames):
                return DenialPath.QUERY_BUILDER_BATCH.value
            if any(re.search(r'\.(?:update|insert|delete|bulk_create|'
                             r'bulk_update)\s*\(', line)
                   for line in user_lines):
                return DenialPath.QUERY_BUILDER_BATCH.value
            return DenialPath.SQL_COMMAND.value
        return DenialPath.UNKNOWN.value

    @staticmethod
    def _code_for(
        kind: str,
        operation: str,
        path: str,
        column: Optional[str],
    ) -> RejectionCode:
        if operation == 'PRAGMA':
            return RejectionCode.GUARD_BYPASS
        if operation in _DDL_OPERATIONS:
            return RejectionCode.SCHEMA_MUTATION
        if kind == 'compliance_view':
            return RejectionCode.COMPLIANCE_VIEW_WRITE
        if kind == 'controlled_exception':
            return RejectionCode.CONTROLLED_EXCEPTION_WRITE
        if kind == 'restricted_table':
            return RejectionCode.RESTRICTED_TABLE_WRITE
        if kind == 'relationship_table' or path == DenialPath.RELATIONSHIP_UPDATE.value:
            return RejectionCode.RELATIONSHIP_UPDATE
        if path in {DenialPath.QUERY_BUILDER_BATCH.value,
                    DenialPath.RAW_CONNECTION_BATCH.value}:
            return RejectionCode.BATCH_COMMAND
        if path == DenialPath.ORM_INSTANCE_SAVE.value:
            return RejectionCode.ORM_INSTANCE_SAVE
        if kind == 'ordinary_table':
            return RejectionCode.ORDINARY_TABLE_WRITE
        return RejectionCode.UNKNOWN_WRITE


class LocalTemporaryWorkspace:
    """Private ephemeral SQLite database for request-local calculations."""

    def __init__(self):
        self.connection = sqlite3.connect(':memory:', isolation_level=None)

    def execute(self, sql: str, params: Sequence[Any] = ()):
        return self.connection.execute(sql, params)

    def executemany(self, sql: str, params: Iterable[Sequence[Any]]):
        return self.connection.executemany(sql, params)

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> 'LocalTemporaryWorkspace':
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()


class _SqliteConnectionGuard:
    def __init__(self, connection: sqlite3.Connection, policy: ReadOnlyPolicy):
        self.connection = connection
        self.policy = policy
        self.authorizer_installed = False
        self.trace_installed = False
        self.last_sql: Optional[str] = None
        self.previous_query_only = 0

    def install(self) -> None:
        self.connection.set_authorizer(self._authorize)
        self.connection.set_trace_callback(self._trace)
        self.authorizer_installed = True
        self.trace_installed = True

    def enable_query_only(self) -> None:
        row = self.connection.execute('PRAGMA query_only').fetchone()
        if row:
            self.previous_query_only = int(row[0])
        self.connection.execute('PRAGMA query_only=ON')

    def restore(self) -> None:
        if self.trace_installed:
            try:
                self.connection.set_trace_callback(None)
            except sqlite3.Error:
                pass
            self.trace_installed = False
        if self.authorizer_installed:
            try:
                self.connection.set_authorizer(None)
            except sqlite3.Error:
                pass
            self.authorizer_installed = False
        try:
            self.connection.execute(
                'PRAGMA query_only=%d' % self.previous_query_only,
            )
        except sqlite3.Error:
            pass

    def _trace(self, sql: str) -> None:
        self.last_sql = sql

    def _authorize(self, action: int, arg1: Optional[str],
                  arg2: Optional[str], database_name: Optional[str],
                  trigger_name: Optional[str]) -> int:
        rejection = self.policy.classify_authorizer(
            action, arg1, arg2, database_name, trigger_name,
        )
        if rejection is None:
            return sqlite3.SQLITE_OK
        if rejection.sql is None and self.last_sql:
            rejection = replace(rejection, sql=self.last_sql)
        self.policy.record(rejection)
        return sqlite3.SQLITE_DENY


class _GuardedDatabase:
    def __init__(self, database: SqliteDatabase, policy: ReadOnlyPolicy):
        self.database = database
        self.policy = policy
        self.connection_context = None
        self.guard: Optional[_SqliteConnectionGuard] = None
        self.original_execute_sql = None

    def __enter__(self) -> '_GuardedDatabase':
        self.connection_context = self.database.connection_context()
        self.connection_context.__enter__()
        connection = self.database.connection()
        self.guard = _SqliteConnectionGuard(connection, self.policy)
        self.guard.install()
        self.guard.enable_query_only()

        self.original_execute_sql = self.database.execute_sql

        def guarded_execute_sql(sql: str, params: Optional[Sequence[Any]] = None):
            rejection = self.policy.classify_sql(sql)
            if rejection is not None:
                self.policy.record(rejection)
                raise ReadOnlyReviewError(rejection)
            return self.original_execute_sql(sql, params)

        self.database.execute_sql = guarded_execute_sql
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        try:
            if 'execute_sql' in self.database.__dict__:
                del self.database.execute_sql
        finally:
            try:
                if self.guard is not None:
                    self.guard.restore()
            finally:
                if self.connection_context is not None:
                    self.connection_context.__exit__(
                        exc_type, exc_value, traceback,
                    )


class _GuardedConnection:
    def __init__(self, connection: sqlite3.Connection, policy: ReadOnlyPolicy):
        self.guard = _SqliteConnectionGuard(connection, policy)

    def __enter__(self) -> _SqliteConnectionGuard:
        self.guard.install()
        self.guard.enable_query_only()
        return self.guard

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.guard.restore()


@contextmanager
def guard_sqlite_connection(
    connection: sqlite3.Connection,
    policy: Optional[ReadOnlyPolicy] = None,
) -> Iterator[_SqliteConnectionGuard]:
    active_policy = policy or ReadOnlyPolicy()
    guard = _SqliteConnectionGuard(connection, active_policy)
    guard.install()
    guard.enable_query_only()
    try:
        yield guard
    except BaseException as exc:
        rejection = active_policy.last_rejection
        if rejection is not None and _is_authorization_error(exc):
            raise ReadOnlyReviewError(rejection) from exc
        classified = active_policy.classify_exception(exc)
        if classified is not None and isinstance(exc, sqlite3.Error):
            raise ReadOnlyReviewError(classified) from exc
        raise
    finally:
        guard.restore()


def _is_authorization_error(exc: BaseException) -> bool:
    if isinstance(exc, (sqlite3.DatabaseError, PeeweeDatabaseError)):
        return 'not authorized' in str(exc).lower()
    return False


class ReviewSession:
    def __init__(
        self,
        review: 'ReadOnlyReview',
        policy: ReadOnlyPolicy,
        guards: Sequence[_SqliteConnectionGuard],
    ):
        self.review = review
        self.policy = policy
        self.guards = list(guards)

    @property
    def rejections(self) -> List[Rejection]:
        return list(self.policy.rejections)

    @contextmanager
    def local_calculation(self) -> Iterator[LocalTemporaryWorkspace]:
        workspace = LocalTemporaryWorkspace()
        try:
            yield workspace
        finally:
            workspace.close()

    def guard_connection(self, connection: sqlite3.Connection):
        return guard_sqlite_connection(connection, self.policy)

    def report(self) -> dict:
        return {
            'request_id': self.review.request_id,
            'rejections': [item.to_dict() for item in self.rejections],
        }


class ReadOnlyReview:
    """Request-scoped read-only boundary for one or more SQLite databases."""

    def __init__(
        self,
        models: Iterable[Any] = (),
        read_database: Optional[SqliteDatabase] = None,
        databases: Iterable[SqliteDatabase] = (),
        connections: Iterable[sqlite3.Connection] = (),
        policy: Optional[ReadOnlyPolicy] = None,
        request_id: Optional[str] = None,
    ):
        self.models = tuple(models)
        self.read_database = read_database
        self.databases = tuple(databases)
        if read_database is not None and read_database not in self.databases:
            self.databases = (read_database,) + self.databases
        self.connections = tuple(connections)
        self.policy = policy or ReadOnlyPolicy()
        self.request_id = request_id
        self._stack: Optional[ExitStack] = None
        self.session: Optional[ReviewSession] = None

    def __enter__(self) -> ReviewSession:
        self.policy.register_models(self.models)
        stack = ExitStack()
        try:
            if self.models and self.read_database is not None:
                stack.enter_context(self.read_database.bind_ctx(self.models))
            guards: List[_SqliteConnectionGuard] = []
            for database in self.databases:
                guarded_database = stack.enter_context(
                    _GuardedDatabase(database, self.policy),
                )
                guards.append(guarded_database.guard)
            for connection in self.connections:
                guarded_connection = stack.enter_context(
                    _GuardedConnection(connection, self.policy),
                )
                guards.append(guarded_connection.guard)
            self._stack = stack
            self.session = ReviewSession(self, self.policy, guards)
            return self.session
        except BaseException:
            stack.close()
            raise

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        rejection = None
        if exc_value is not None and not isinstance(exc_value, ReadOnlyReviewError):
            rejection = self._rejection_for_exception(exc_value)
        try:
            if rejection is not None:
                raise ReadOnlyReviewError(rejection).with_traceback(traceback) from exc_value
        finally:
            if self._stack is not None:
                self._stack.close()
                self._stack = None
        return False

    def run(self, callback, *args, **kwargs):
        with self as session:
            return callback(session, *args, **kwargs)

    def _rejection_for_exception(self, exc: BaseException) -> Optional[Rejection]:
        last = self.policy.last_rejection
        if last is not None and _is_authorization_error(exc):
            if last.sql is None and self.session is not None:
                sql = next((guard.last_sql for guard in self.session.guards
                             if guard.last_sql), None)
                if sql:
                    last = replace(last, sql=sql)
            return last
        return self.policy.classify_exception(exc)
