__author__ = 'Charles Leifer'
__license__ = 'MIT'
__version__ = '3.5.4'

from huey.api import BlackHoleHuey
from huey.api import CySqliteHuey
from huey.api import Huey
from huey.api import FileHuey
from huey.api import MemoryHuey
from huey.api import PostgresHuey
from huey.api import PriorityRedisExpireHuey
from huey.api import PriorityRedisHuey
from huey.api import RedisExpireHuey
from huey.api import RedisHuey
from huey.api import SqliteHuey
from huey.api import chord
from huey.api import crontab
from huey.api import group
from huey.exceptions import CancelExecution
from huey.exceptions import RetryTask
from huey.utils import Error
from huey.utils import SKIPPED

# The audit projection is an optional read-only companion module.  Export
# its main names lazily so importing huey and ``python -m huey.audit`` do
# not eagerly load the audit layer.
_AUDIT_EXPORTS = {
    'AuditAccessDenied': 'huey.audit',
    'AuditError': 'huey.audit',
    'AuditEvidenceLedger': 'huey.audit',
    'AuditPolicy': 'huey.audit',
    'AuditProjector': 'huey.audit',
    'AuditProjection': 'huey.audit',
    'AuditReport': 'huey.audit',
    'FieldConfig': 'huey.audit',
    'PROJECTION_VERSION': 'huey.audit',
    'project_bytes': 'huey.audit',
    'project_message': 'huey.audit',
}


def __getattr__(name):
    if name in _AUDIT_EXPORTS:
        module = __import__(_AUDIT_EXPORTS[name], fromlist=[name])
        return getattr(module, name)
    raise AttributeError('module %r has no attribute %r' % (__name__, name))


def __dir__():
    return sorted(set(globals()) | set(_AUDIT_EXPORTS))
